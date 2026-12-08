#include "nc_stun.h"
#include "nc_device.h"

#include <platform/np_allocator.h>
#include <platform/np_event_queue_wrapper.h>
#include <platform/np_logging.h>
#include <platform/np_timestamp_wrapper.h>

#include <nn/string.h>
#include <string.h>

#define LOG NABTO_LOG_MODULE_STUN

#ifndef NABTO_STUN_BUFFER_SIZE
#define NABTO_STUN_BUFFER_SIZE 512
#endif

// util functions
static void nc_stun_resolve_callbacks_error(struct nc_stun_context* ctx, const np_error_code ec);
void nc_stun_resolve_callbacks(struct nc_stun_context* ctx);
size_t nc_stun_convert_ep_list(struct np_ip_address* ips, size_t ipsSize,
                               struct nn_endpoint* eps, size_t epsSize,
                               uint16_t port);
void nc_stun_event(struct nc_stun_context* ctx);

// Async callback functions
void nc_stun_analysed_cb(const np_error_code ec, const struct nabto_stun_result* res, void* data);
void nc_stun_send_to_cb(const np_error_code ec, void* data);
void nc_stun_handle_timeout(void* data);
static void nc_stun_dns_cb(const np_error_code ec, void* data);

// stun module functions
uint32_t nc_stun_get_stamp(void* data)
{
    struct nc_stun_context* ctx = (struct nc_stun_context*)data;
    return np_timestamp_now_ms(&ctx->pl->timestamp);
}

bool nc_stun_get_rand(uint8_t* buf, uint16_t size, void* data)
{
    struct nc_stun_context* ctx = (struct nc_stun_context*)data;
    struct np_platform* pl = ctx->pl;
    np_error_code ec = pl->random.random(pl, buf, size);
    if (ec == NABTO_EC_OK) {
        return true;
    }
    return false;
}

// init function
np_error_code nc_stun_init(struct nc_stun_context* ctx,
                           struct nc_device_context* device,
                           struct np_platform* pl, struct np_ref* owner)
{
    memset(ctx, 0, sizeof(struct nc_stun_context));
    ctx->sendBuf = pl->buf.allocate();
    if (!ctx->sendBuf) {
        return NABTO_EC_OUT_OF_MEMORY;
    }

    struct np_event_queue* eq = &pl->eq;

    ctx->pl = pl;
    ctx->state = NC_STUN_STATE_NONE;
    ctx->stunModule.get_stamp = &nc_stun_get_stamp;
    ctx->stunModule.logger = &device->moduleLogger;
    ctx->stunModule.get_rand = &nc_stun_get_rand;
    np_error_code ec = np_event_queue_create_event(eq, &nc_stun_handle_timeout, ctx, &ctx->toEv);
    if (ec != NABTO_EC_OK) {
        return ec;
    }
    ec = nc_dns_multi_resolver_init(pl, &ctx->dnsMultiResolver, owner);
    if (ec != NABTO_EC_OK) {
        return ec;
    }
    ec = np_completion_event_init(eq, &ctx->dnsCompletionEvent, &nc_stun_dns_cb, ctx, owner);
    if (ec != NABTO_EC_OK) {
        return ec;
    }
    ec = np_completion_event_init(eq, &ctx->sendCompletionEvent, &nc_stun_send_to_cb, ctx, owner);
    if (ec != NABTO_EC_OK) {
        return ec;
    }

    nn_llist_init(&ctx->cbs);
    ctx->initialized = true;
    return NABTO_EC_OK;
}

void nc_stun_stop(struct nc_stun_context* ctx)
{
    // TODO stop current stun requests if any
    ctx->state = NC_STUN_STATE_ABORTED;
    ctx->ec = NABTO_EC_ABORTED;
    nc_stun_resolve_callbacks(ctx);
}

void nc_stun_deinit(struct nc_stun_context* ctx)
{
    if (ctx->initialized) { // if init called
        ctx->state = NC_STUN_STATE_ABORTED;
        struct np_platform* pl = ctx->pl;
        pl->buf.free(ctx->sendBuf);

        np_event_queue_destroy_event(&pl->eq, ctx->toEv);
        np_completion_event_deinit(&ctx->dnsCompletionEvent);
        np_completion_event_deinit(&ctx->sendCompletionEvent);
        nc_dns_multi_resolver_deinit(&ctx->dnsMultiResolver);
        if (ctx->hostname != NULL) {
            np_free((void*)ctx->hostname);
        }
        ctx->initialized = false;
    }
}

void nc_stun_set_sockets(struct nc_stun_context* ctx, struct nc_udp_dispatch_context* udp, struct nc_udp_dispatch_context* secondaryUdp)
{
    ctx->priUdp = udp;
    ctx->secUdp = secondaryUdp;
}
void nc_stun_set_host(struct nc_stun_context* ctx, const char* hostname, uint16_t port)
{
    if (ctx->initialized) {
        if (ctx->hostname != NULL) {
            np_free((void*)ctx->hostname);
            ctx->hostname = NULL;
        }
        ctx->hostname = nn_strdup(hostname, np_allocator_get());
        if (ctx->hostname == NULL) {
            NABTO_LOG_ERROR(LOG, "Out of memory, cannot store the STUN host");
        }
        ctx->priPort = port;
    }
}

void nc_stun_remove_sockets(struct nc_stun_context* ctx)
{
    ctx->priUdp = NULL;
    ctx->secUdp = NULL;
}

// analyze function
np_error_code nc_stun_async_analyze_simple(struct nc_stun_context* ctx, struct nc_stun_callback* callback,
                                           nc_stun_analyze_callback cb, void* data)
{
    callback->cb = cb;
    callback->data = data;

    if (ctx->state == NC_STUN_STATE_ABORTED) {
        return NABTO_EC_ABORTED;
    }
    if (ctx->hostname == NULL) {
        NABTO_LOG_ERROR(LOG, "Stun analysis started before host was configured");
        return NABTO_EC_INVALID_STATE;
    }
    NABTO_LOG_TRACE(LOG, "Starting STUN analysis for host: %s", ctx->hostname);
    nn_llist_append(&ctx->cbs, &callback->callbackNode, callback);

    if (ctx->state == NC_STUN_STATE_RESOLVING ||
        ctx->state == NC_STUN_STATE_RUNNING) {
        NABTO_LOG_INFO(LOG, "Stun already running, adding callback");
        return NABTO_EC_OK;
    }

    ctx->simple = true;
    ctx->state = NC_STUN_STATE_RESOLVING;
    nc_dns_multi_resolver_resolve(&ctx->dnsMultiResolver, ctx->hostname, ctx->resolvedIps, NC_STUN_MAX_ENDPOINTS, &ctx->resolvedIpsSize, &ctx->dnsCompletionEvent);

    return NABTO_EC_OK;
}

// Compare two ip addresses, treating an ipv4 address and its ipv4 mapped ipv6
// form as equal. A dual stack socket reports ipv4 senders in the mapped form.
static bool nc_stun_ip_equal(const struct nn_ip_address* a, const struct nn_ip_address* b)
{
    struct nn_ip_address a4;
    struct nn_ip_address b4;
    if (a->type == NN_IPV6 && nn_ip_is_v4_mapped(a)) {
        nn_ip_convert_v4_mapped_to_v4(a, &a4);
        a = &a4;
    }
    if (b->type == NN_IPV6 && nn_ip_is_v4_mapped(b)) {
        nn_ip_convert_v4_mapped_to_v4(b, &b4);
        b = &b4;
    }
    if (a->type != b->type) {
        return false;
    }
    if (a->type == NN_IPV4) {
        return memcmp(a->ip.v4, b->ip.v4, 4) == 0;
    }
    return memcmp(a->ip.v6, b->ip.v6, 16) == 0;
}

static bool nc_stun_ep_equal(const struct np_udp_endpoint* ep, const struct nn_endpoint* stunEp)
{
    return ep->port == stunEp->port && nc_stun_ip_equal(&ep->ip, &stunEp->ip);
}

/**
 * Return true if a STUN response from ep can come from the STUN server being
 * analysed.
 *
 * The initial test is sent to the resolved STUN server endpoints, so its
 * response must come from one of them. The later tests of a full (not
 * simple) analysis ask the server to answer from its other address and port
 * (RFC 5780), which it announced in the authenticated initial response. Those
 * responses may come from any combination of the two addresses and two ports.
 *
 * Without this check anyone who can send a UDP packet to the device during the
 * analysis, and knows the transaction id, could choose the external endpoint
 * which the device publishes to clients for rendezvous.
 */
static bool nc_stun_is_expected_source(struct nc_stun_context* ctx, const struct np_udp_endpoint* ep)
{
    for (size_t i = 0; i < ctx->numEps; i++) {
        if (nc_stun_ep_equal(ep, &ctx->eps[i])) {
            return true;
        }
    }
    if (ctx->stun.state == STUN_TESTING || ctx->stun.state == STUN_DEFECT_ROUTER_TEST) {
        const struct nn_endpoint* server = &ctx->stun.test1.serverEp;
        const struct nn_endpoint* alt = &ctx->stun.test1.altServerEp;
        bool ipOk = (server->port != 0 && nc_stun_ip_equal(&ep->ip, &server->ip)) ||
                    (alt->port != 0 && nc_stun_ip_equal(&ep->ip, &alt->ip));
        bool portOk = (server->port != 0 && ep->port == server->port) ||
                      (alt->port != 0 && ep->port == alt->port);
        return ipOk && portOk;
    }
    return false;
}

// Handle packet function
void nc_stun_handle_packet(struct nc_stun_context* ctx,
                           struct np_udp_endpoint* ep,
                           uint8_t* buffer,
                           uint16_t bufferSize)
{
    if (ctx->state == NC_STUN_STATE_ABORTED) {
        NABTO_LOG_ERROR(LOG, "Stun packet received for deinitialized stun context");
        return;
    }
    if (ctx->state != NC_STUN_STATE_RUNNING) {
        // e.g. a late response from a previous analysis round. The stun state
        // machine is not active, so the event it reports would be stale.
        NABTO_LOG_TRACE(LOG, "Ignoring stun packet since no analysis is running");
        return;
    }
    if (!nc_stun_is_expected_source(ctx, ep)) {
        NABTO_LOG_TRACE(LOG, "Ignoring stun packet from an endpoint which is not a queried stun server");
        return;
    }
    NABTO_LOG_TRACE(LOG, "Stun handling packet");
    nabto_stun_handle_packet(&ctx->stun, buffer, bufferSize);
    nc_stun_event(ctx);

}

void nc_stun_convert_ep(const struct nn_endpoint* stunEp, struct np_udp_endpoint* npEp )
{
    npEp->port = stunEp->port;
    if (stunEp->ip.type == NN_IPV4) {
        npEp->ip.type = NABTO_IPV4;
        memcpy(npEp->ip.ip.v4, stunEp->ip.ip.v4, 4);
    } else {
        npEp->ip.type = NABTO_IPV6;
        memcpy(npEp->ip.ip.v6, stunEp->ip.ip.v6, 16);
    }
}

void nc_stun_event_deferred(void* data)
{
    struct nc_stun_context* ctx = (struct nc_stun_context*)data;
    nc_stun_event(ctx);
}

// event function
void nc_stun_event(struct nc_stun_context* ctx)
{
    enum nabto_stun_next_event_type event = nabto_stun_next_event_to_handle(&ctx->stun);
    struct np_platform* pl = ctx->pl;
    if ((event == STUN_ET_SEND_PRIMARY || event == STUN_ET_SEND_SECONDARY) &&
        np_completion_event_is_armed(&ctx->sendCompletionEvent)) {
        // sendBuf is still being sent, e.g. a packet arrived during the send.
        // nc_stun_send_to_cb handles the next send when this one completes.
        return;
    }
    np_event_queue_cancel_event(&ctx->pl->eq, ctx->toEv);
    switch(event) {
        case STUN_ET_SEND_PRIMARY:
        {
            if(!ctx->priUdp) {
                NABTO_LOG_ERROR(LOG, "No primary socket available");
                nc_stun_resolve_callbacks_error(ctx, NABTO_EC_UDP_SOCKET_ERROR);
                return;
            }
            struct nn_endpoint stunEp;
            uint8_t* buffer = ctx->pl->buf.start(ctx->sendBuf);
            if(!nabto_stun_get_data_endpoint(&ctx->stun, &stunEp)) {
                NABTO_LOG_ERROR(LOG, "get endpoint failed");
                nc_stun_resolve_callbacks_error(ctx, NABTO_EC_NO_VALID_ENDPOINTS);
                return;
            }
            ctx->sendEp.port = stunEp.port;
            if (stunEp.ip.type == NN_IPV4) {
                ctx->sendEp.ip.type = NABTO_IPV4;
                memcpy(ctx->sendEp.ip.ip.v4, stunEp.ip.ip.v4, 4);
            } else {
                ctx->sendEp.ip.type = NABTO_IPV6;
                memcpy(ctx->sendEp.ip.ip.v6, stunEp.ip.ip.v6, 16);
            }
            uint16_t wrote = nabto_stun_get_send_data(&ctx->stun, buffer, NABTO_STUN_BUFFER_SIZE);
            nc_udp_dispatch_async_send_to(ctx->priUdp, &ctx->sendEp, pl->buf.start(ctx->sendBuf), wrote, &ctx->sendCompletionEvent);
            break;
        }
        case STUN_ET_SEND_SECONDARY:
        {
            if(!ctx->secUdp) {
                NABTO_LOG_ERROR(LOG, "No secondary socket available");
                nc_stun_resolve_callbacks_error(ctx, NABTO_EC_UDP_SOCKET_ERROR);
                return;
            }
            struct nn_endpoint stunEp;
            uint8_t* buffer = ctx->pl->buf.start(ctx->sendBuf);
            if(!nabto_stun_get_data_endpoint(&ctx->stun, &stunEp)) {
                NABTO_LOG_ERROR(LOG, "get endpoint failed");
                nc_stun_resolve_callbacks_error(ctx, NABTO_EC_NO_VALID_ENDPOINTS);
                return;
            }
            ctx->sendEp.port = stunEp.port;
            if (stunEp.ip.type == NN_IPV4) {
                ctx->sendEp.ip.type = NABTO_IPV4;
                memcpy(ctx->sendEp.ip.ip.v4, stunEp.ip.ip.v4, 4);
            } else {
                ctx->sendEp.ip.type = NABTO_IPV6;
                memcpy(ctx->sendEp.ip.ip.v6, stunEp.ip.ip.v6, 16);
            }
            uint16_t wrote = nabto_stun_get_send_data(&ctx->stun, buffer, NABTO_STUN_BUFFER_SIZE);
            nc_udp_dispatch_async_send_to(ctx->secUdp, &ctx->sendEp, pl->buf.start(ctx->sendBuf), wrote, &ctx->sendCompletionEvent);
            break;
        }
        case STUN_ET_WAIT:
        {
            uint32_t to = nabto_stun_get_timeout_ms(&ctx->stun);
            np_event_queue_post_timed_event(&ctx->pl->eq, ctx->toEv, to);
        }
            break;
        case STUN_ET_NO_EVENT:
            NABTO_LOG_TRACE(LOG, "event state: STUN_ET_NO_EVENT");
            break;
        case STUN_ET_COMPLETED:
            ctx->state = NC_STUN_STATE_DONE;
            ctx->ec = NABTO_EC_OK;
            ctx->res = nabto_stun_get_result(&ctx->stun);
            nc_stun_resolve_callbacks(ctx);
            break;
        case STUN_ET_FAILED:
            nc_stun_resolve_callbacks_error(ctx, NABTO_EC_UNKNOWN);
            break;
        default:
            NABTO_LOG_ERROR(LOG, "Found invalid event state %u", event);
            return;
    }
}

void nc_stun_dns_cb(const np_error_code ec, void* data)

{
    struct nc_stun_context* ctx = (struct nc_stun_context*)data;
    if (ctx->state == NC_STUN_STATE_ABORTED) {
        ctx->ec = NABTO_EC_ABORTED;
        nc_stun_resolve_callbacks(ctx);
        return;
    }
    if (ec != NABTO_EC_OK) {
        nc_stun_resolve_callbacks_error(ctx, ec);
        return;
    }
    ctx->numEps = nc_stun_convert_ep_list(ctx->resolvedIps, ctx->resolvedIpsSize, ctx->eps, NC_STUN_MAX_ENDPOINTS, ctx->priPort);
    nabto_stun_init(&ctx->stun, &ctx->stunModule, ctx, ctx->eps, (uint8_t)ctx->numEps);
    nabto_stun_async_analyze(&ctx->stun, ctx->simple);
    ctx->state = NC_STUN_STATE_RUNNING;
    nc_stun_event(ctx);
}

void nc_stun_send_to_cb(const np_error_code ec, void* data)
{
    (void)ec;
    struct nc_stun_context* ctx = (struct nc_stun_context*)data;
    if (ctx->state != NC_STUN_STATE_RUNNING) {
        NABTO_LOG_TRACE(LOG, "Ignoring stun send completion since no analysis is running");
        return;
    }
    // send errors is ok in stun context
    nc_stun_event(ctx);
}

void nc_stun_handle_timeout(void* data)
{
    struct nc_stun_context* ctx = (struct nc_stun_context*)data;
    if (ctx->state != NC_STUN_STATE_RUNNING) {
        NABTO_LOG_TRACE(LOG, "Ignoring stun timeout since no analysis is running");
        return;
    }
    nabto_stun_handle_wait_event(&ctx->stun);
    nc_stun_event(ctx);
}

void nc_stun_analysed_cb(const np_error_code ec, const struct nabto_stun_result* res, void* data)
{
    struct nc_stun_context* ctx = (struct nc_stun_context*)data;
    if (ctx->state == NC_STUN_STATE_ABORTED) {
        ctx->ec = NABTO_EC_ABORTED;
    } else {
        ctx->state = NC_STUN_STATE_DONE;
        ctx->ec = ec;
        ctx->res = res;
    }
    nc_stun_resolve_callbacks(ctx);
    return;
}


void nc_stun_resolve_callbacks_error(struct nc_stun_context* ctx, const np_error_code ec)
{
    ctx->state = NC_STUN_STATE_DONE;
    ctx->ec = ec;
    nc_stun_resolve_callbacks(ctx);
}

// util functions

void nc_stun_resolve_callbacks(struct nc_stun_context* ctx)
{
    struct nn_llist_iterator it = nn_llist_begin(&ctx->cbs);

    while(!nn_llist_is_end(&it)) {
        struct nc_stun_callback* cb = nn_llist_get_item(&it);
        nn_llist_next(&it);
        nn_llist_erase_node(&cb->callbackNode);
        cb->cb(ctx->ec, ctx->res, cb->data);
    }
}

void nc_stun_set_endpoint(struct nn_endpoint* ep, struct np_ip_address* ip, uint16_t port)
{
    if (ip->type == NABTO_IPV4) {
        ep->ip.type = NN_IPV4;
        memcpy(ep->ip.ip.v4, ip->ip.v6, 4);
    } else if (ip->type == NABTO_IPV6) {
        ep->ip.type = NN_IPV6;
        memcpy(ep->ip.ip.v6, ip->ip.v6, 16);
    }
    ep->port = port;
}

size_t nc_stun_convert_ep_list(struct np_ip_address* ips, size_t ipsSize,
                               struct nn_endpoint* eps, size_t epsSize,
                               uint16_t port)
{
    size_t i = 0;
    for (i = 0; i < ipsSize && i < epsSize; i++)
    {
        nc_stun_set_endpoint(&eps[i], &ips[i], port);
    }
    return i; // for increased index to count
}

uint16_t nc_stun_get_local_port(struct nc_stun_context* ctx)
{
    if(!ctx->priUdp) {
        NABTO_LOG_ERROR(LOG, "No primary socket available");
        return 0;
    }
    return nc_udp_dispatch_get_local_port(ctx->priUdp);
}
