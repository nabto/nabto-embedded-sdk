#include "nm_udp_tunnel_flow.h"
#include "nm_udp_tunnel_coap.h"

#include <core/nc_coap_server.h>
#include <core/nc_device.h>
#include <platform/np_allocator.h>
#include <platform/np_event_queue_wrapper.h>
#include <platform/np_logging.h>
#include <platform/np_timestamp_wrapper.h>
#include <platform/np_udp_wrapper.h>

#include <nn/string.h>
#include <string.h>

#define LOG NABTO_LOG_MODULE_TUNNEL

/**
 * Packets read from the service socket in one go before other events get
 * a turn.
 */
#define NM_UDP_TUNNEL_MAX_READS 16

static void flow_release(struct np_ref* ref);
static void bound(np_error_code ec, void* userData);
static bool is_service_port(struct nm_udp_tunnel_flow* flow, uint16_t port);
static void start_recv(struct nm_udp_tunnel_flow* flow);
static void recv_ready(np_error_code ec, void* userData);
static void from_service(struct nm_udp_tunnel_flow* flow, struct np_udp_endpoint* ep, size_t length);
static void datagram_received(const uint8_t* payload, size_t length, void* userData);
static void to_service(const uint8_t* payload, size_t length, void* userData);
static void start_send(struct nm_udp_tunnel_flow* flow);
static void sent(np_error_code ec, void* userData);
static void timer_event(void* userData);
static void schedule_timer(struct nm_udp_tunnel_flow* flow, uint32_t now);
static void send_fragments(struct nm_udp_tunnel_sender* sender);
static void sender_capacity(void* userData);
static bool endpoint_equal(const struct np_udp_endpoint* a, const struct np_udp_endpoint* b);
static size_t sender_max_payload(struct nm_udp_tunnel_sender* sender);

void nm_udp_tunnel_sender_init(struct nm_udp_tunnel_sender* sender)
{
    memset(sender, 0, sizeof(struct nm_udp_tunnel_sender));
    nc_datagram_capacity_waiter_init(&sender->capacityWaiter, &sender_capacity, sender);
}

np_error_code nm_udp_tunnel_sender_open(struct nm_udp_tunnel_sender* sender, struct nc_datagram_connection* dc, uint64_t port, uint64_t* nextDatagramId, size_t peerMaxDatagramSize, size_t fragmentThreshold)
{
    sender->packet = np_calloc(1, fragmentThreshold + 1);
    if (sender->packet == NULL) {
        return NABTO_EC_OUT_OF_MEMORY;
    }
    sender->dc = dc;
    sender->port = port;
    sender->nextDatagramId = nextDatagramId;
    sender->peerMaxDatagramSize = peerMaxDatagramSize;
    sender->fragmentThreshold = fragmentThreshold;
    nc_datagram_raise_packet_size(dc, fragmentThreshold + NM_UDP_TUNNEL_PACKET_OVERHEAD);
    return NABTO_EC_OK;
}

void nm_udp_tunnel_sender_deinit(struct nm_udp_tunnel_sender* sender)
{
    nc_datagram_capacity_waiter_remove(&sender->capacityWaiter);
    np_free(sender->waiting);
    sender->waiting = NULL;
    np_free(sender->packet);
    sender->packet = NULL;
}

/**
 * The largest datagram payload the sender sends: what the connection can
 * carry to the port, at most the fragment threshold plus the flags.
 */
size_t sender_max_payload(struct nm_udp_tunnel_sender* sender)
{
    size_t maxDatagramPayload = nc_datagram_max_payload(sender->dc, sender->port);
    size_t limit = sender->fragmentThreshold + 1;
    return maxDatagramPayload < limit ? maxDatagramPayload : limit;
}

enum nm_udp_tunnel_send_result nm_udp_tunnel_sender_send(struct nm_udp_tunnel_sender* sender, const uint8_t* payload, size_t length)
{
    struct nc_datagram_connection* dc = sender->dc;
    uint64_t* nextDatagramId = sender->nextDatagramId;
    size_t maxDatagramPayload = sender_max_payload(sender);
    struct nm_udp_tunnel_split split;
    enum nm_udp_tunnel_split_result r = nm_udp_tunnel_split(&split, payload, length, maxDatagramPayload, sender->peerMaxDatagramSize, *nextDatagramId);
    if (r == NM_UDP_TUNNEL_SPLIT_DROP) {
        if (length <= sender->peerMaxDatagramSize && *nextDatagramId > NM_UDP_TUNNEL_MAX_DATAGRAM_ID) {
            // It would need a datagramId and they are used up.
            return NM_UDP_TUNNEL_SEND_CLOSE_CONNECTION;
        }
        return NM_UDP_TUNNEL_SEND_DROPPED;
    }
    if (r == NM_UDP_TUNNEL_SPLIT_UNFRAGMENTED) {
        size_t n = nm_udp_tunnel_write_unfragmented(payload, length, sender->packet, maxDatagramPayload);
        if (n == 0 || nc_datagram_send(dc, sender->port, sender->packet, n) != NABTO_EC_OK) {
            return NM_UDP_TUNNEL_SEND_DROPPED;
        }
        return NM_UDP_TUNNEL_SEND_OK;
    }
    if (sender->waiting != NULL) {
        // Over the waiting budget.
        return NM_UDP_TUNNEL_SEND_DROPPED;
    }
    if (nc_datagram_send_capacity(dc) < split.fragmentCount) {
        uint8_t* copy = np_calloc(1, length);
        if (copy == NULL) {
            return NM_UDP_TUNNEL_SEND_DROPPED;
        }
        memcpy(copy, payload, length);
        sender->waiting = copy;
        split.payload = copy;
    }
    // The id is used from here on if a fragment is sent, also if a later
    // fragment is lost.
    uint64_t used = *nextDatagramId;
    *nextDatagramId = used + 1;
    sender->split = split;
    sender->nextFragment = 0;
    send_fragments(sender);
    if (sender->nextFragment == 0 && sender->waiting == NULL) {
        // The first fragment was refused and nothing waits: No part of the
        // payload has left, so it is not a send and the id is still free.
        *nextDatagramId = used;
        return NM_UDP_TUNNEL_SEND_DROPPED;
    }
    if (used == NM_UDP_TUNNEL_MAX_DATAGRAM_ID) {
        return NM_UDP_TUNNEL_SEND_CLOSE_CONNECTION;
    }
    return NM_UDP_TUNNEL_SEND_OK;
}

/**
 * Send the fragments of the current payload which fit the free slots, wait
 * for slots for the rest.
 */
void send_fragments(struct nm_udp_tunnel_sender* sender)
{
    struct nc_datagram_connection* dc = sender->dc;
    size_t maxDatagramPayload = sender_max_payload(sender);
    while (sender->nextFragment < sender->split.fragmentCount && nc_datagram_send_capacity(dc) > 0) {
        size_t n = nm_udp_tunnel_write_fragment(&sender->split, sender->nextFragment, sender->packet, maxDatagramPayload);
        if (n == 0 || nc_datagram_send(dc, sender->port, sender->packet, n) != NABTO_EC_OK) {
            // The rest of the payload cannot be reassembled anyway.
            break;
        }
        sender->nextFragment++;
    }
    if (sender->nextFragment < sender->split.fragmentCount && nc_datagram_send_capacity(dc) == 0 && sender->waiting != NULL) {
        nc_datagram_wait_for_capacity(dc, &sender->capacityWaiter);
        return;
    }
    np_free(sender->waiting);
    sender->waiting = NULL;
    memset(&sender->split, 0, sizeof(sender->split));
}

void sender_capacity(void* userData)
{
    struct nm_udp_tunnel_sender* sender = userData;
    if (sender->waiting != NULL) {
        send_fragments(sender);
    }
}

np_error_code nm_udp_tunnel_flow_start(struct nm_udp_tunnels* tunnels, struct nm_udp_tunnel_service* service, struct nm_udp_tunnel_connection* connection, struct nc_client_connection* clientConnection, size_t peerMaxDatagramSize, struct nc_coap_server_request* request)
{
    struct np_platform* pl = tunnels->device->pl;
    struct nm_udp_tunnel_flow* flow = np_calloc(1, sizeof(struct nm_udp_tunnel_flow));
    if (flow == NULL) {
        return NABTO_EC_OUT_OF_MEMORY;
    }
    // From here on the flow is freed when the reference is released.
    np_ref_init(&flow->ref, &pl->refTracker, &flow_release);
    flow->tunnels = tunnels;
    flow->pl = pl;
    flow->state = NM_UDP_TUNNEL_FLOW_BINDING;
    flow->service = service;
    flow->connection = connection;
    flow->clientConnection = clientConnection;
    flow->connectionRef = connection->connectionRef;
    flow->serviceEndpoint.ip = service->address;
    flow->serviceEndpoint.port = service->port;
    flow->peerMaxDatagramSize = peerMaxDatagramSize;
    flow->idleTimeoutMs = tunnels->idleTimeoutMs;
    flow->maxDatagramSize = tunnels->maxDatagramSize;
    flow->fragmentThreshold = tunnels->fragmentThreshold;
    nm_udp_tunnel_reassembler_init(&flow->reassembler, flow->maxDatagramSize);
    nm_udp_tunnel_sender_init(&flow->sender);

    // Udp payloads from the service are limited by both ends, one more byte
    // shows that a packet was larger and truncated by the socket.
    size_t limit = peerMaxDatagramSize < flow->maxDatagramSize ? peerMaxDatagramSize : flow->maxDatagramSize;
    flow->recvBufferSize = limit + 1;

    struct np_event_queue* eq = &pl->eq;
    np_error_code ec = NABTO_EC_OK;
    flow->serviceType = nn_strdup(service->type, np_allocator_get());
    flow->recvBuffer = np_calloc(1, flow->recvBufferSize);
    if (flow->serviceType == NULL || flow->recvBuffer == NULL) {
        ec = NABTO_EC_OUT_OF_MEMORY;
    }
    if (ec == NABTO_EC_OK) {
        ec = np_completion_event_init(eq, &flow->bindEvent, &bound, flow, &flow->ref);
    }
    if (ec == NABTO_EC_OK) {
        ec = np_completion_event_init(eq, &flow->recvWaitEvent, &recv_ready, flow, &flow->ref);
    }
    if (ec == NABTO_EC_OK) {
        ec = np_completion_event_init(eq, &flow->sendEvent, &sent, flow, &flow->ref);
    }
    if (ec == NABTO_EC_OK) {
        ec = np_event_queue_create_event(eq, &timer_event, flow, &flow->timer);
    }
    if (ec == NABTO_EC_OK) {
        ec = np_udp_create(&pl->udp, &flow->socket);
    }
    if (ec != NABTO_EC_OK) {
        flow->state = NM_UDP_TUNNEL_FLOW_CLOSED;
        np_ref_put(&flow->ref);
        return ec;
    }
    flow->createRequest = request;
    nn_llist_append(&tunnels->flows, &flow->flowsNode, flow);
    np_udp_async_bind_port(&pl->udp, flow->socket, 0, &flow->bindEvent);
    return NABTO_EC_OK;
}

void nm_udp_tunnel_flow_close(struct nm_udp_tunnel_flow* flow, const char* reason)
{
    if (flow->state == NM_UDP_TUNNEL_FLOW_CLOSED) {
        return;
    }
    if (flow->state == NM_UDP_TUNNEL_FLOW_OPEN) {
        NABTO_LOG_INFO(LOG, "Udp tunnel flow closed, port: %" NABTO_LOG_PRIu64 ", reason: %s", flow->listener.port, reason);
    }
    flow->state = NM_UDP_TUNNEL_FLOW_CLOSED;
    if (flow->createRequest != NULL) {
        nc_coap_server_send_error_response(flow->createRequest, (nabto_coap_code)(NABTO_COAP_CODE(5,03)), NULL);
        nc_coap_server_request_free(flow->createRequest);
        flow->createRequest = NULL;
    }
    nm_udp_tunnel_sender_deinit(&flow->sender);
    nc_datagram_listener_remove(&flow->listener);
    nn_llist_erase_node(&flow->flowsNode);
    np_event_queue_cancel_event(&flow->pl->eq, flow->timer);
    // Resolves the outstanding operations on the socket.
    np_udp_destroy(&flow->pl->udp, flow->socket);
    flow->socket = NULL;
    flow->service = NULL;
    flow->connection = NULL;
    flow->clientConnection = NULL;
    nm_udp_tunnel_reassembler_deinit(&flow->reassembler);
    np_ref_put(&flow->ref);
}

void flow_release(struct np_ref* ref)
{
    struct nm_udp_tunnel_flow* flow = np_ref_container(ref, struct nm_udp_tunnel_flow, ref);
    if (flow->socket != NULL) {
        // Start failed before the flow was added.
        np_udp_destroy(&flow->pl->udp, flow->socket);
    }
    while (flow->sendQueue != NULL) {
        struct nm_udp_tunnel_service_send* s = flow->sendQueue;
        flow->sendQueue = s->next;
        np_free(s);
    }
    np_completion_event_deinit(&flow->bindEvent);
    np_completion_event_deinit(&flow->recvWaitEvent);
    np_completion_event_deinit(&flow->sendEvent);
    if (flow->timer != NULL) {
        np_event_queue_destroy_event(&flow->pl->eq, flow->timer);
    }
    nm_udp_tunnel_reassembler_deinit(&flow->reassembler);
    nm_udp_tunnel_sender_deinit(&flow->sender);
    np_free(flow->recvBuffer);
    np_free(flow->serviceType);
    np_free(flow);
}

/**
 * Whether the port is the port of a udp tunnel service of the device, the
 * one of the flow included, which may have been removed since.
 */
bool is_service_port(struct nm_udp_tunnel_flow* flow, uint16_t port)
{
    if (port == flow->serviceEndpoint.port) {
        return true;
    }
    struct nm_udp_tunnel_service* service = NULL;
    NN_LLIST_FOREACH(service, &flow->tunnels->services) {
        if (service->port == port) {
            return true;
        }
    }
    return false;
}

void bound(np_error_code ec, void* userData)
{
    struct nm_udp_tunnel_flow* flow = userData;
    if (flow->state != NM_UDP_TUNNEL_FLOW_BINDING) {
        return;
    }
    struct nc_coap_server_request* request = flow->createRequest;
    flow->createRequest = NULL;
    if (ec == NABTO_EC_OK && is_service_port(flow, np_udp_get_local_port(&flow->pl->udp, flow->socket))) {
        // The OS picks the port. When a service is not running it can pick
        // the port of that service, if that is one it hands out. On the
        // port of its own service the flow would get its own packets back
        // and send them to the client as replies of the service, and on
        // the port of any service it would keep that service from
        // starting. The flow is refused as for a host without a free port,
        // the next payload of the client asks again.
        ec = NABTO_EC_ADDRESS_IN_USE;
    }
    if (ec == NABTO_EC_OK) {
        ec = nc_datagram_listen(&flow->clientConnection->datagrams, &flow->listener, &datagram_received, flow);
    }
    if (ec == NABTO_EC_OK) {
        ec = nm_udp_tunnel_sender_open(&flow->sender, &flow->clientConnection->datagrams, flow->listener.port, &flow->connection->nextDatagramId, flow->peerMaxDatagramSize, flow->fragmentThreshold);
    }
    if (ec != NABTO_EC_OK) {
        NABTO_LOG_ERROR(LOG, "Could not create a udp tunnel flow: %s", np_error_code_to_string(ec));
        //NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange) coap codes are any uint16_t
        nabto_coap_code code = nm_udp_tunnel_is_capacity_error(ec) ? (nabto_coap_code)(NABTO_COAP_CODE(4,29)) : (nabto_coap_code)(NABTO_COAP_CODE(5,00));
        nc_coap_server_send_error_response(request, code, NULL);
        nc_coap_server_request_free(request);
        nm_udp_tunnel_flow_close(flow, "failed");
        return;
    }
    if (!nm_udp_tunnel_coap_respond_flow_created(request, flow->listener.port, flow->maxDatagramSize, flow->idleTimeoutMs / 1000)) {
        // The client got 5.00 and does not know the port, the flow would
        // only hold its quota until the idle timeout.
        NABTO_LOG_ERROR(LOG, "Could not answer a udp tunnel flow creation");
        nm_udp_tunnel_flow_close(flow, "failed");
        return;
    }
    flow->state = NM_UDP_TUNNEL_FLOW_OPEN;
    NABTO_LOG_INFO(LOG, "Udp tunnel flow created, service: %s, port: %" NABTO_LOG_PRIu64 ", connection: %" NABTO_LOG_PRIu64,
                   flow->service->id, flow->listener.port, flow->connectionRef);

    uint32_t now = np_timestamp_now_ms(&flow->pl->timestamp);
    flow->lastActivity = now;
    schedule_timer(flow, now);
    start_recv(flow);
}

void start_recv(struct nm_udp_tunnel_flow* flow)
{
    np_udp_async_recv_wait(&flow->pl->udp, flow->socket, &flow->recvWaitEvent);
}

void recv_ready(np_error_code ec, void* userData)
{
    struct nm_udp_tunnel_flow* flow = userData;
    if (flow->state != NM_UDP_TUNNEL_FLOW_OPEN) {
        return;
    }
    if (ec != NABTO_EC_OK) {
        nm_udp_tunnel_flow_close(flow, "socket error");
        return;
    }
    // A failed read loses one packet and never closes the flow. Winsock
    // fails the read of a datagram larger than the buffer with WSAEMSGSIZE
    // and reports an ICMP port unreachable on the next read, both are
    // socket errors of the platform which consume what they report. A
    // socket which is gone fails the wait above.
    for (int i = 0; i < NM_UDP_TUNNEL_MAX_READS && flow->state == NM_UDP_TUNNEL_FLOW_OPEN; i++) {
        struct np_udp_endpoint ep;
        size_t length = 0;
        ec = np_udp_recv_from(&flow->pl->udp, flow->socket, &ep, flow->recvBuffer, flow->recvBufferSize, &length);
        if (ec == NABTO_EC_AGAIN) {
            break;
        }
        if (ec != NABTO_EC_OK) {
            NABTO_LOG_TRACE(LOG, "A read from the udp tunnel service socket failed, the packet is lost");
            continue;
        }
        from_service(flow, &ep, length);
    }
    if (flow->state == NM_UDP_TUNNEL_FLOW_OPEN) {
        start_recv(flow);
    }
}

void from_service(struct nm_udp_tunnel_flow* flow, struct np_udp_endpoint* ep, size_t length)
{
    if (!endpoint_equal(ep, &flow->serviceEndpoint)) {
        // Only packets from the service are accepted on the socket.
        return;
    }
    if (length >= flow->recvBufferSize) {
        NABTO_LOG_TRACE(LOG, "Dropped a udp packet from the service which is larger than %u bytes", (unsigned)(flow->recvBufferSize - 1));
        return;
    }
    enum nm_udp_tunnel_send_result r = nm_udp_tunnel_sender_send(&flow->sender, flow->recvBuffer, length);
    if (r == NM_UDP_TUNNEL_SEND_OK) {
        flow->lastActivity = np_timestamp_now_ms(&flow->pl->timestamp);
    } else if (r == NM_UDP_TUNNEL_SEND_CLOSE_CONNECTION) {
        NABTO_LOG_INFO(LOG, "The datagramIds of the connection are used up, closing it");
        // The connection closed event closes the flows of the connection.
        nc_client_connection_close_connection(flow->clientConnection);
    }
}

void datagram_received(const uint8_t* payload, size_t length, void* userData)
{
    struct nm_udp_tunnel_flow* flow = userData;
    if (flow->state != NM_UDP_TUNNEL_FLOW_OPEN) {
        return;
    }
    uint32_t now = np_timestamp_now_ms(&flow->pl->timestamp);
    flow->lastActivity = now;
    nm_udp_tunnel_reassembler_handle(&flow->reassembler, payload, length, now, &to_service, flow);
    schedule_timer(flow, now);
}

void to_service(const uint8_t* payload, size_t length, void* userData)
{
    struct nm_udp_tunnel_flow* flow = userData;
    if (flow->sendQueueLength >= NM_UDP_TUNNEL_MAX_SERVICE_SEND_QUEUE) {
        return;
    }
    // data[1] holds the first byte, an empty payload uses it as padding.
    struct nm_udp_tunnel_service_send* s = np_calloc(1, sizeof(struct nm_udp_tunnel_service_send) + length);
    if (s == NULL) {
        return;
    }
    s->length = length;
    if (length > 0) {
        memcpy(s->data, payload, length);
    }
    struct nm_udp_tunnel_service_send** tail = &flow->sendQueue;
    while (*tail != NULL) {
        tail = &(*tail)->next;
    }
    *tail = s;
    flow->sendQueueLength++;
    if (flow->sendQueueLength == 1) {
        start_send(flow);
    }
}

void start_send(struct nm_udp_tunnel_flow* flow)
{
    struct nm_udp_tunnel_service_send* s = flow->sendQueue;
    // The endpoint is copied by the socket, the buffer stays in the queue
    // until the send has completed.
    flow->sendEndpoint = flow->serviceEndpoint;
    np_udp_async_send_to(&flow->pl->udp, flow->socket, &flow->sendEndpoint, s->data, (uint16_t)s->length, &flow->sendEvent);
}

void sent(np_error_code ec, void* userData)
{
    (void)ec;
    struct nm_udp_tunnel_flow* flow = userData;
    struct nm_udp_tunnel_service_send* s = flow->sendQueue;
    flow->sendQueue = s->next;
    flow->sendQueueLength--;
    np_free(s);
    if (flow->state != NM_UDP_TUNNEL_FLOW_OPEN) {
        return;
    }
    if (flow->sendQueue != NULL) {
        start_send(flow);
    }
}

void timer_event(void* userData)
{
    struct nm_udp_tunnel_flow* flow = userData;
    if (flow->state != NM_UDP_TUNNEL_FLOW_OPEN) {
        return;
    }
    uint32_t now = np_timestamp_now_ms(&flow->pl->timestamp);
    nm_udp_tunnel_reassembler_expire(&flow->reassembler, now);
    if (np_timestamp_difference(now, flow->lastActivity) >= (int32_t)flow->idleTimeoutMs) {
        nm_udp_tunnel_flow_close(flow, "idle timeout");
        return;
    }
    schedule_timer(flow, now);
}

/**
 * The timer fires at the idle deadline or when the oldest reassembly
 * expires, whichever is first.
 */
void schedule_timer(struct nm_udp_tunnel_flow* flow, uint32_t now)
{
    uint32_t deadline = flow->lastActivity + flow->idleTimeoutMs;
    uint32_t expiry = 0;
    if (nm_udp_tunnel_reassembler_next_expiry(&flow->reassembler, &expiry) && np_timestamp_difference(expiry, deadline) < 0) {
        deadline = expiry;
    }
    int32_t wait = np_timestamp_difference(deadline, now);
    if (wait < 0) {
        wait = 0;
    }
    np_event_queue_post_timed_event(&flow->pl->eq, flow->timer, (uint32_t)wait);
}

bool endpoint_equal(const struct np_udp_endpoint* a, const struct np_udp_endpoint* b)
{
    if (a->port != b->port) {
        return false;
    }
    struct np_ip_address ipA = a->ip;
    struct np_ip_address ipB = b->ip;
    if (np_ip_is_v4_mapped(&ipA)) {
        np_ip_convert_v4_mapped_to_v4(&a->ip, &ipA);
    }
    if (np_ip_is_v4_mapped(&ipB)) {
        np_ip_convert_v4_mapped_to_v4(&b->ip, &ipB);
    }
    if (ipA.type != ipB.type) {
        return false;
    }
    if (ipA.type == NABTO_IPV4) {
        return memcmp(ipA.ip.v4, ipB.ip.v4, 4) == 0;
    }
    return memcmp(ipA.ip.v6, ipB.ip.v6, 16) == 0;
}
