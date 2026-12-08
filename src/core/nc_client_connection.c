#include "nc_client_connection.h"
#include "nc_client_connection_dispatch.h"
#include "nc_device.h"
#include <nabto/nabto_device_config.h>

#include <core/nc_udp_dispatch.h>

#include <platform/np_allocator.h>
#include <platform/np_error_code.h>
#include <platform/np_logging.h>

#include <string.h>

#define LOG NABTO_LOG_MODULE_CLIENT_CONNECTION

np_error_code nc_client_connection_async_send_to_udp(uint8_t channelId,
                                                     uint8_t* buffer, uint16_t bufferSize,
                                                     struct np_completion_event* cb, void* listenerData);
// TODO remove unused MTU discovery code.
void nc_client_connection_mtu_discovered(const np_error_code ec, uint16_t mtu, void* data);

void nc_client_connection_handle_event(enum np_dtls_event event, void* data);
void nc_client_connection_handle_data(uint8_t channelId, uint64_t sequence,
                                      uint8_t* buffer, uint16_t bufferSize, void* data);

void nc_client_connection_handle_keep_alive(struct nc_client_connection* conn, uint8_t channelId, uint8_t* buffer, uint16_t bufferSize);
void nc_client_connection_keep_alive_start(struct nc_client_connection* conn);
void nc_client_connection_keep_alive_wait(struct nc_client_connection* conn);
void nc_client_connection_keep_alive_event(void* data);
void nc_client_connection_keep_alive_send_req(struct nc_client_connection* ctx);
void nc_client_connection_keep_alive_send_response(struct nc_client_connection* connection, uint8_t channelId, uint8_t* buffer, size_t length);
void nc_client_connection_keep_alive_packet_sent(const np_error_code ec, void* data);

static void nc_client_connection_release(struct np_ref* ref);
static np_error_code nc_client_connection_datagram_sender(struct np_dtls_send_context* sendCtx, void* senderData);

np_error_code nc_client_connection_init(struct np_platform* pl, struct nc_client_connection* conn,
                                        struct nc_client_connection_dispatch_context* dispatch,
                                        struct nc_device_context* device,
                                        struct nc_udp_dispatch_context* sock, struct np_udp_endpoint* ep,
                                        uint8_t* buffer, uint16_t bufferSize)
{
    memset(conn, 0, sizeof(struct nc_client_connection));
    // From here on nc_client_connection_destroy_connection frees the
    // connection, also if init fails.
    np_ref_init(&conn->ref, &pl->refTracker, &nc_client_connection_release);
    conn->pl = pl;
    conn->streamManager = &device->streamManager;
    conn->dispatch = dispatch;
    nn_llist_node_init(&conn->connectionsNode);
    conn->device = device;
    conn->parent = nc_connections_connection_from_client_connection(&device->connections, conn);
    // An outstanding datagram send holds a reference through its completion
    // event.
    nc_datagram_connection_init(&conn->datagrams, pl, &nc_client_connection_datagram_sender, conn, &conn->ref);
    if (bufferSize < 16) {
        NABTO_LOG_ERROR(LOG, "Creating a new client connection but the provided buffer is too small");
        return NABTO_EC_FAILED;
    }
    memcpy(conn->id.id, buffer, 16);
    conn->currentChannel.sock = sock;
    conn->currentChannel.ep = *ep;
    conn->currentChannel.channelId = conn->id.id[15];
    conn->alternativeChannel = conn->currentChannel;

    np_error_code ec = nc_keep_alive_init(&conn->keepAlive, conn->pl, &nc_client_connection_keep_alive_event, conn);
    if (ec != NABTO_EC_OK) {
        return ec;
    }

    ec = np_completion_event_init(&pl->eq, &conn->keepAliveSendCtx.ev, &nc_keep_alive_packet_sent, &conn->keepAlive, &conn->ref);
    if (ec != NABTO_EC_OK) {
        return ec;
    }

#if defined(NABTO_DEVICE_DTLS_CLIENT_ONLY)
    ec = pl->dtlsC.create_client_connection(pl, &conn->dtls,
                                            &nc_client_connection_async_send_to_udp,
                                            &nc_client_connection_handle_data,
                                            &nc_client_connection_handle_event, conn);
#else
    ec = pl->dtlsS.create_connection(device->dtlsServer, &conn->dtls,
                                     &nc_client_connection_async_send_to_udp,
                                     &nc_client_connection_handle_data,
                                     &nc_client_connection_handle_event, conn);
#endif
    if (ec != NABTO_EC_OK) {
        NABTO_LOG_ERROR(LOG, "Failed to create DTLS connection");
        return ec;
    }
    return ec;
}

np_error_code nc_client_connection_start(struct nc_client_connection* connection, uint8_t* buffer, size_t bufferSize)
{
    struct np_platform* pl = connection->pl;
#if defined(NABTO_DEVICE_DTLS_CLIENT_ONLY)
    np_error_code ec = pl->dtlsC.connect(connection->dtls);
#else
    // Remove connection ID before passing packet to DTLS
    uint8_t* start = buffer + 16;
    bufferSize = bufferSize-16;
    np_error_code ec = pl->dtlsS.handle_packet(pl, connection->dtls, connection->currentChannel.channelId, start, (uint16_t)bufferSize);
#endif
    return ec;
}

np_error_code nc_client_connection_handle_packet(struct np_platform* pl, struct nc_client_connection* conn,
                                                 struct nc_udp_dispatch_context* sock, struct np_udp_endpoint* ep,
                                                 uint8_t* buffer, uint16_t bufferSize)
{
    uint8_t* start = buffer;

    uint8_t channelId = *(start+15);

    // Anyone who knows the connection id can send a packet with it, so the
    // endpoint the packet came from is not used before DTLS has
    // authenticated the packet. nc_client_connection_handle_data is called
    // from handle_packet below for each authenticated record.
    conn->receivedChannel.channelId = channelId;
    conn->receivedChannel.ep = *ep;
    conn->receivedChannel.sock = sock;
    conn->hasReceivedChannel = true;
    // The connection can be destroyed from a callback called by the DTLS
    // module.
    np_ref_get(&conn->ref);

    // Remove connection ID before passing packet to DTLS
    memmove(start, start+16, bufferSize-16);
    bufferSize = bufferSize-16;
#if defined(NABTO_DEVICE_DTLS_CLIENT_ONLY)
    np_error_code ec = pl->dtlsC.handle_packet(conn->dtls, channelId, buffer, bufferSize);
#else
    // Pass the channel the packet came on. The DTLS module gives it back to
    // nc_client_connection_handle_data, which moves the connection to that
    // channel if the packet is newer application data.
    np_error_code ec = pl->dtlsS.handle_packet(conn->pl, conn->dtls, channelId, buffer, bufferSize);
#endif
    conn->hasReceivedChannel = false;
    np_ref_put(&conn->ref);
    return ec;
}

void nc_client_connection_close_connection(struct nc_client_connection* conn)
{
#if defined(NABTO_DEVICE_DTLS_CLIENT_ONLY)
    conn->pl->dtlsC.async_close(conn->dtls);
#else
    conn->pl->dtlsS.async_close(conn->pl, conn->dtls, NULL);
#endif
}

void nc_client_connection_destroy_connection(struct nc_client_connection* conn)
{
    struct np_platform* pl = conn->pl;
    NABTO_LOG_INFO(LOG, "Client <-> Device connection: %" NABTO_LOG_PRIu64 " closed.", conn->parent->connectionRef);
    nc_client_connection_event_listener_notify(conn, NC_CONNECTION_EVENT_CLOSED);
    nc_keep_alive_deinit(&conn->keepAlive);
    nc_coap_server_remove_connection(&conn->device->coapServer, conn->parent);
    nc_stream_manager_remove_connection(conn->streamManager, conn->parent);
    nc_datagram_connection_deinit(&conn->datagrams);

    // The DTLS connection resolves a queued keep alive send, and is freed
    // when its outstanding UDP send, if any, has completed.
#if defined(NABTO_DEVICE_DTLS_CLIENT_ONLY)
    pl->dtlsC.destroy_connection(conn->dtls);
#else
    pl->dtlsS.destroy_connection(conn->dtls);
#endif
    conn->dtls = NULL;
    // this frees the parent connection.
    nc_client_connection_dispatch_close_connection(conn->dispatch, conn);
    conn->parent = NULL;
    np_ref_put(&conn->ref);
}

void nc_client_connection_release(struct np_ref* ref)
{
    struct nc_client_connection* conn = np_ref_container(ref, struct nc_client_connection, ref);
    np_completion_event_deinit(&conn->keepAliveSendCtx.ev);
    np_free(conn);
}

void nc_client_connection_handle_event(enum np_dtls_event event, void* data)
{
    struct nc_client_connection* conn = (struct nc_client_connection*)data;
    if (event == NP_DTLS_EVENT_CLOSED) {
        nc_client_connection_destroy_connection(conn);
    } else if (event == NP_DTLS_EVENT_HANDSHAKE_COMPLETE) {
        // test fingerprint
        // if ok try to assign user to connection.
        // if fail, reject the connection.
        //conn->pl->dtlsS.async_discover_mtu(conn->pl, conn->dtls, &nc_client_connection_mtu_discovered, conn);
        nc_client_connection_keep_alive_start(conn);
        nc_client_connection_event_listener_notify(conn, NC_CONNECTION_EVENT_OPENED);
    }
}

// handle data from the dtls module
void nc_client_connection_handle_data(uint8_t channelId, uint64_t sequence,
                                      uint8_t* buffer, uint16_t bufferSize, void* data)
{
    struct nc_client_connection* conn = (struct nc_client_connection*)data;
    uint8_t applicationType = 0;

    applicationType = *(buffer);

    // DTLS has authenticated the packet, so the endpoint it came from can be
    // used for the channel it came on. The DTLS module can also give data to
    // this function outside handle_packet, then the endpoint is not known
    // and the channels are not changed.
    if (conn->hasReceivedChannel && conn->receivedChannel.channelId == channelId) {
        if (channelId == conn->currentChannel.channelId) {
            // Not a new channel, but the client's ip or the socket used on
            // the channel can have changed, e.g. by a NAT rebinding.
            conn->currentChannel.ep = conn->receivedChannel.ep;
            conn->currentChannel.sock = conn->receivedChannel.sock;
        } else {
            // A keep alive on another channel is answered on it but does not
            // change the current channel. Other data newer than what has been
            // seen moves the connection to the channel below.
            conn->alternativeChannel = conn->receivedChannel;
        }
    }

    // if the packet received is not a keep alive poacket and the
    // sequence number is larger than a previous seen sequence number
    // then we should switch to the new channel if that channel is
    // different from the current channel in use.

    if (applicationType != AT_KEEP_ALIVE) {
        if (sequence > conn->currentMaxSequence) {
            conn->currentMaxSequence = sequence;
            if (conn->currentChannel.channelId != channelId && conn->alternativeChannel.channelId == channelId) {
                conn->currentChannel = conn->alternativeChannel;
                nc_client_connection_event_listener_notify(conn, NC_CONNECTION_EVENT_CHANNEL_CHANGED);
            }
        }
    }


    if (applicationType == AT_STREAM) {
        //NABTO_LOG_TRACE(LOG, "Received stream packet");
        nc_stream_manager_handle_packet(conn->streamManager, conn, buffer, bufferSize);
    } else if (applicationType >= AT_COAP_START && applicationType <= AT_COAP_END) {
        //NABTO_LOG_TRACE(LOG, "Received COAP packet");
        nc_coap_server_handle_packet(&conn->device->coapServer, conn, buffer, bufferSize);
    } else if (applicationType == AT_KEEP_ALIVE) {
        //NABTO_LOG_TRACE(LOG, "Received KeepAlive packet");
        nc_client_connection_handle_keep_alive(conn, channelId, buffer, bufferSize);
    } else if (applicationType == AT_EXPERIMENTAL) {
        nc_client_connection_handle_experimental(conn, buffer, bufferSize);
    } else {
        NABTO_LOG_ERROR(LOG, "unknown application data type: %u", applicationType);
    }
}

void nc_client_connection_handle_experimental(struct nc_client_connection* conn, const uint8_t* buffer, uint16_t bufferSize)
{
    if (bufferSize < 3) {
        NABTO_LOG_TRACE(LOG, "Dropped an experimental record without an experimental type");
        return;
    }
    uint16_t experimentalType = (uint16_t)((buffer[1] << 8) | buffer[2]);
    if (experimentalType == ET_DATAGRAM) {
        nc_datagram_handle_packet(&conn->datagrams, buffer + 3, (size_t)bufferSize - 3);
    } else {
        NABTO_LOG_TRACE(LOG, "Dropped an experimental record of unknown type %u", experimentalType);
    }
}

void nc_client_connection_handle_keep_alive(struct nc_client_connection* conn, uint8_t channelId, uint8_t* buffer, uint16_t bufferSize)
{
    uint8_t* start = buffer;
    if (bufferSize < 2) {
        return;
    }
    uint8_t contentType = start[1];
    if (contentType == CT_KEEP_ALIVE_REQUEST) {
        nc_client_connection_keep_alive_send_response(conn, channelId, start, bufferSize);
    } else if (contentType == CT_KEEP_ALIVE_RESPONSE) {
        // Do nothing, the fact that we did get a packet increases the vital counters.
    }
}

void nc_client_connection_keep_alive_start(struct nc_client_connection* ctx)
{
    nc_keep_alive_wait(&ctx->keepAlive);
}

void nc_client_connection_keep_alive_event(void* data)
{
    struct nc_client_connection* ctx = (struct nc_client_connection*)data;
    struct np_platform* pl = ctx->pl;

    uint32_t recvCount = 0;
    uint32_t sentCount = 0;

#if defined(NABTO_DEVICE_DTLS_CLIENT_ONLY)
    pl->dtlsC.get_packet_count(ctx->dtls, &recvCount, &sentCount);
#else
    pl->dtlsS.get_packet_count(ctx->dtls, &recvCount, &sentCount);
#endif
    enum nc_keep_alive_action action = nc_keep_alive_should_send(&ctx->keepAlive, recvCount, sentCount);
    switch(action) {
        case DO_NOTHING:
            nc_keep_alive_wait(&ctx->keepAlive);
            break;
        case SEND_KA:
            nc_client_connection_keep_alive_send_req(ctx);
            nc_keep_alive_wait(&ctx->keepAlive);
            break;
        case KA_TIMEOUT:
            NABTO_LOG_INFO(LOG, "Closed connection because of keep alive timeout.");
            nc_client_connection_close_connection(ctx);
            break;
    }
}

static np_error_code send_keep_alive(struct nc_client_connection* ctx, struct np_dtls_send_context* sendCtx)
{
#if defined(NABTO_DEVICE_DTLS_CLIENT_ONLY)
    return ctx->pl->dtlsC.async_send_data(ctx->dtls, sendCtx);
#else
    return ctx->pl->dtlsS.async_send_data(ctx->pl, ctx->dtls, sendCtx);
#endif
}

void nc_client_connection_keep_alive_send_req(struct nc_client_connection* ctx)
{
    struct np_dtls_send_context* sendCtx = &ctx->keepAliveSendCtx;

    nc_keep_alive_create_request(&ctx->keepAlive, &sendCtx->buffer, &sendCtx->bufferSize);
    sendCtx->channelId = ctx->currentChannel.channelId;
    if (send_keep_alive(ctx, sendCtx) != NABTO_EC_OK) {
        // The completion event is only resolved for accepted packets.
        nc_keep_alive_packet_sent(NABTO_EC_FAILED, &ctx->keepAlive);
    }
}

void nc_client_connection_keep_alive_send_response(struct nc_client_connection* ctx, uint8_t channelId, uint8_t* buffer, size_t length)
{
    struct np_dtls_send_context* sendCtx = &ctx->keepAliveSendCtx;
    if(nc_keep_alive_handle_request(&ctx->keepAlive, buffer, length, &sendCtx->buffer, &sendCtx->bufferSize)) {
        sendCtx->channelId = channelId;
        if (send_keep_alive(ctx, sendCtx) != NABTO_EC_OK) {
            nc_keep_alive_packet_sent(NABTO_EC_FAILED, &ctx->keepAlive);
        }
    }
}

void nc_client_connection_dtls_closed_cb(const np_error_code ec, void* data)
{
    (void)ec;
    struct nc_client_connection* cc =  (struct nc_client_connection*)data;
    nc_client_connection_destroy_connection(cc);
}

np_error_code nc_client_connection_datagram_sender(struct np_dtls_send_context* sendCtx, void* senderData)
{
    struct nc_client_connection* conn = (struct nc_client_connection*)senderData;
    return nc_client_connection_async_send_data(conn, sendCtx);
}

np_error_code nc_client_connection_async_send_data(
    struct nc_client_connection* conn, struct np_dtls_send_context* sendCtx)
{
#if defined(NABTO_DEVICE_DTLS_CLIENT_ONLY)
    return conn->pl->dtlsC.async_send_data(conn->dtls, sendCtx);
#else
    return conn->pl->dtlsS.async_send_data(conn->pl, conn->dtls, sendCtx);
#endif
}

#if defined(NABTO_DEVICE_DTLS_CLIENT_ONLY)
struct np_dtls_cli_connection* nc_client_connection_get_dtls_connection(struct nc_client_connection* conn)
#else
struct np_dtls_srv_connection* nc_client_connection_get_dtls_connection(struct nc_client_connection* conn)
#endif
{
    return conn->dtls;
}

np_error_code nc_client_connection_async_send_to_udp(uint8_t channel,
                                                     uint8_t* buffer, uint16_t bufferSize,
                                                     struct np_completion_event* cb, void* listenerData)
{
    struct nc_client_connection* conn = (struct nc_client_connection*)listenerData;

    struct nc_connection_channel* ch = NULL;
    if (channel == conn->currentChannel.channelId || channel == NP_DTLS_CLI_DEFAULT_CHANNEL_ID) {
        ch = &conn->currentChannel;
    } else if (channel == conn->alternativeChannel.channelId) {
        ch = &conn->alternativeChannel;
    } else {
        NABTO_LOG_ERROR(LOG, "Trying to send on unknown channel ID %d", channel);
        return NABTO_EC_INVALID_STATE;
    }

    uint8_t* start = buffer;
    // The DTLS modules leave room for the header in the buffer.
    memmove(start+NP_DTLS_CONNECTION_ID_HEADER_SIZE, start, bufferSize);
    memcpy(start, conn->id.id, 15);
    *(start+15) = ch->channelId;
    bufferSize = bufferSize + NP_DTLS_CONNECTION_ID_HEADER_SIZE;

    // The DTLS connection's completion event is given directly to UDP. The
    // DTLS connection, and thereby the buffer, stays alive until UDP has
    // resolved it.
    nc_udp_dispatch_async_send_to(ch->sock, &ch->ep, start, bufferSize, cb);
    return NABTO_EC_OK;
}

void nc_client_connection_mtu_discovered(const np_error_code ec, uint16_t mtu, void* data)
{
    (void)data;
    if (ec != NABTO_EC_OK) {
        NABTO_LOG_INFO(LOG, "MTU discovery failed with %s. mtu is %u", np_error_code_to_string(ec), mtu);
    } else {
        NABTO_LOG_INFO(LOG, "MTU discovered to be %u", mtu);
    }
}

np_error_code nc_client_connection_get_client_fingerprint(struct nc_client_connection* conn, uint8_t* fp)
{
#if defined(NABTO_DEVICE_DTLS_CLIENT_ONLY)
    return conn->pl->dtlsC.get_fingerprint(conn->dtls, fp);
#else
    return conn->pl->dtlsS.get_fingerprint(conn->pl, conn->dtls, fp);
#endif
}

void nc_client_connection_event_listener_notify(struct nc_client_connection* conn, enum nc_connection_event event)
{
    nc_connection_events_listener_notify(conn->parent, event);
}
