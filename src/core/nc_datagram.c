#include "nc_datagram.h"
#include "nc_packet.h"
#include "nc_protocol_defines.h"

#include <platform/np_allocator.h>
#include <platform/np_completion_event.h>
#include <platform/np_logging.h>

#include <string.h>

#define LOG NABTO_LOG_MODULE_CONNECTION

/**
 * A datagram packet which has been given to the sender. The slot is owned by
 * the send until its completion event is resolved.
 */
struct nc_datagram_send {
    struct np_dtls_send_context ctx;
    struct nc_datagram_connection* dc;
    struct nc_datagram_send* nextFree;
    uint8_t buffer[NC_DATAGRAM_PACKET_SIZE];
};

static void datagram_sent(const np_error_code ec, void* userData);
static size_t port_length(uint64_t port);
static void notify_capacity(struct nc_datagram_connection* dc);

void nc_datagram_connection_init(struct nc_datagram_connection* dc, struct np_platform* pl, nc_datagram_sender sender, void* senderData, struct np_ref* owner)
{
    memset(dc, 0, sizeof(struct nc_datagram_connection));
    dc->pl = pl;
    nn_llist_init(&dc->listeners);
    nn_llist_init(&dc->capacityWaiters);
    dc->nextPort = NC_DATAGRAM_FIRST_DYNAMIC_PORT;
    dc->sender = sender;
    dc->senderData = senderData;
    dc->owner = owner;
}

void nc_datagram_connection_deinit(struct nc_datagram_connection* dc)
{
    if (dc->closed) {
        return;
    }
    dc->closed = true;
    while (!nn_llist_empty(&dc->listeners)) {
        struct nn_llist_iterator it = nn_llist_begin(&dc->listeners);
        struct nc_datagram_listener* listener = nn_llist_get_item(&it);
        nc_datagram_listener_remove(listener);
    }
    while (!nn_llist_empty(&dc->capacityWaiters)) {
        struct nn_llist_iterator it = nn_llist_begin(&dc->capacityWaiters);
        nn_llist_erase(&it);
    }
    nn_llist_deinit(&dc->capacityWaiters);
    while (dc->freeSends != NULL) {
        struct nc_datagram_send* send = dc->freeSends;
        dc->freeSends = send->nextFree;
        np_completion_event_deinit(&send->ctx.ev);
        np_free(send);
    }
    nn_llist_deinit(&dc->listeners);
}

np_error_code nc_datagram_listen(struct nc_datagram_connection* dc, struct nc_datagram_listener* listener, nc_datagram_receive_callback cb, void* userData)
{
    if (dc->closed) {
        return NABTO_EC_INVALID_STATE;
    }
    if (dc->nextPort > NC_DATAGRAM_MAX_DYNAMIC_PORT) {
        return NABTO_EC_OUT_OF_CONNECTIONS;
    }
    listener->dc = dc;
    listener->port = dc->nextPort;
    listener->cb = cb;
    listener->userData = userData;
    dc->nextPort++;
    nn_llist_append(&dc->listeners, &listener->listenersNode, listener);
    return NABTO_EC_OK;
}

void nc_datagram_listener_remove(struct nc_datagram_listener* listener)
{
    if (listener->dc == NULL) {
        return;
    }
    nn_llist_erase_node(&listener->listenersNode);
    listener->dc = NULL;
}

void nc_datagram_capacity_waiter_init(struct nc_datagram_capacity_waiter* waiter, nc_datagram_capacity_callback cb, void* userData)
{
    nn_llist_node_init(&waiter->node);
    waiter->cb = cb;
    waiter->userData = userData;
}

void nc_datagram_wait_for_capacity(struct nc_datagram_connection* dc, struct nc_datagram_capacity_waiter* waiter)
{
    if (dc->closed || nn_llist_node_in_list(&waiter->node)) {
        return;
    }
    nn_llist_append(&dc->capacityWaiters, &waiter->node, waiter);
}

void nc_datagram_capacity_waiter_remove(struct nc_datagram_capacity_waiter* waiter)
{
    if (nn_llist_node_in_list(&waiter->node)) {
        nn_llist_erase_node(&waiter->node);
    }
}

void notify_capacity(struct nc_datagram_connection* dc)
{
    // Only the waiters of this round, one which waits again is told in a
    // later round.
    size_t round = nn_llist_size(&dc->capacityWaiters);
    for (size_t i = 0; i < round && !dc->closed && nc_datagram_send_capacity(dc) > 0 && !nn_llist_empty(&dc->capacityWaiters); i++) {
        struct nn_llist_iterator it = nn_llist_begin(&dc->capacityWaiters);
        struct nc_datagram_capacity_waiter* waiter = nn_llist_get_item(&it);
        nn_llist_erase(&it);
        waiter->cb(waiter->userData);
    }
}

size_t port_length(uint64_t port)
{
    uint8_t buffer[8];
    return (size_t)(var_uint_write_forward(buffer, port) - buffer);
}

static size_t packet_size(struct nc_datagram_connection* dc)
{
    if (dc->packetSize == 0) {
        struct np_communication_buffer* buf = dc->pl->buf.allocate();
        if (buf == NULL) {
            return 0;
        }
        size_t size = dc->pl->buf.size(buf);
        dc->pl->buf.free(buf);
        size_t plaintext = size > NC_DATAGRAM_BUFFER_OVERHEAD ? size - NC_DATAGRAM_BUFFER_OVERHEAD : 0;
        dc->packetSize = plaintext < NC_DATAGRAM_PACKET_SIZE ? plaintext : NC_DATAGRAM_PACKET_SIZE;
    }
    return dc->packetSize;
}

size_t nc_datagram_max_payload(struct nc_datagram_connection* dc, uint64_t port)
{
    size_t size = packet_size(dc);
    size_t header = 1 + port_length(port);
    return size > header ? size - header : 0;
}

size_t nc_datagram_send_capacity(struct nc_datagram_connection* dc)
{
    if (dc->closed || dc->queued >= NC_DATAGRAM_MAX_QUEUED) {
        return 0;
    }
    return NC_DATAGRAM_MAX_QUEUED - dc->queued;
}

np_error_code nc_datagram_send(struct nc_datagram_connection* dc, uint64_t port, const uint8_t* payload, size_t payloadLength)
{
    if (dc->closed) {
        return NABTO_EC_INVALID_STATE;
    }
    if (payloadLength > nc_datagram_max_payload(dc, port)) {
        return NABTO_EC_INVALID_ARGUMENT;
    }
    if (dc->queued >= NC_DATAGRAM_MAX_QUEUED) {
        return NABTO_EC_FAILED_TO_SEND_PACKET;
    }

    struct nc_datagram_send* send = dc->freeSends;
    if (send != NULL) {
        dc->freeSends = send->nextFree;
    } else {
        send = np_calloc(1, sizeof(struct nc_datagram_send));
        if (send == NULL) {
            return NABTO_EC_OUT_OF_MEMORY;
        }
        np_error_code ec = np_completion_event_init(&dc->pl->eq, &send->ctx.ev, &datagram_sent, send, dc->owner);
        if (ec != NABTO_EC_OK) {
            np_free(send);
            return ec;
        }
        send->dc = dc;
    }
    send->nextFree = NULL;

    uint8_t* ptr = send->buffer;
    *ptr = AT_DATAGRAM;
    ptr++;
    ptr = var_uint_write_forward(ptr, port);
    if (payloadLength > 0) {
        memcpy(ptr, payload, payloadLength);
    }
    ptr += payloadLength;

    send->ctx.buffer = send->buffer;
    send->ctx.bufferSize = (uint16_t)(ptr - send->buffer);
    send->ctx.channelId = NP_DTLS_DEFAULT_CHANNEL_ID;

    np_error_code ec = dc->sender(&send->ctx, dc->senderData);
    if (ec != NABTO_EC_OK) {
        // The sender did not take the completion event.
        send->nextFree = dc->freeSends;
        dc->freeSends = send;
        return NABTO_EC_FAILED_TO_SEND_PACKET;
    }
    dc->queued++;
    return NABTO_EC_OK;
}

void datagram_sent(const np_error_code ec, void* userData)
{
    (void)ec;
    struct nc_datagram_send* send = userData;
    struct nc_datagram_connection* dc = send->dc;
    dc->queued--;
    if (dc->closed) {
        // The callback is running, so the event is no longer armed.
        np_completion_event_deinit(&send->ctx.ev);
        np_free(send);
        return;
    }
    send->nextFree = dc->freeSends;
    dc->freeSends = send;
    notify_capacity(dc);
}

void nc_datagram_handle_packet(struct nc_datagram_connection* dc, const uint8_t* buffer, size_t bufferSize)
{
    if (dc->closed || bufferSize < 1 || bufferSize > UINT16_MAX) {
        return;
    }
    uint64_t port = 0;
    uint8_t portLength = 0;
    // var_uint_read does not modify the buffer.
    if (!var_uint_read((uint8_t*)buffer + 1, (uint16_t)(bufferSize - 1), &port, &portLength)) {
        return;
    }
    const uint8_t* payload = buffer + 1 + portLength;
    size_t payloadLength = bufferSize - 1 - portLength;

    struct nc_datagram_listener* listener = NULL;
    NN_LLIST_FOREACH(listener, &dc->listeners)
    {
        if (listener->port == port) {
            listener->cb(payload, payloadLength, listener->userData);
            return;
        }
    }
    NABTO_LOG_TRACE(LOG, "Dropped a datagram for port %" NABTO_LOG_PRIu64 " which has no listener", port);
}
