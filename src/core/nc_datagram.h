#ifndef NC_DATAGRAM_H_
#define NC_DATAGRAM_H_

#include <platform/np_dtls.h>
#include <platform/np_error_code.h>
#include <platform/np_platform.h>
#include <platform/np_ref.h>

#include <nn/llist.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Datagrams are an unreliable message transport inside a client connection,
 * see datagrams.md in the protocol documentation. Datagrams are the first
 * experimental feature of the protocol. A datagram packet is one DTLS
 * record:
 *
 *   uint8_t  applicationType (AT_EXPERIMENTAL, 0x06)
 *   uint16_t experimentalType (ET_DATAGRAM, 0x0001, big endian)
 *   varint62 datagramPort
 *   uint8_t  payload[]
 *
 * All functions are called from the event queue thread.
 */

/**
 * The application type and the experimental type in front of the port of a
 * datagram packet.
 */
#define NC_DATAGRAM_PREFIX_LENGTH 3

/**
 * The packet size of a connection is the largest DTLS plaintext a datagram
 * packet may use, the prefix and the port included. It is this value
 * unless a user of the connection raises it, see
 * nc_datagram_raise_packet_size, and it is never more than the capacity of
 * the connection: the communication buffer minus
 * NC_DATAGRAM_BUFFER_OVERHEAD. The default holds 1024 bytes of udp payload
 * in a udp tunnel datagram with the largest port: 1 byte application type,
 * 2 byte experimental type, 8 byte port and 1 byte tunnel flags.
 */
#define NC_DATAGRAM_DEFAULT_PACKET_SIZE 1036

/**
 * What a datagram packet needs in a communication buffer besides its DTLS
 * plaintext, as listed in datagrams.md: connection header 16, DTLS record
 * header 13, CCM explicit nonce 8 and the larger CCM tag of 16. The last 12
 * bytes are a margin for wolfSSL, which reserves room for a DTLS handshake
 * header when it computes the largest application data record for its mtu
 * (wolfSSL_GetMaxFragSize) and refuses a larger write. A build with a small
 * communication buffer gets a packet size below
 * NC_DATAGRAM_DEFAULT_PACKET_SIZE.
 */
#define NC_DATAGRAM_BUFFER_OVERHEAD (16 + 13 + 8 + 16 + 12)

/**
 * Datagrams which have been given to DTLS but are not yet sent, for each
 * connection. When this many are outstanding new datagrams are dropped.
 */
#define NC_DATAGRAM_MAX_QUEUED 16

/**
 * Dynamic ports are allocated from a counter which starts here and only
 * increments. Port 0 is not used. Ports 1 to 63 are reserved for application
 * listeners on fixed ports, they are the ports with a 1 byte varint62.
 */
#define NC_DATAGRAM_FIRST_DYNAMIC_PORT 64

/**
 * The largest dynamic port. Ports are carried as uint32 in CoAP payloads.
 * The constant is 64 bit as the port counter is, so that adding one to it
 * does not wrap where unsigned long is 32 bit, as on Windows.
 */
#define NC_DATAGRAM_MAX_DYNAMIC_PORT UINT64_C(0xFFFFFFFF)

/**
 * A port is a varint62 and port 0 is reserved.
 */
#define NC_DATAGRAM_MAX_PORT ((UINT64_C(1) << 62) - 1)

struct nc_datagram_connection;

/**
 * Called with the payload of a datagram for the port of a listener. The
 * payload is only valid during the call.
 */
typedef void (*nc_datagram_receive_callback)(const uint8_t* payload, size_t payloadLength, void* userData);

/**
 * Hands a datagram packet to DTLS. Same contract as
 * nc_client_connection_async_send_data: if NABTO_EC_OK is returned the
 * completion event of the send context is resolved exactly once.
 */
typedef np_error_code (*nc_datagram_sender)(struct np_dtls_send_context* sendCtx, void* senderData);

struct nc_datagram_listener {
    struct nn_llist_node listenersNode;
    struct nc_datagram_connection* dc;
    uint64_t port;
    nc_datagram_receive_callback cb;
    void* userData;
};

struct nc_datagram_send;

typedef void (*nc_datagram_capacity_callback)(void* userData);

/**
 * Waits for a free send slot on a connection, see
 * nc_datagram_wait_for_capacity.
 */
struct nc_datagram_capacity_waiter {
    struct nn_llist_node node;
    nc_datagram_capacity_callback cb;
    void* userData;
};

struct nc_datagram_connection {
    struct np_platform* pl;
    struct nn_llist listeners;
    uint64_t nextPort;
    // Datagrams given to the sender and not yet completed.
    size_t queued;
    // Send slots which are not in use, kept for reuse.
    struct nc_datagram_send* freeSends;
    nc_datagram_sender sender;
    void* senderData;
    // The owner of the completion events of the sends. It must keep this
    // structure alive until every send has completed.
    struct np_ref* owner;
    bool closed;
    // The packet size users of the connection have asked for, at least
    // NC_DATAGRAM_DEFAULT_PACKET_SIZE.
    size_t requestedPacketSize;
    // The communication buffer minus NC_DATAGRAM_BUFFER_OVERHEAD, 0 until
    // it is known.
    size_t capacity;
    // Waiting for a send slot, the first is told first.
    struct nn_llist capacityWaiters;
};

void nc_datagram_connection_init(struct nc_datagram_connection* dc, struct np_platform* pl, nc_datagram_sender sender, void* senderData, struct np_ref* owner);

/**
 * Stop the datagram layer of a connection. Listeners which are still
 * registered are removed without a callback. Sends which are outstanding
 * free their slot when they complete.
 */
void nc_datagram_connection_deinit(struct nc_datagram_connection* dc);

/**
 * Listen for datagrams on a new dynamic port. The port is stored in
 * listener->port. A port is never used again on the connection.
 *
 * @retval NABTO_EC_OK  The listener is added.
 * @retval NABTO_EC_INVALID_STATE  The connection is closed.
 * @retval NABTO_EC_OUT_OF_CONNECTIONS  The dynamic port space is exhausted.
 */
np_error_code nc_datagram_listen(struct nc_datagram_connection* dc, struct nc_datagram_listener* listener, nc_datagram_receive_callback cb, void* userData);

/**
 * Remove a listener. Datagrams for its port are dropped from now on.
 */
void nc_datagram_listener_remove(struct nc_datagram_listener* listener);

/**
 * The largest payload which can be sent to a port, maxDatagramPayload in the
 * protocol documentation: the packet size of the connection minus the
 * prefix and the port. The packet size is the requested packet
 * size or less if the communication buffer cannot hold that much plaintext.
 * It is 0 while no communication buffer can be allocated to learn its size.
 */
size_t nc_datagram_max_payload(struct nc_datagram_connection* dc, uint64_t port);

/**
 * Raise the requested packet size of the connection to at least packetSize.
 * The requested packet size never decreases, so users of the connection
 * which need different sizes each get at least what they asked for. The
 * packet size of the connection is still capped by its capacity, a user
 * reads nc_datagram_max_payload to learn what it may send.
 */
void nc_datagram_raise_packet_size(struct nc_datagram_connection* dc, size_t packetSize);

/**
 * The number of datagrams which can be sent right now before the send queue
 * is full.
 */
size_t nc_datagram_send_capacity(struct nc_datagram_connection* dc);

void nc_datagram_capacity_waiter_init(struct nc_datagram_capacity_waiter* waiter, nc_datagram_capacity_callback cb, void* userData);

/**
 * Be told when a send slot is free. The waiter is told once, from the
 * completion of a send, and has to wait again for more. When a slot frees
 * the waiters are told in the order they started waiting until the slots
 * are used, each at most once per freed slot. A waiter which waits again
 * from its callback goes to the end of the queue. Waiting while waiting
 * keeps the place. The waiters are dropped without a call when the
 * connection is deinitialized.
 */
void nc_datagram_wait_for_capacity(struct nc_datagram_connection* dc, struct nc_datagram_capacity_waiter* waiter);

/**
 * Stop waiting. Allowed when the waiter is not waiting.
 */
void nc_datagram_capacity_waiter_remove(struct nc_datagram_capacity_waiter* waiter);

/**
 * Send a datagram. The payload is copied.
 *
 * @retval NABTO_EC_OK  The datagram is queued.
 * @retval NABTO_EC_INVALID_ARGUMENT  The payload is larger than
 *         nc_datagram_max_payload. Nothing is sent, it is never truncated.
 * @retval NABTO_EC_FAILED_TO_SEND_PACKET  The send queue is full or the
 *         sender refused the packet. The datagram is dropped.
 * @retval NABTO_EC_INVALID_STATE  The connection is closed.
 * @retval NABTO_EC_OUT_OF_MEMORY
 */
np_error_code nc_datagram_send(struct nc_datagram_connection* dc, uint64_t port, const uint8_t* payload, size_t payloadLength);

/**
 * Handle a received datagram packet. The connection layer has checked the
 * application type and the experimental type, the buffer starts with the
 * port after them. Packets which cannot be parsed or are for a port without
 * a listener are dropped silently.
 */
void nc_datagram_handle_packet(struct nc_datagram_connection* dc, const uint8_t* buffer, size_t bufferSize);

#ifdef __cplusplus
} // extern c
#endif

#endif
