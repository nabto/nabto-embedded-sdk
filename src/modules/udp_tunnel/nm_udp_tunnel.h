#ifndef NM_UDP_TUNNEL_H_
#define NM_UDP_TUNNEL_H_

#include "nm_udp_tunnel_codec.h"

#include <core/nc_client_connection.h>
#include <core/nc_connection_event.h>
#include <core/nc_datagram.h>
#include <platform/interfaces/np_udp.h>
#include <platform/np_completion_event.h>
#include <platform/np_platform.h>
#include <platform/np_ref.h>

#include <nn/llist.h>
#include <nn/string_int_map.h>
#include <nn/string_map.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Udp tunnels, see udp_tunnels.md in the protocol documentation. A service
 * is a host and udp port on the device side. A flow tunnels the packets of
 * one udp source on the client side to a service, it has its own udp socket
 * on the device and its own datagram port on the connection.
 */

struct nc_device_context;
struct nc_coap_server_resource;
struct nc_coap_server_request;

/**
 * The largest udp payload the device receives on a flow, the device's
 * MaxDatagramSize, by default and at most. The device also limits what it
 * reads from a service to this value, as a memory bound.
 */
#define NM_UDP_TUNNEL_DEFAULT_MAX_DATAGRAM_SIZE 2048
#define NM_UDP_TUNNEL_MAX_MAX_DATAGRAM_SIZE 65507

/**
 * The fragment threshold is the largest udp payload a flow sends to the
 * client in one datagram, a larger payload is fragmented. No datagram of a
 * flow, fragment or not, carries more than the threshold plus 1 bytes of
 * tunnel data, the flags included. The threshold does not depend on the
 * length of the datagram port, so a flow raises the packet size of its
 * connection to the threshold plus NM_UDP_TUNNEL_PACKET_OVERHEAD. If the
 * connection cannot carry that much, the flow fragments to what it can.
 */
#define NM_UDP_TUNNEL_DEFAULT_FRAGMENT_THRESHOLD 1024

/**
 * What a datagram packet holds besides the udp payload of an unfragmented
 * tunnel datagram: 1 byte application type, 2 byte experimental type, up to
 * 8 bytes port and 1 byte flags.
 */
#define NM_UDP_TUNNEL_PACKET_OVERHEAD (NC_DATAGRAM_PREFIX_LENGTH + 8 + 1)

/**
 * No fragment threshold is larger than this, also in a build with a large
 * communication buffer: A client receives at most 1447 bytes of datagram
 * content, a dtls record has its own limit and a larger packet does not fit
 * in a 1500 byte network packet either.
 */
#define NM_UDP_TUNNEL_FRAGMENT_THRESHOLD_LIMIT 1423

/**
 * The flows on the device, across all services and connections.
 */
#define NM_UDP_TUNNEL_DEFAULT_MAX_FLOWS 32

/**
 * The longest service id in bytes. The id is one CoAP path segment and a
 * client does not open a longer id.
 */
#define NM_UDP_TUNNEL_MAX_SERVICE_ID_LENGTH 255

/**
 * The largest body of a flow creation request which is parsed, a request
 * with MaxDatagramSize takes 21 to 25 bytes. The request is parsed before
 * the client is authorized, so both what is parsed and the stack it takes
 * are bounded: the cbor parser calls itself for a container nested in
 * another, and 128 bytes can nest more than 100. At most
 * NM_UDP_TUNNEL_MAX_FLOW_REQUEST_NESTING containers are nested, the map of
 * the request included.
 */
#define NM_UDP_TUNNEL_MAX_FLOW_REQUEST_SIZE 128
#define NM_UDP_TUNNEL_MAX_FLOW_REQUEST_NESTING 4

#define NM_UDP_TUNNEL_DEFAULT_IDLE_TIMEOUT_MS 120000

/**
 * The largest idle timeout, one day. The flow timer compares 32 bit
 * millisecond timestamps, which is safe up to 2^31 ms.
 */
#define NM_UDP_TUNNEL_MAX_IDLE_TIMEOUT_SECONDS 86400

/**
 * Udp payloads for the service which wait for the socket, for each flow.
 */
#define NM_UDP_TUNNEL_MAX_SERVICE_SEND_QUEUE 8

/**
 * Sends the udp payloads of one flow to the client in datagrams.
 *
 * A fragmented payload whose fragments do not all fit the free send slots
 * of the connection is copied and waits, its fragments are sent as slots
 * free. The waiting budget is one payload for each flow, so a flow holds at
 * most one copy of at most the client's MaxDatagramSize. A fragmented
 * payload which would have to wait while another one waits is dropped and
 * uses no datagramId. An unfragmented payload is dropped if no slot is free.
 *
 * The datagramId of a fragmented payload is taken when the payload is
 * accepted, so an id is never used twice. Its fragments are only lost if the
 * flow or the connection closes, or DTLS refuses one.
 */
struct nm_udp_tunnel_sender {
    struct nc_datagram_connection* dc;
    uint64_t port;
    // The counter of the connection, shared by its flows.
    uint64_t* nextDatagramId;
    size_t peerMaxDatagramSize;
    size_t fragmentThreshold;
    // Where a datagram payload is written, fragmentThreshold + 1 bytes.
    uint8_t* packet;
    // A copy of the waiting payload, NULL if none waits.
    uint8_t* waiting;
    struct nm_udp_tunnel_split split;
    uint8_t nextFragment;
    struct nc_datagram_capacity_waiter capacityWaiter;
};

struct nm_udp_tunnel_service {
    struct nn_llist_node servicesNode;
    struct nm_udp_tunnels* tunnels;
    struct np_ip_address address;
    uint16_t port;
    char* id;
    char* type;
    struct nn_string_map metadata;
    // Identifies the service across asynchronous IAM checks, a removed
    // service is not found by its weak pointer.
    void* weakPtr;
};

/**
 * State the udp tunnels keep for each connection which has had a flow.
 */
struct nm_udp_tunnel_connection {
    struct nn_llist_node connectionsNode;
    uint64_t connectionRef;
    // The datagramId of the next fragmented udp payload sent on the
    // connection, shared by all its flows. It never wraps.
    uint64_t nextDatagramId;
};

struct nm_udp_tunnel_service_send {
    struct nm_udp_tunnel_service_send* next;
    size_t length;
    uint8_t data[1];
};

enum nm_udp_tunnel_flow_state {
    NM_UDP_TUNNEL_FLOW_BINDING,
    NM_UDP_TUNNEL_FLOW_OPEN,
    NM_UDP_TUNNEL_FLOW_CLOSED
};

struct nm_udp_tunnel_flow {
    struct nn_llist_node flowsNode;
    struct nm_udp_tunnels* tunnels;
    struct np_platform* pl;
    enum nm_udp_tunnel_flow_state state;
    // The service is not referenced after the flow is closed.
    struct nm_udp_tunnel_service* service;
    char* serviceType;
    struct nm_udp_tunnel_connection* connection;
    struct nc_client_connection* clientConnection;
    uint64_t connectionRef;

    struct nc_datagram_listener listener;
    struct np_udp_socket* socket;
    struct np_udp_endpoint serviceEndpoint;

    // The flow creation request, answered when the socket is bound.
    struct nc_coap_server_request* createRequest;

    struct np_completion_event bindEvent;
    struct np_completion_event recvWaitEvent;
    struct np_completion_event sendEvent;

    uint8_t* recvBuffer;
    size_t recvBufferSize;
    // Packets for the service, the first is being sent.
    struct nm_udp_tunnel_service_send* sendQueue;
    size_t sendQueueLength;
    struct np_udp_endpoint sendEndpoint;

    struct nm_udp_tunnel_reassembler reassembler;
    struct nm_udp_tunnel_sender sender;
    size_t peerMaxDatagramSize;
    // The device's MaxDatagramSize told to the client when the flow was
    // created.
    size_t maxDatagramSize;
    // The fragment threshold when the flow was created.
    size_t fragmentThreshold;

    // The idle timeout told to the client when the flow was created.
    uint32_t idleTimeoutMs;
    uint32_t lastActivity;
    struct np_event* timer;

    // Held while the flow is open and by each outstanding operation.
    struct np_ref ref;
};

struct nm_udp_tunnels {
    struct nc_device_context* device;
    struct nn_llist services;
    struct nn_llist connections;
    struct nn_llist flows;
    struct nn_string_int_map limitsByType;
    size_t maxFlows;
    size_t maxDatagramSize;
    size_t fragmentThreshold;
    uint32_t idleTimeoutMs;
    uint8_t* weakPtrCounter;
    struct nc_connection_events_listener connectionEvents;

    struct nc_coap_server_resource* coapListServices;
    struct nc_coap_server_resource* coapGetService;
    struct nc_coap_server_resource* coapCreateFlow;
    struct nc_coap_server_resource* coapDeleteFlow;
};

np_error_code nm_udp_tunnels_init(struct nm_udp_tunnels* tunnels, struct nc_device_context* device);
void nm_udp_tunnels_deinit(struct nm_udp_tunnels* tunnels);

np_error_code nm_udp_tunnel_service_add(struct nm_udp_tunnels* tunnels, const char* id, const char* type, const struct np_ip_address* address, uint16_t port);

/**
 * Remove a service, its flows are closed.
 */
np_error_code nm_udp_tunnel_service_remove(struct nm_udp_tunnels* tunnels, const char* id);
np_error_code nm_udp_tunnel_service_add_metadata(struct nm_udp_tunnels* tunnels, const char* serviceId, const char* key, const char* value);
np_error_code nm_udp_tunnel_service_remove_metadata(struct nm_udp_tunnels* tunnels, const char* serviceId, const char* key);
np_error_code nm_udp_tunnel_limit_flows_by_type(struct nm_udp_tunnels* tunnels, const char* type, size_t limit);

/**
 * Set the idle timeout of flows created from now on, 1 to
 * NM_UDP_TUNNEL_MAX_IDLE_TIMEOUT_SECONDS seconds. It is a whole number of
 * seconds since the flow response carries seconds.
 *
 * @retval NABTO_EC_INVALID_ARGUMENT  The value is out of range, nothing is
 *         changed.
 */
np_error_code nm_udp_tunnels_set_idle_timeout(struct nm_udp_tunnels* tunnels, uint32_t seconds);

/**
 * Set the MaxDatagramSize of flows created from now on, 1 to
 * NM_UDP_TUNNEL_MAX_MAX_DATAGRAM_SIZE bytes.
 *
 * @retval NABTO_EC_INVALID_ARGUMENT  The value is out of range, nothing is
 *         changed.
 */
np_error_code nm_udp_tunnels_set_max_datagram_size(struct nm_udp_tunnels* tunnels, size_t maxDatagramSize);

/**
 * The largest fragment threshold a connection can carry with any port if the
 * communication buffers of the platform hold bufferSize bytes, never more
 * than NM_UDP_TUNNEL_FRAGMENT_THRESHOLD_LIMIT: 1423 bytes with buffers of
 * 1500 bytes or more and 947 bytes with buffers of 1024 bytes. 0 if the
 * buffers are too small for any threshold.
 */
size_t nm_udp_tunnel_max_fragment_threshold(size_t bufferSize);

/**
 * Set the fragment threshold of flows created from now on, see
 * NM_UDP_TUNNEL_DEFAULT_FRAGMENT_THRESHOLD. The value is 1 to what the
 * communication buffers of the platform of the device can carry, see
 * nm_udp_tunnel_max_fragment_threshold. The buffer size is read from the
 * platform at each call: The buffer module is a platform interface and need
 * not use NABTO_COMMUNICATION_BUFFER_LENGTH.
 *
 * The default threshold is not checked against the platform. If a platform
 * has buffers too small for it, a flow fragments to what its connection can
 * carry, as with any threshold above the capacity of a connection.
 *
 * @retval NABTO_EC_OK  The threshold is set.
 * @retval NABTO_EC_INVALID_ARGUMENT  The value is out of range, nothing is
 *         changed.
 * @retval NABTO_EC_OUT_OF_MEMORY  No communication buffer could be allocated
 *         to read its size, nothing is changed.
 */
np_error_code nm_udp_tunnels_set_fragment_threshold(struct nm_udp_tunnels* tunnels, size_t fragmentThreshold);

struct nm_udp_tunnel_service* nm_udp_tunnels_find_service(struct nm_udp_tunnels* tunnels, const char* id);
struct nm_udp_tunnel_service* nm_udp_tunnels_find_service_by_weak_ptr(struct nm_udp_tunnels* tunnels, void* weakPtr);
size_t nm_udp_tunnels_flows_by_type(struct nm_udp_tunnels* tunnels, const char* type);

/**
 * Check the limits and create a flow for a connection. The flow answers the
 * request when its socket is bound. On error the request is not touched.
 *
 * @retval NABTO_EC_OK  The flow is created and owns the request.
 * @retval NABTO_EC_OUT_OF_CONNECTIONS  A flow limit is reached, 429.
 * @retval NABTO_EC_NOT_SUPPORTED  The connection does not support datagrams.
 * @retval NABTO_EC_INVALID_CONNECTION  The connection is closed.
 */
np_error_code nm_udp_tunnel_flow_create(struct nm_udp_tunnels* tunnels, struct nm_udp_tunnel_service* service, uint64_t connectionRef, size_t peerMaxDatagramSize, struct nc_coap_server_request* request);

/**
 * Close the flow with the datagram port on the connection.
 *
 * @retval NABTO_EC_NOT_FOUND  There is no such flow on the connection.
 */
np_error_code nm_udp_tunnel_flow_close_by_port(struct nm_udp_tunnels* tunnels, uint64_t connectionRef, uint64_t datagramPort);

/**
 * Whether a flow could not be created because the device cannot create
 * more flows, which is 4.29 to the client: the flow limits, no dynamic
 * datagram port left or no socket, most likely out of descriptors. Other
 * errors are faults, 5.00.
 */
bool nm_udp_tunnel_is_capacity_error(np_error_code ec);

/**
 * The datagramId counter of a connection. Exposed for tests.
 */
struct nm_udp_tunnel_connection* nm_udp_tunnels_get_connection(struct nm_udp_tunnels* tunnels, uint64_t connectionRef);

enum nm_udp_tunnel_send_result {
    NM_UDP_TUNNEL_SEND_OK,
    NM_UDP_TUNNEL_SEND_DROPPED,
    // The payload is sent or dropped and the connection has to be closed,
    // the largest datagramId has been used.
    NM_UDP_TUNNEL_SEND_CLOSE_CONNECTION
};

/**
 * Initialize a sender which is not open. Deinit is allowed from now on.
 */
void nm_udp_tunnel_sender_init(struct nm_udp_tunnel_sender* sender);

/**
 * Open the sender for a datagram port of a connection, once after init. The
 * sender raises the packet size of the connection to fit fragmentThreshold,
 * see NM_UDP_TUNNEL_DEFAULT_FRAGMENT_THRESHOLD.
 *
 * @retval NABTO_EC_OK  The sender is open.
 * @retval NABTO_EC_OUT_OF_MEMORY  The sender is not open, deinit is still
 *         allowed.
 */
np_error_code nm_udp_tunnel_sender_open(struct nm_udp_tunnel_sender* sender, struct nc_datagram_connection* dc, uint64_t port, uint64_t* nextDatagramId, size_t peerMaxDatagramSize, size_t fragmentThreshold);

/**
 * Drop a waiting payload, stop waiting for send slots and free the buffers
 * of the sender. Allowed more than once.
 */
void nm_udp_tunnel_sender_deinit(struct nm_udp_tunnel_sender* sender);

/**
 * Send a udp payload, see struct nm_udp_tunnel_sender. A payload of at most
 * the fragment threshold is sent unfragmented if the connection can carry
 * it, a larger one is fragmented. A payload is dropped if it is larger than
 * peerMaxDatagramSize, needs more than 255 fragments, cannot be copied or
 * exceeds the waiting budget.
 */
enum nm_udp_tunnel_send_result nm_udp_tunnel_sender_send(struct nm_udp_tunnel_sender* sender, const uint8_t* payload, size_t length);

#ifdef __cplusplus
} // extern c
#endif

#endif
