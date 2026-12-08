#include "nm_udp_tunnel.h"
#include "nm_udp_tunnel_coap.h"
#include "nm_udp_tunnel_flow.h"

#include <core/nc_device.h>
#include <platform/np_allocator.h>
#include <platform/np_logging.h>

#include <limits.h>
#include <nn/string.h>
#include <string.h>

#define LOG NABTO_LOG_MODULE_TUNNEL

static void connection_event(uint64_t connectionRef, enum nc_connection_event event, void* userData);
static void service_free(struct nm_udp_tunnel_service* service);
static void close_flows(struct nm_udp_tunnels* tunnels, struct nm_udp_tunnel_service* service, uint64_t connectionRef, bool allConnections);

np_error_code nm_udp_tunnels_init(struct nm_udp_tunnels* tunnels, struct nc_device_context* device)
{
    if (tunnels->device != NULL) {
        return NABTO_EC_RESOURCE_EXISTS;
    }
    nn_llist_init(&tunnels->services);
    nn_llist_init(&tunnels->connections);
    nn_llist_init(&tunnels->flows);
    nn_string_int_map_init(&tunnels->limitsByType, np_allocator_get());
    tunnels->maxFlows = NM_UDP_TUNNEL_DEFAULT_MAX_FLOWS;
    tunnels->maxDatagramSize = NM_UDP_TUNNEL_DEFAULT_MAX_DATAGRAM_SIZE;
    tunnels->fragmentThreshold = NM_UDP_TUNNEL_DEFAULT_FRAGMENT_THRESHOLD;
    tunnels->idleTimeoutMs = NM_UDP_TUNNEL_DEFAULT_IDLE_TIMEOUT_MS;
    tunnels->weakPtrCounter = (void*)(1);
    tunnels->device = device;

    // The CoAP endpoints are registered when the first service is added.
    nc_device_add_connection_events_listener(device, &tunnels->connectionEvents, &connection_event, tunnels);
    return NABTO_EC_OK;
}

void nm_udp_tunnels_deinit(struct nm_udp_tunnels* tunnels)
{
    if (tunnels->device == NULL) {
        return;
    }
    nm_udp_tunnel_coap_deinit(tunnels);
    nc_device_remove_connection_events_listener(tunnels->device, &tunnels->connectionEvents);
    close_flows(tunnels, NULL, 0, true);
    while (!nn_llist_empty(&tunnels->services)) {
        struct nn_llist_iterator it = nn_llist_begin(&tunnels->services);
        struct nm_udp_tunnel_service* service = nn_llist_get_item(&it);
        nn_llist_erase(&it);
        service_free(service);
    }
    while (!nn_llist_empty(&tunnels->connections)) {
        struct nn_llist_iterator it = nn_llist_begin(&tunnels->connections);
        struct nm_udp_tunnel_connection* connection = nn_llist_get_item(&it);
        nn_llist_erase(&it);
        np_free(connection);
    }
    nn_string_int_map_deinit(&tunnels->limitsByType);
    tunnels->device = NULL;
}

np_error_code nm_udp_tunnels_set_idle_timeout(struct nm_udp_tunnels* tunnels, uint32_t seconds)
{
    if (seconds < 1 || seconds > NM_UDP_TUNNEL_MAX_IDLE_TIMEOUT_SECONDS) {
        return NABTO_EC_INVALID_ARGUMENT;
    }
    tunnels->idleTimeoutMs = seconds * 1000;
    return NABTO_EC_OK;
}

np_error_code nm_udp_tunnels_set_max_datagram_size(struct nm_udp_tunnels* tunnels, size_t maxDatagramSize)
{
    if (maxDatagramSize < 1 || maxDatagramSize > NM_UDP_TUNNEL_MAX_MAX_DATAGRAM_SIZE) {
        return NABTO_EC_INVALID_ARGUMENT;
    }
    tunnels->maxDatagramSize = maxDatagramSize;
    return NABTO_EC_OK;
}

size_t nm_udp_tunnel_max_fragment_threshold(size_t bufferSize)
{
    const size_t overhead = NC_DATAGRAM_BUFFER_OVERHEAD + NM_UDP_TUNNEL_PACKET_OVERHEAD;
    if (bufferSize <= overhead) {
        return 0;
    }
    size_t max = bufferSize - overhead;
    if (max > NM_UDP_TUNNEL_FRAGMENT_THRESHOLD_LIMIT) {
        max = NM_UDP_TUNNEL_FRAGMENT_THRESHOLD_LIMIT;
    }
    return max;
}

np_error_code nm_udp_tunnels_set_fragment_threshold(struct nm_udp_tunnels* tunnels, size_t fragmentThreshold)
{
    // No platform accepts more than the limit, so that is not a question for
    // the platform.
    if (fragmentThreshold < 1 || fragmentThreshold > NM_UDP_TUNNEL_FRAGMENT_THRESHOLD_LIMIT) {
        return NABTO_EC_INVALID_ARGUMENT;
    }
    if (tunnels->device == NULL) {
        // The device has been stopped, nm_udp_tunnels_deinit has run.
        return NABTO_EC_INVALID_STATE;
    }
    // The capacity of a connection is what the buffers of the platform hold,
    // which only a buffer can tell, as in the datagram layer.
    struct np_platform* pl = tunnels->device->pl;
    struct np_communication_buffer* buffer = pl->buf.allocate();
    if (buffer == NULL) {
        return NABTO_EC_OUT_OF_MEMORY;
    }
    size_t bufferSize = pl->buf.size(buffer);
    pl->buf.free(buffer);
    if (fragmentThreshold > nm_udp_tunnel_max_fragment_threshold(bufferSize)) {
        return NABTO_EC_INVALID_ARGUMENT;
    }
    tunnels->fragmentThreshold = fragmentThreshold;
    return NABTO_EC_OK;
}

np_error_code nm_udp_tunnel_service_add(struct nm_udp_tunnels* tunnels, const char* id, const char* type, const struct np_ip_address* address, uint16_t port)
{
    // The id is one CoAP path segment: an empty id or one with a slash
    // cannot be addressed by a client, and a client does not open an id
    // above NM_UDP_TUNNEL_MAX_SERVICE_ID_LENGTH bytes.
    if (id == NULL || type == NULL || *id == '\0' || strchr(id, '/') != NULL || strlen(id) > NM_UDP_TUNNEL_MAX_SERVICE_ID_LENGTH) {
        return NABTO_EC_INVALID_ARGUMENT;
    }
    if (nm_udp_tunnels_find_service(tunnels, id) != NULL) {
        return NABTO_EC_IN_USE;
    }
    struct nm_udp_tunnel_service* service = np_calloc(1, sizeof(struct nm_udp_tunnel_service));
    if (service == NULL) {
        return NABTO_EC_OUT_OF_MEMORY;
    }
    nn_string_map_init(&service->metadata, np_allocator_get());
    service->tunnels = tunnels;
    service->id = nn_strdup(id, np_allocator_get());
    service->type = nn_strdup(type, np_allocator_get());
    if (service->id == NULL || service->type == NULL) {
        service_free(service);
        return NABTO_EC_OUT_OF_MEMORY;
    }
    if (tunnels->coapListServices == NULL) {
        // The endpoints are registered with the first service, once it is
        // allocated, and not with the device: The router prefers the literal
        // segment "experimental" to a parameter, so a device without udp
        // tunnels would otherwise lose paths such as /{group}/status for the
        // group "experimental".
        np_error_code ec = nm_udp_tunnel_coap_init(tunnels, &tunnels->device->coapServer);
        if (ec != NABTO_EC_OK) {
            service_free(service);
            return ec;
        }
    }
    service->address = *address;
    service->port = port;
    tunnels->weakPtrCounter++;
    service->weakPtr = tunnels->weakPtrCounter;
    nn_llist_append(&tunnels->services, &service->servicesNode, service);
    return NABTO_EC_OK;
}

np_error_code nm_udp_tunnel_service_remove(struct nm_udp_tunnels* tunnels, const char* id)
{
    struct nm_udp_tunnel_service* service = nm_udp_tunnels_find_service(tunnels, id);
    if (service == NULL) {
        return NABTO_EC_NOT_FOUND;
    }
    close_flows(tunnels, service, 0, true);
    nn_llist_erase_node(&service->servicesNode);
    service_free(service);
    return NABTO_EC_OK;
}

void service_free(struct nm_udp_tunnel_service* service)
{
    nn_string_map_deinit(&service->metadata);
    np_free(service->id);
    np_free(service->type);
    np_free(service);
}

np_error_code nm_udp_tunnel_service_add_metadata(struct nm_udp_tunnels* tunnels, const char* serviceId, const char* key, const char* value)
{
    struct nm_udp_tunnel_service* service = nm_udp_tunnels_find_service(tunnels, serviceId);
    if (service == NULL) {
        return NABTO_EC_NOT_FOUND;
    }
    struct nn_string_map_iterator it = nn_string_map_get(&service->metadata, key);
    if (!nn_string_map_is_end(&it)) {
        // The value is replaced in place, a failed allocation cannot remove
        // the old value.
        char* copy = nn_strdup(value, &service->metadata.allocator);
        if (copy == NULL) {
            return NABTO_EC_OUT_OF_MEMORY;
        }
        struct nn_string_map_item* item = nn_llist_get_item(&it.it);
        nn_allocator_free(&service->metadata.allocator, item->value);
        item->value = copy;
        return NABTO_EC_OK;
    }
    it = nn_string_map_insert(&service->metadata, key, value);
    if (nn_string_map_is_end(&it)) {
        return NABTO_EC_OUT_OF_MEMORY;
    }
    return NABTO_EC_OK;
}

np_error_code nm_udp_tunnel_service_remove_metadata(struct nm_udp_tunnels* tunnels, const char* serviceId, const char* key)
{
    struct nm_udp_tunnel_service* service = nm_udp_tunnels_find_service(tunnels, serviceId);
    if (service == NULL) {
        return NABTO_EC_NOT_FOUND;
    }
    nn_string_map_erase(&service->metadata, key);
    return NABTO_EC_OK;
}

np_error_code nm_udp_tunnel_limit_flows_by_type(struct nm_udp_tunnels* tunnels, const char* type, size_t limit)
{
    if (limit > INT_MAX) {
        // handle it as unlimited
        nn_string_int_map_erase(&tunnels->limitsByType, type);
        return NABTO_EC_OK;
    }
    struct nn_string_int_map_iterator it = nn_string_int_map_get(&tunnels->limitsByType, type);
    if (!nn_string_int_map_is_end(&it)) {
        // Updated in place, a failed allocation cannot remove the old limit.
        struct nn_string_int_map_item* item = nn_llist_get_item(&it.it);
        item->value = (int)limit;
        return NABTO_EC_OK;
    }
    it = nn_string_int_map_insert(&tunnels->limitsByType, type, (int)limit);
    if (nn_string_int_map_is_end(&it)) {
        return NABTO_EC_OUT_OF_MEMORY;
    }
    return NABTO_EC_OK;
}

struct nm_udp_tunnel_service* nm_udp_tunnels_find_service(struct nm_udp_tunnels* tunnels, const char* id)
{
    if (id == NULL) {
        return NULL;
    }
    struct nm_udp_tunnel_service* service = NULL;
    NN_LLIST_FOREACH(service, &tunnels->services)
    {
        if (strcmp(service->id, id) == 0) {
            return service;
        }
    }
    return NULL;
}

struct nm_udp_tunnel_service* nm_udp_tunnels_find_service_by_weak_ptr(struct nm_udp_tunnels* tunnels, void* weakPtr)
{
    struct nm_udp_tunnel_service* service = NULL;
    NN_LLIST_FOREACH(service, &tunnels->services)
    {
        if (service->weakPtr == weakPtr) {
            return service;
        }
    }
    return NULL;
}

size_t nm_udp_tunnels_flows_by_type(struct nm_udp_tunnels* tunnels, const char* type)
{
    size_t count = 0;
    struct nm_udp_tunnel_flow* flow = NULL;
    NN_LLIST_FOREACH(flow, &tunnels->flows)
    {
        if (strcmp(flow->serviceType, type) == 0) {
            count++;
        }
    }
    return count;
}

struct nm_udp_tunnel_connection* nm_udp_tunnels_get_connection(struct nm_udp_tunnels* tunnels, uint64_t connectionRef)
{
    struct nm_udp_tunnel_connection* connection = NULL;
    NN_LLIST_FOREACH(connection, &tunnels->connections)
    {
        if (connection->connectionRef == connectionRef) {
            return connection;
        }
    }
    connection = np_calloc(1, sizeof(struct nm_udp_tunnel_connection));
    if (connection == NULL) {
        return NULL;
    }
    connection->connectionRef = connectionRef;
    nn_llist_append(&tunnels->connections, &connection->connectionsNode, connection);
    return connection;
}

bool nm_udp_tunnel_is_capacity_error(np_error_code ec)
{
    // A flow binds port 0, so an address in use means that the host has no
    // free udp port.
    return ec == NABTO_EC_OUT_OF_CONNECTIONS || ec == NABTO_EC_UDP_SOCKET_CREATION_ERROR || ec == NABTO_EC_ADDRESS_IN_USE;
}

np_error_code nm_udp_tunnel_flow_create(struct nm_udp_tunnels* tunnels, struct nm_udp_tunnel_service* service, uint64_t connectionRef, size_t peerMaxDatagramSize, struct nc_coap_server_request* request)
{
    struct nc_connection* conn = nc_connections_connection_from_ref(&tunnels->device->connections, connectionRef);
    if (conn == NULL) {
        return NABTO_EC_INVALID_CONNECTION;
    }
    if (conn->isVirtual) {
        return NABTO_EC_NOT_SUPPORTED;
    }
    if (nn_llist_size(&tunnels->flows) >= tunnels->maxFlows) {
        return NABTO_EC_OUT_OF_CONNECTIONS;
    }
    struct nn_string_int_map_iterator limit = nn_string_int_map_get(&tunnels->limitsByType, service->type);
    if (!nn_string_int_map_is_end(&limit)) {
        int flowsLimit = nn_string_int_map_value(&limit);
        if ((int)nm_udp_tunnels_flows_by_type(tunnels, service->type) >= flowsLimit) {
            return NABTO_EC_OUT_OF_CONNECTIONS;
        }
    }
    struct nm_udp_tunnel_connection* connection = nm_udp_tunnels_get_connection(tunnels, connectionRef);
    if (connection == NULL) {
        return NABTO_EC_OUT_OF_MEMORY;
    }
    return nm_udp_tunnel_flow_start(tunnels, service, connection, conn->connectionImplCtx, peerMaxDatagramSize, request);
}

np_error_code nm_udp_tunnel_flow_close_by_port(struct nm_udp_tunnels* tunnels, uint64_t connectionRef, uint64_t datagramPort)
{
    struct nm_udp_tunnel_flow* flow = NULL;
    NN_LLIST_FOREACH(flow, &tunnels->flows)
    {
        if (flow->connectionRef == connectionRef && flow->state == NM_UDP_TUNNEL_FLOW_OPEN && flow->listener.port == datagramPort) {
            nm_udp_tunnel_flow_close(flow, "closed by the client");
            return NABTO_EC_OK;
        }
    }
    return NABTO_EC_NOT_FOUND;
}

/**
 * Close the flows of a service, of a connection or all flows.
 */
void close_flows(struct nm_udp_tunnels* tunnels, struct nm_udp_tunnel_service* service, uint64_t connectionRef, bool allConnections)
{
    struct nn_llist_iterator it = nn_llist_begin(&tunnels->flows);
    while (!nn_llist_is_end(&it)) {
        struct nm_udp_tunnel_flow* flow = nn_llist_get_item(&it);
        // Closing removes the flow from the list.
        nn_llist_next(&it);
        if ((service == NULL || flow->service == service) && (allConnections || flow->connectionRef == connectionRef)) {
            nm_udp_tunnel_flow_close(flow, service != NULL ? "the service was removed" : "the connection was closed");
        }
    }
}

void connection_event(uint64_t connectionRef, enum nc_connection_event event, void* userData)
{
    struct nm_udp_tunnels* tunnels = userData;
    if (event != NC_CONNECTION_EVENT_CLOSED) {
        return;
    }
    close_flows(tunnels, NULL, connectionRef, false);
    struct nm_udp_tunnel_connection* connection = NULL;
    NN_LLIST_FOREACH(connection, &tunnels->connections)
    {
        if (connection->connectionRef == connectionRef) {
            nn_llist_erase_node(&connection->connectionsNode);
            np_free(connection);
            return;
        }
    }
}
