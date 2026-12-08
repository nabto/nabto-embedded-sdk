#include "nm_udp_tunnel_coap.h"
#include "nm_udp_tunnel.h"

#include <core/nc_coap.h>
#include <core/nc_coap_server.h>
#include <core/nc_device.h>
#include <platform/np_allocator.h>
#include <platform/np_logging.h>

#include <tinycbor/cbor.h>

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOG NABTO_LOG_MODULE_TUNNEL

static void list_services(struct nc_coap_server_request* request, void* data);
static void list_services_iam(bool allow, void* userData1, void* userData2, void* userData3);
static void get_service(struct nc_coap_server_request* request, void* data);
static void get_service_iam(bool allow, void* userData1, void* userData2, void* userData3);
static void create_flow(struct nc_coap_server_request* request, void* data);
static void create_flow_iam(bool allow, void* userData1, void* userData2, void* userData3);
static void delete_flow(struct nc_coap_server_request* request, void* data);

static bool check_service_access(struct nc_coap_server_request* request, struct nm_udp_tunnels* tunnels, struct nm_udp_tunnel_service* service, const char* action, np_authorization_request_callback cb);
static bool read_max_datagram_size(struct nc_coap_server_request* request, size_t* maxDatagramSize);
static bool skip_value(CborValue* value);
static bool respond_cbor(struct nc_coap_server_request* request, uint16_t code, size_t (*encode)(void* data, uint8_t* buffer, size_t bufferSize), void* data);
static void respond_error(struct nc_coap_server_request* request, uint16_t code);

static bool cbor_err_not_oom(CborError e) {
    // Cbor errors can be bitwise or'ed with other errors
    return (e & ~CborErrorOutOfMemory) != CborNoError;
}

np_error_code nm_udp_tunnel_coap_init(struct nm_udp_tunnels* tunnels, struct nc_coap_server_context* server)
{
    // Udp tunnels are experimental, so every path starts with /experimental.
    // The prefix goes away when the feature is no longer experimental.
    nabto_coap_error err = nc_coap_server_add_resource(server, NABTO_COAP_METHOD_GET,
                                                       (const char*[]){"experimental", "udp-tunnels", "services", NULL},
                                                       list_services, tunnels, &tunnels->coapListServices);
    if (err == NABTO_COAP_ERROR_OK) {
        err = nc_coap_server_add_resource(server, NABTO_COAP_METHOD_GET,
                                          (const char*[]){"experimental", "udp-tunnels", "services", "{id}", NULL},
                                          get_service, tunnels, &tunnels->coapGetService);
    }
    if (err == NABTO_COAP_ERROR_OK) {
        err = nc_coap_server_add_resource(server, NABTO_COAP_METHOD_POST,
                                          (const char*[]){"experimental", "udp-tunnels", "services", "{id}", "flows", NULL},
                                          create_flow, tunnels, &tunnels->coapCreateFlow);
    }
    if (err == NABTO_COAP_ERROR_OK) {
        err = nc_coap_server_add_resource(server, NABTO_COAP_METHOD_DELETE,
                                          (const char*[]){"experimental", "udp-tunnels", "flows", "{port}", NULL},
                                          delete_flow, tunnels, &tunnels->coapDeleteFlow);
    }
    if (err != NABTO_COAP_ERROR_OK) {
        nm_udp_tunnel_coap_deinit(tunnels);
        return nc_coap_error_to_core(err);
    }
    return NABTO_EC_OK;
}

void nm_udp_tunnel_coap_deinit(struct nm_udp_tunnels* tunnels)
{
    struct nc_coap_server_resource** resources[] = {
        &tunnels->coapListServices, &tunnels->coapGetService,
        &tunnels->coapCreateFlow, &tunnels->coapDeleteFlow
    };
    for (size_t i = 0; i < sizeof(resources) / sizeof(resources[0]); i++) {
        if (*resources[i] != NULL) {
            nc_coap_server_remove_resource(*resources[i]);
            *resources[i] = NULL;
        }
    }
}

/**
 * CoAP GET /experimental/udp-tunnels/services
 */
void list_services(struct nc_coap_server_request* request, void* data)
{
    struct nm_udp_tunnels* tunnels = data;
    struct np_platform* pl = tunnels->device->pl;
    struct np_authorization_request* authReq = pl->authorization.create_request(pl, nc_coap_server_request_get_connection_ref(request), "UdpTunnel:ListServices");
    if (authReq != NULL) {
        pl->authorization.check_access(authReq, list_services_iam, tunnels, request, NULL);
        return;
    }
    respond_error(request, NABTO_COAP_CODE(5,00));
}

static size_t encode_services_list(void* data, uint8_t* buffer, size_t bufferSize)
{
    struct nm_udp_tunnels* tunnels = data;
    CborEncoder encoder;
    CborEncoder array;
    cbor_encoder_init(&encoder, buffer, bufferSize, 0);
    if (cbor_err_not_oom(cbor_encoder_create_array(&encoder, &array, CborIndefiniteLength))) {
        return 0;
    }
    struct nm_udp_tunnel_service* service = NULL;
    NN_LLIST_FOREACH(service, &tunnels->services)
    {
        if (cbor_err_not_oom(cbor_encode_text_stringz(&array, service->id))) {
            return 0;
        }
    }
    if (cbor_err_not_oom(cbor_encoder_close_container(&encoder, &array))) {
        return 0;
    }
    return cbor_encoder_get_extra_bytes_needed(&encoder);
}

void list_services_iam(bool allow, void* userData1, void* userData2, void* userData3)
{
    (void)userData3;
    struct nm_udp_tunnels* tunnels = userData1;
    struct nc_coap_server_request* request = userData2;
    if (!allow) {
        respond_error(request, NABTO_COAP_CODE(4,03));
        return;
    }
    respond_cbor(request, NABTO_COAP_CODE(2,05), &encode_services_list, tunnels);
}

/**
 * CoAP GET /experimental/udp-tunnels/services/{id}
 */
void get_service(struct nc_coap_server_request* request, void* data)
{
    struct nm_udp_tunnels* tunnels = data;
    struct nm_udp_tunnel_service* service = nm_udp_tunnels_find_service(tunnels, nc_coap_server_request_get_parameter(request, "id"));
    if (service == NULL) {
        respond_error(request, NABTO_COAP_CODE(4,04));
        return;
    }
    if (!check_service_access(request, tunnels, service, "UdpTunnel:GetService", get_service_iam)) {
        respond_error(request, NABTO_COAP_CODE(5,00));
    }
}

void nm_udp_tunnel_format_address(const struct np_ip_address* address, char* buffer, size_t bufferSize)
{
    memset(buffer, 0, bufferSize);
    if (address->type == NABTO_IPV4) {
        const uint8_t* ip = address->ip.v4;
        snprintf(buffer, bufferSize, "%" PRIu8 ".%" PRIu8 ".%" PRIu8 ".%" PRIu8, ip[0], ip[1], ip[2], ip[3]);
    } else if (address->type == NABTO_IPV6) {
        const uint8_t* ip = address->ip.v6;
        snprintf(buffer, bufferSize, "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                 ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7], ip[8], ip[9], ip[10], ip[11], ip[12], ip[13], ip[14], ip[15]);
    }
}

static size_t encode_service(void* data, uint8_t* buffer, size_t bufferSize)
{
    struct nm_udp_tunnel_service* service = data;
    // Both encoding passes must see the same host.
    char host[40];
    nm_udp_tunnel_format_address(&service->address, host, sizeof(host));
    CborEncoder encoder;
    CborEncoder map;
    CborEncoder metadata;
    cbor_encoder_init(&encoder, buffer, bufferSize, 0);
    if (cbor_err_not_oom(cbor_encoder_create_map(&encoder, &map, CborIndefiniteLength)) ||
        cbor_err_not_oom(cbor_encode_text_stringz(&map, "Id")) ||
        cbor_err_not_oom(cbor_encode_text_stringz(&map, service->id)) ||
        cbor_err_not_oom(cbor_encode_text_stringz(&map, "Type")) ||
        cbor_err_not_oom(cbor_encode_text_stringz(&map, service->type)) ||
        cbor_err_not_oom(cbor_encode_text_stringz(&map, "Host")) ||
        cbor_err_not_oom(cbor_encode_text_stringz(&map, host)) ||
        cbor_err_not_oom(cbor_encode_text_stringz(&map, "Port")) ||
        cbor_err_not_oom(cbor_encode_uint(&map, service->port)) ||
        cbor_err_not_oom(cbor_encode_text_stringz(&map, "Metadata")) ||
        cbor_err_not_oom(cbor_encoder_create_map(&map, &metadata, CborIndefiniteLength))) {
        return 0;
    }
    struct nn_string_map_iterator it;
    NN_STRING_MAP_FOREACH(it, &service->metadata)
    {
        if (cbor_err_not_oom(cbor_encode_text_stringz(&metadata, nn_string_map_key(&it))) ||
            cbor_err_not_oom(cbor_encode_text_stringz(&metadata, nn_string_map_value(&it)))) {
            return 0;
        }
    }
    if (cbor_err_not_oom(cbor_encoder_close_container(&map, &metadata)) ||
        cbor_err_not_oom(cbor_encoder_close_container(&encoder, &map))) {
        return 0;
    }
    return cbor_encoder_get_extra_bytes_needed(&encoder);
}

void get_service_iam(bool allow, void* userData1, void* userData2, void* userData3)
{
    struct nm_udp_tunnels* tunnels = userData1;
    struct nc_coap_server_request* request = userData2;
    // The service can be removed during the authorization request.
    struct nm_udp_tunnel_service* service = nm_udp_tunnels_find_service_by_weak_ptr(tunnels, userData3);
    if (!allow) {
        respond_error(request, NABTO_COAP_CODE(4,03));
        return;
    }
    if (service == NULL) {
        respond_error(request, NABTO_COAP_CODE(4,04));
        return;
    }
    respond_cbor(request, NABTO_COAP_CODE(2,05), &encode_service, service);
}

/**
 * CoAP POST /experimental/udp-tunnels/services/{id}/flows
 */
void create_flow(struct nc_coap_server_request* request, void* data)
{
    struct nm_udp_tunnels* tunnels = data;
    struct nm_udp_tunnel_service* service = nm_udp_tunnels_find_service(tunnels, nc_coap_server_request_get_parameter(request, "id"));
    if (service == NULL) {
        respond_error(request, NABTO_COAP_CODE(4,04));
        return;
    }
    size_t maxDatagramSize = 0;
    if (nc_coap_server_request_get_content_format(request) != NABTO_COAP_CONTENT_FORMAT_APPLICATION_CBOR) {
        respond_error(request, NABTO_COAP_CODE(4,15));
        return;
    }
    if (!read_max_datagram_size(request, &maxDatagramSize)) {
        respond_error(request, NABTO_COAP_CODE(4,00));
        return;
    }
    if (!check_service_access(request, tunnels, service, "UdpTunnel:Connect", create_flow_iam)) {
        respond_error(request, NABTO_COAP_CODE(5,00));
    }
}

void create_flow_iam(bool allow, void* userData1, void* userData2, void* userData3)
{
    struct nm_udp_tunnels* tunnels = userData1;
    struct nc_coap_server_request* request = userData2;
    struct nm_udp_tunnel_service* service = nm_udp_tunnels_find_service_by_weak_ptr(tunnels, userData3);
    if (!allow) {
        respond_error(request, NABTO_COAP_CODE(4,03));
        return;
    }
    if (service == NULL) {
        respond_error(request, NABTO_COAP_CODE(4,04));
        return;
    }
    size_t maxDatagramSize = 0;
    if (!read_max_datagram_size(request, &maxDatagramSize)) {
        respond_error(request, NABTO_COAP_CODE(4,00));
        return;
    }
    uint64_t connectionRef = nc_coap_server_request_get_connection_ref(request);
    np_error_code ec = nm_udp_tunnel_flow_create(tunnels, service, connectionRef, maxDatagramSize, request);
    if (ec == NABTO_EC_OK) {
        // The flow answers the request.
        return;
    }
    if (nm_udp_tunnel_is_capacity_error(ec)) {
        respond_error(request, NABTO_COAP_CODE(4,29));
    } else if (ec == NABTO_EC_NOT_SUPPORTED) {
        // Datagrams are not supported on virtual connections.
        respond_error(request, NABTO_COAP_CODE(5,01));
    } else {
        respond_error(request, NABTO_COAP_CODE(5,00));
    }
}

static size_t encode_flow(void* data, uint8_t* buffer, size_t bufferSize)
{
    uint64_t* values = data;
    CborEncoder encoder;
    CborEncoder map;
    cbor_encoder_init(&encoder, buffer, bufferSize, 0);
    if (cbor_err_not_oom(cbor_encoder_create_map(&encoder, &map, CborIndefiniteLength)) ||
        cbor_err_not_oom(cbor_encode_text_stringz(&map, "DatagramPort")) ||
        cbor_err_not_oom(cbor_encode_uint(&map, values[0])) ||
        cbor_err_not_oom(cbor_encode_text_stringz(&map, "MaxDatagramSize")) ||
        cbor_err_not_oom(cbor_encode_uint(&map, values[1])) ||
        cbor_err_not_oom(cbor_encode_text_stringz(&map, "IdleTimeout")) ||
        cbor_err_not_oom(cbor_encode_uint(&map, values[2])) ||
        cbor_err_not_oom(cbor_encoder_close_container(&encoder, &map))) {
        return 0;
    }
    return cbor_encoder_get_extra_bytes_needed(&encoder);
}

bool nm_udp_tunnel_coap_respond_flow_created(struct nc_coap_server_request* request, uint64_t datagramPort, uint64_t maxDatagramSize, uint64_t idleTimeoutSeconds)
{
    uint64_t values[3] = { datagramPort, maxDatagramSize, idleTimeoutSeconds };
    return respond_cbor(request, NABTO_COAP_CODE(2,01), &encode_flow, values);
}

/**
 * CoAP DELETE /experimental/udp-tunnels/flows/{port}
 *
 * Only the flows of the connection making the request can be closed, so
 * there is no IAM check.
 */
void delete_flow(struct nc_coap_server_request* request, void* data)
{
    struct nm_udp_tunnels* tunnels = data;
    const char* portString = nc_coap_server_request_get_parameter(request, "port");
    uint64_t port = 0;
    bool valid = portString != NULL && *portString != '\0' && strlen(portString) <= 10;
    for (const char* c = portString; valid && *c != '\0'; c++) {
        if (*c < '0' || *c > '9') {
            valid = false;
        } else {
            port = port * 10 + (uint64_t)(*c - '0');
        }
    }
    if (!valid || nm_udp_tunnel_flow_close_by_port(tunnels, nc_coap_server_request_get_connection_ref(request), port) != NABTO_EC_OK) {
        respond_error(request, NABTO_COAP_CODE(4,04));
        return;
    }
    nc_coap_server_response_set_code(request, (nabto_coap_code)(NABTO_COAP_CODE(2,02)));
    nc_coap_server_response_ready(request);
    nc_coap_server_request_free(request);
}

bool check_service_access(struct nc_coap_server_request* request, struct nm_udp_tunnels* tunnels, struct nm_udp_tunnel_service* service, const char* action, np_authorization_request_callback cb)
{
    struct np_platform* pl = tunnels->device->pl;
    struct np_authorization_request* authReq = pl->authorization.create_request(pl, nc_coap_server_request_get_connection_ref(request), action);
    if (authReq == NULL) {
        return false;
    }
    if (pl->authorization.add_string_attribute(authReq, "UdpTunnel:ServiceId", service->id) == NABTO_EC_OK &&
        pl->authorization.add_string_attribute(authReq, "UdpTunnel:ServiceType", service->type) == NABTO_EC_OK) {
        pl->authorization.check_access(authReq, cb, tunnels, request, service->weakPtr);
        return true;
    }
    pl->authorization.discard_request(authReq);
    return false;
}

/**
 * Request body: { "MaxDatagramSize": <uint32> }. Values larger than the
 * largest udp payload are reduced to it.
 */
bool read_max_datagram_size(struct nc_coap_server_request* request, size_t* maxDatagramSize)
{
    uint8_t* payload = NULL;
    size_t payloadLength = 0;
    if (!nc_coap_server_request_get_payload(request, (void**)&payload, &payloadLength)) {
        return false;
    }
    return nm_udp_tunnel_coap_parse_flow_request(payload, payloadLength, maxDatagramSize);
}

bool nm_udp_tunnel_coap_parse_flow_request(const uint8_t* payload, size_t payloadLength, size_t* maxDatagramSize)
{
    if (payload == NULL || payloadLength > NM_UDP_TUNNEL_MAX_FLOW_REQUEST_SIZE) {
        return false;
    }
    CborParser parser;
    CborValue map;
    CborValue end;
    CborValue value;
    uint64_t v = 0;
    if (cbor_parser_init(payload, payloadLength, 0, &parser, &map) != CborNoError ||
        !cbor_value_is_map(&map)) {
        return false;
    }
    // The body is one whole map and nothing else, and it nests few
    // containers. The lookup below stops at the key and would not see a map
    // which ends too early, and the parser calls itself for every
    // container nested in a member before the key.
    end = map;
    if (!skip_value(&end) || cbor_value_get_next_byte(&end) != payload + payloadLength) {
        return false;
    }
    if (cbor_value_map_find_value(&map, "MaxDatagramSize", &value) != CborNoError ||
        !cbor_value_is_unsigned_integer(&value) ||
        cbor_value_get_uint64(&value, &v) != CborNoError ||
        v > UINT32_MAX) {
        return false;
    }
    if (v > NM_UDP_TUNNEL_MAX_MAX_DATAGRAM_SIZE) {
        v = NM_UDP_TUNNEL_MAX_MAX_DATAGRAM_SIZE;
    }
    *maxDatagramSize = (size_t)v;
    return true;
}

/**
 * Advance past a value in which at most
 * NM_UDP_TUNNEL_MAX_FLOW_REQUEST_NESTING containers are nested, the value
 * itself included. The containers are walked with an array of iterators,
 * the parser is only asked to advance past values which are not
 * containers, which it does without calling itself.
 */
bool skip_value(CborValue* value)
{
    if (!cbor_value_is_container(value)) {
        return cbor_value_advance(value) == CborNoError;
    }
    // nested[i] iterates a container in nested[i - 1], nested[0] iterates
    // the value.
    CborValue nested[NM_UDP_TUNNEL_MAX_FLOW_REQUEST_NESTING];
    size_t depth = 1;
    if (cbor_value_enter_container(value, &nested[0]) != CborNoError) {
        return false;
    }
    while (depth > 0) {
        CborValue* it = &nested[depth - 1];
        if (cbor_value_at_end(it)) {
            CborValue* parent = depth == 1 ? value : &nested[depth - 2];
            if (cbor_value_leave_container(parent, it) != CborNoError) {
                return false;
            }
            depth--;
        } else if (cbor_value_is_container(it)) {
            if (depth == NM_UDP_TUNNEL_MAX_FLOW_REQUEST_NESTING || cbor_value_enter_container(it, &nested[depth]) != CborNoError) {
                return false;
            }
            depth++;
        } else if (cbor_value_advance(it) != CborNoError) {
            return false;
        }
    }
    return true;
}

bool respond_cbor(struct nc_coap_server_request* request, uint16_t code, size_t (*encode)(void* data, uint8_t* buffer, size_t bufferSize), void* data)
{
    size_t bufferSize = encode(data, NULL, 0);
    uint8_t* buffer = bufferSize > 0 ? np_calloc(1, bufferSize) : NULL;
    if (buffer == NULL || encode(data, buffer, bufferSize) != 0) {
        np_free(buffer);
        respond_error(request, NABTO_COAP_CODE(5,00));
        return false;
    }
    bool ok = true;
    nc_coap_server_response_set_code(request, (nabto_coap_code)code);
    nc_coap_server_response_set_content_format(request, NABTO_COAP_CONTENT_FORMAT_APPLICATION_CBOR);
    if (nc_coap_server_response_set_payload(request, buffer, bufferSize) != NABTO_COAP_ERROR_OK) {
        nc_coap_server_send_error_response(request, (nabto_coap_code)(NABTO_COAP_CODE(5,00)), NULL);
        ok = false;
    } else {
        nc_coap_server_response_ready(request);
    }
    nc_coap_server_request_free(request);
    np_free(buffer);
    return ok;
}

void respond_error(struct nc_coap_server_request* request, uint16_t code)
{
    // OOM is impossible with a NULL message.
    //NOLINTNEXTLINE(clang-analyzer-optin.core.EnumCastOutOfRange) coap codes are any uint16_t
    nc_coap_server_send_error_response(request, (nabto_coap_code)code, NULL);
    nc_coap_server_request_free(request);
}
