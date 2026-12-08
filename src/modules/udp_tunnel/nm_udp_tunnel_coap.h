#ifndef NM_UDP_TUNNEL_COAP_H_
#define NM_UDP_TUNNEL_COAP_H_

#include <platform/np_error_code.h>
#include <platform/np_ip_address.h>

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct nm_udp_tunnels;
struct nc_coap_server_context;
struct nc_coap_server_request;

np_error_code nm_udp_tunnel_coap_init(struct nm_udp_tunnels* tunnels, struct nc_coap_server_context* server);
void nm_udp_tunnel_coap_deinit(struct nm_udp_tunnels* tunnels);

/**
 * Format an ip address as nn_ip_address_to_string does, into the buffer of
 * the caller. nn_ip_address_to_string returns one buffer shared by every
 * thread of the process. The buffer holds at least 40 bytes.
 */
void nm_udp_tunnel_format_address(const struct np_ip_address* address, char* buffer, size_t bufferSize);

/**
 * Read MaxDatagramSize from the body of a flow creation request. A value
 * above NM_UDP_TUNNEL_MAX_MAX_DATAGRAM_SIZE is read as that value. Returns
 * false if the body is larger than NM_UDP_TUNNEL_MAX_FLOW_REQUEST_SIZE, is
 * not exactly one whole cbor map, nests more than
 * NM_UDP_TUNNEL_MAX_FLOW_REQUEST_NESTING containers or has no unsigned
 * MaxDatagramSize of at most 32 bits.
 */
bool nm_udp_tunnel_coap_parse_flow_request(const uint8_t* payload, size_t payloadLength, size_t* maxDatagramSize);

/**
 * Answer a flow creation request with 201 and free the request. Returns
 * false if the response could not be built, the request is then answered
 * with 5.00 and freed.
 */
bool nm_udp_tunnel_coap_respond_flow_created(struct nc_coap_server_request* request, uint64_t datagramPort, uint64_t maxDatagramSize, uint64_t idleTimeoutSeconds);

#ifdef __cplusplus
} // extern c
#endif

#endif
