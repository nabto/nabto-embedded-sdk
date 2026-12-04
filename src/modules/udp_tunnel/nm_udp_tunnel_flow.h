#ifndef NM_UDP_TUNNEL_FLOW_H_
#define NM_UDP_TUNNEL_FLOW_H_

#include "nm_udp_tunnel.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Create a flow, bind its socket and answer the create request when it is
 * bound. On error nothing is created and the request is not touched.
 */
np_error_code nm_udp_tunnel_flow_start(struct nm_udp_tunnels* tunnels, struct nm_udp_tunnel_service* service, struct nm_udp_tunnel_connection* connection, struct nc_client_connection* clientConnection, size_t peerMaxDatagramSize, struct nc_coap_server_request* request);

/**
 * Close a flow: its datagram port is closed, its socket destroyed and it is
 * removed from the tunnels. The memory is freed when outstanding operations
 * have completed.
 */
void nm_udp_tunnel_flow_close(struct nm_udp_tunnel_flow* flow, const char* reason);

#ifdef __cplusplus
} // extern c
#endif

#endif
