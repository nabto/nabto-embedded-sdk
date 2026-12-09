find_package(TinyCBOR REQUIRED)

set(src
  nm_udp_tunnel.c
  nm_udp_tunnel_coap.c
  nm_udp_tunnel_codec.c
  nm_udp_tunnel_flow.c
  )

add_library(nm_udp_tunnel "${src}")
target_link_libraries(nm_udp_tunnel PRIVATE nc_core TinyCBOR::tinycbor)
