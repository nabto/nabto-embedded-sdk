set(src
    simple_udp_tunnel_device.c
)

add_executable(simple_udp_tunnel_device "${src}")
target_link_libraries(simple_udp_tunnel_device nabto_device 3rdparty_gopt)

install(TARGETS simple_udp_tunnel_device
  RUNTIME DESTINATION bin
  )
