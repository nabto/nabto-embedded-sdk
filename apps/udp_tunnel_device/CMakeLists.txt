set(csrc
  src/udp_tunnel_main.c
  src/iam_config.c
  src/udp_tunnel_state.c
  src/udp_tunnel_services.c
  src/udp_tunnel_init.c
  src/device_event_handler.c
  src/help.c
  )

add_executable(udp_tunnel_device "${csrc}")
target_link_libraries(udp_tunnel_device nabto_device 3rdparty_gopt apps_common nm_fs_posix nm_iam)

install(TARGETS udp_tunnel_device
  RUNTIME DESTINATION bin
  LIBRARY DESTINATION lib
  PUBLIC_HEADER DESTINATION include/nabto
  )
