find_package(Boost CONFIG COMPONENTS asio unit_test_framework)
find_package(nlohmann_json REQUIRED)
find_package(NabtoCommon REQUIRED)

set(CMAKE_CXX_STANDARD 20)

set(util_src
  util/io_service.cpp
  util/tcp_echo_server.cpp
  util/helper.cpp

)

set(test_src
  unit_test.cpp

  platform/test_platform.cpp
  platform/test_platform_test.cpp

  fixtures/coap_server/coap_server_test.cpp
  tests/network/tcp_test.cpp
  tests/network/udp_test.cpp
  tests/platform/hex_test.cpp
  tests/platform/ip_address_test.cpp
  tests/platform/logging_test.cpp
  tests/platform/timestamp_test.cpp
  tests/platform/thread_event_queue_test.cpp
  tests/platform/np_completion_event_test.cpp
#  tests/platform/event_queue_test.cpp
#  tests/api/event_handler_test.cpp
  tests/api/error_codes_test.cpp
  tests/api/device_api.cpp
  tests/api/virtual_connection_test.cpp
  tests/api/virtual_stream_test.cpp
  tests/api/stream_stats_test.cpp
  tests/api/authorization_test.cpp
  tests/api/new_free.cpp
  tests/api/create_sct.cpp
  tests/api/private_key_test.cpp
  tests/api/password_authorization_request_test.cpp
  tests/api/fcm_test.cpp
  tests/api/ice_servers_test.cpp
  tests/api/service_invoke_test.cpp
  tests/api/shutdown.cpp
  tests/api/attached_shutdown_test.cpp
  tests/api/get_attach_certificate_expiration.cpp
  tests/attach/attach_test.cpp
  tests/attach/basestation_fixture_test.cpp
  tests/iam/iam.cpp
  tests/iam/iam_util.cpp
  tests/iam/state.cpp
  tests/iam/serializer.cpp
  tests/policies/condition_test.cpp
  tests/policies/condition_json_test.cpp
  tests/policies/statement_test.cpp
  tests/policies/statement_json_test.cpp
  tests/policies/policy_test.cpp
  tests/policies/policy_json_test.cpp
  tests/rendezvous/rendezvous_test.cpp
  tests/dns/dns_test.cpp
  tests/local_ping/local_ping_test.cpp
  tests/core/nc_coap_rest_error_test.cpp
  tests/core/nc_dns_multi_resolver_test.cpp
  tests/core/watchdog_test.cpp
  tests/core/nc_alloc_failure_test.cpp
  tests/core/nc_coap_server_test.cpp
  tests/core/nc_keep_alive_test.cpp
  tests/core/nc_stun_test.cpp
  tests/core/nc_stream_demux_test.cpp
  tests/core/nc_client_connection_channel_test.cpp
  tests/core/nc_datagram_test.cpp
  tests/udp_tunnel/udp_tunnel_codec_test.cpp
  tests/udp_tunnel/udp_tunnel_flow_test.cpp
  tests/udp_tunnel/udp_tunnel_send_test.cpp
  tests/spake2/spake2_test.cpp
  tests/spake2/spake2_mbedtls_test.cpp
  tests/spake2/spake2_wolfssl_test.cpp
  tests/spake2/spake2_openssl_test.cpp
  tests/dtls/dtls_record_size_test.cpp
  tests/dtls/dtls_destroy_test.cpp
  tests/dtls/dtls_wolfssl_mtu_test.cpp
  tests/dtls/dtls_wolfssl_cli_test.cpp
  tests/dtls/dtls_openssl_test.cpp
  ../src/api_test/nabto_device_test_logging.c
  )

# Uses the POSIX file system api
if (UNIX)
  list(APPEND test_src tests/fs/nm_fs_posix_test.cpp)
endif()

if (HAVE_SELECT_UNIX)
  list(APPEND test_src tests/network/select_unix_test.cpp)
endif()

add_subdirectory(fixtures/udp_server)
add_subdirectory(fixtures/coap_server)
add_subdirectory(fixtures/dtls_server)

add_library(test_util ${util_src})
target_include_directories(test_util PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(test_util Boost::asio NabtoCommon::nn nabto_device)


add_executable(embedded_unit_test "${test_src}")
target_link_libraries(embedded_unit_test

  #test_platform
  Boost::unit_test_framework
  Boost::asio
  nm_communication_buffer
  #common_util
  nc_core
  dtls_server_cpp
  nm_logging_test
  nm_iam
  nm_fs_posix
  nabto_device
  np_platform
  nm_event_queue
  test_util
  )

if (HAVE_SELECT_UNIX)
  target_link_libraries(embedded_unit_test
    nm_select_unix
    nm_unix_dns
    nm_unix_timestamp
    )
endif()

target_link_libraries(embedded_unit_test nm_libevent nlohmann_json::nlohmann_json)

if (NABTO_DEVICE_OPENSSL)
  find_package(OpenSSL 3.5 REQUIRED)
  target_link_libraries(embedded_unit_test OpenSSL::SSL OpenSSL::Crypto)
endif()

target_include_directories(embedded_unit_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
# The test vectors are compiled into the test, so an installed test runs
# without the source tree, for example on a target.
set(test_vectors_json "${CMAKE_CURRENT_SOURCE_DIR}/../test-vectors/udp_tunnel_fragments.json")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${test_vectors_json}")
file(READ "${test_vectors_json}" test_vectors_hex HEX)
string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," test_vectors_bytes "${test_vectors_hex}")
string(REGEX REPLACE "(................................................................................)" "\\1\n" test_vectors_bytes "${test_vectors_bytes}")
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/udp_tunnel_fragments_json.cpp" CONTENT
"// Generated from test-vectors/udp_tunnel_fragments.json
#include <cstddef>
extern const unsigned char nabtoTestUdpTunnelFragmentsJson[];
extern const size_t nabtoTestUdpTunnelFragmentsJsonSize;
const unsigned char nabtoTestUdpTunnelFragmentsJson[] = {
@test_vectors_bytes@
};
const size_t nabtoTestUdpTunnelFragmentsJsonSize = sizeof(nabtoTestUdpTunnelFragmentsJson);
" @ONLY)
target_sources(embedded_unit_test PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/udp_tunnel_fragments_json.cpp")
target_include_directories(embedded_unit_test PRIVATE platform)
target_include_directories(embedded_unit_test PRIVATE "../nabto-common/components")

install(TARGETS embedded_unit_test
  RUNTIME DESTINATION bin
  )
