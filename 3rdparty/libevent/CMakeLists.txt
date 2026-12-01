
  set(EVENT__DISABLE_OPENSSL ON CACHE BOOL "disable libevent openssl")
  set(EVENT__DISABLE_BENCHMARK ON CACHE BOOL "disable libevent benchmarks")
  set(EVENT__DISABLE_TESTS ON CACHE BOOL "disable libevent tests")
  set(EVENT__DISABLE_REGRESS ON CACHE BOOL "disable libevent regression tests")
  set(EVENT__DISABLE_SAMPLES ON CACHE BOOL "disable libevent samples")
  set(EVENT__DISABLE_MBEDTLS ON CACHE BOOL "disable libevent mbedtls")
  set(EVENT__DISABLE_OPENSSL ON CACHE BOOL "disable libevent openssl")
  set(EVENT__LIBRARY_TYPE STATIC CACHE STRING "libevent library type")

  #if (WIN32)
  #  set(libevent_patch_command ${CMAKE_CURRENT_LIST_DIR}/apply_patch.bat ${CMAKE_CURRENT_LIST_DIR}/patches/libevent.patch)
  #else()
    set(libevent_patch_command git apply --index -3 ${CMAKE_CURRENT_LIST_DIR}/patches/libevent.patch)
  #endif()

  FetchContent_Declare(
    Libevent
    GIT_REPOSITORY https://github.com/libevent/libevent.git
    GIT_TAG        d82464a277d0f42703702c4dfd9af6af38595a83
    PATCH_COMMAND  ${libevent_patch_command}
    OVERRIDE_FIND_PACKAGE
  )
  FetchContent_MakeAvailable(Libevent)
