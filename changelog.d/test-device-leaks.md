### Bug fixes
 * `nabto_device_test_tcp()` no longer leaks a TCP socket on every run. The
   echo test's socket was not destroyed before the RST test created its own,
   so on platforms with a small file descriptor table repeated runs exhausted
   it.
 * `nabto_device_test_free()` now frees the DTLS client of a test device built
   with mbedTLS or wolfSSL. It leaked about 3.5 KB with mbedTLS for each test
   device.
