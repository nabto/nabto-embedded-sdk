# Changelog

## [5.16.2] 2026-12-16

### Bug fixes
 * A device now attaches again after it failed to create the DTLS connection
   of an attach, for example because it was out of memory. Before, the device
   stayed offline until the application restarted it and the event queue
   thread used a full CPU core.
 * The CoAP server no longer uses a full CPU core when it cannot allocate a
   communication buffer for an ACK, RST, error response or notification, for
   example because the device is out of memory. Before, the packet stayed the
   next one to send and the event queue thread tried again at once for as long
   as the allocation failed. The packet is now dropped as if it was lost on the
   way, as is a packet which does not fit the communication buffer.
 * A CoAP request the device sends, e.g. to the basestation, is no longer
   ended with a decode error when no communication buffer can be allocated for
   it. It is dropped as if it was lost on the way, so it is retransmitted, and
   it ends with a timeout if it is never sent.
 * The network thread of the `select_unix` module no longer stops serving its
   sockets when a signal interrupts its `select` call. Before, the thread
   blocked on its notify pipe until the next socket operation was started, so
   an idle device stopped receiving packets. Only platforms which use
   `src/modules/select_unix` were affected, not the default libevent platform.
 * `nabto_device_test_tcp()` no longer leaks a TCP socket on every run. The
   echo test's socket was not destroyed before the RST test created its own,
   so on platforms with a small file descriptor table repeated runs exhausted
   it.
 * `nabto_device_test_free()` now frees the DTLS client of a test device built
   with mbedTLS or wolfSSL. It leaked about 3.5 KB with mbedTLS for each test
   device.

## [5.16.1] 2026-12-11

### Bug fixes
 * The version a build derives from git is now the same whichever order git
   lists the tags of the commit in. When several `v*` tags point at the built
   commit, a final release (`v5.3.0`) is preferred over pre-releases
   (`v5.3.0-alpha.0`), and among several the highest version is used. Tags
   which do not start with `v` and a digit are ignored; before, any tag was
   used, with its first character removed.
 * `nm_iam_load_state()` no longer fails on a device whose platform has no
   mDNS support when the IAM state has a friendly name. The friendly name is
   kept in the state and served by `GET /iam/device-info`, but is not
   advertised over mDNS.

## [5.16.0] 2026-12-09

### Added
 * Experimental: Nabto Edge datagrams and UDP tunnels. A device can offer a
   local UDP service to its clients with
   `nabto_device_add_udp_tunnel_service` and the other
   `nabto_device_*_udp_tunnel_*` functions in `nabto_device_experimental.h`.
   A client with the matching experimental client SDK opens a tunnel to the
   service and gets a local UDP port. The feature, its protocol and its API
   can change or be removed in a later release without notice.
 * * From the first UDP tunnel service on, the device serves CoAP paths below
     `/experimental`. A device which adds no UDP tunnel service is not
     affected.
 * * UDP tunnel flows are authorized with the IAM actions
     `UdpTunnel:ListServices`, `UdpTunnel:GetService` and `UdpTunnel:Connect`.
 * `udp_tunnel_device`, the UDP counterpart of `tcp_tunnel_device`, in `apps/`
   and as a release asset. The example `simple_udp_tunnel` shows the API
   without access control. Both are experimental.
 * `nm_unix_dns_resolver_stop()` for platform integrations which use the unix
   DNS resolver. It resolves outstanding requests with `NABTO_EC_STOPPED` and
   should be called from `nabto_device_platform_stop_blocking()`. The
   select_unix platform integration example does this.
 * CMake option `NABTO_DEVICE_LIFETIME_CHECKS`. When enabled, the device
   aborts on a broken resource lifetime contract, e.g. a completion event which
   is resolved twice or deinitialized while its operation is outstanding.
   Without the option such violations are logged as errors. It is meant for
   debug and test builds of the SDK and of custom platform integrations.
 * The Linux release assets include a CycloneDX SBOM for each executable,
   `tcp_tunnel_device_<target>.cdx.json` and
   `thermostat_device_<target>.cdx.json`. They list the components linked into
   the executable with the versions the build actually used, including musl and
   the GCC runtime.
 * OpenSSL can be used as the DTLS, password authentication (SPAKE2) and
   random module instead of mbedtls. Build with `-DNABTO_DEVICE_OPENSSL=ON`, or
   define `NABTO_DEVICE_OPENSSL` when not building with CMake. OpenSSL 3.5 or
   newer is required. The `linux_vcpkg_openssl` CMake preset builds it with
   OpenSSL from vcpkg (the `openssl` manifest feature).
 * * Device fingerprints, certificates and private keys are the same as with
     mbedtls, so a device keeps its identity when it changes module.
 * * The examples and tests still use mbedtls directly, so mbedtls is still
     needed to build them.

### Changed
 * `nabto_device_stop()` waits up to 2 seconds for the operations the device
   has started to finish, e.g. a closing connection or the basestation
   attach sending its last DTLS packet, before the platform is stopped. An operation
   which does not finish in time is logged as an error, and the objects using
   it are not freed, rather than freed while in use.
 * The contract for custom platform integrations is now documented in the
   platform interface headers: every completion event given to a UDP, TCP, DNS
   or mDNS implementation is resolved exactly once, also when the operation is
   aborted, and no completion event is resolved after
   `nabto_device_platform_stop_blocking()` returns. A TCP read, write or
   connect started while the same operation is outstanding resolves the new
   completion event with `NABTO_EC_OPERATION_IN_PROGRESS`.
 * Initializing the same stream, authorization or password authentication
   listener twice with the same registration now returns
   `NABTO_DEVICE_EC_INVALID_STATE`. It used to return
   `NABTO_DEVICE_EC_OPERATION_IN_PROGRESS` (streams) or
   `NABTO_DEVICE_EC_IN_USE`. Initializing a second listener for a
   registration which is in use still returns those codes.

### Bug fixes
 * `nm_iam_add_user_fingerprint()` no longer crashes when the fingerprint name
   is `NULL`, which the documentation allows.
 * `nabto_device_authorization_request_get_attribute_name()` and
   `nabto_device_authorization_request_get_attribute_value()` return `NULL`
   for an index out of range instead of crashing.
 * `nabto_device_connection_get_password_authentication_username()` returns
   `NABTO_DEVICE_EC_INVALID_STATE` instead of crashing when called on a
   connection which has not attempted password authentication.
 * Streams and virtual streams create their completion events when the stream
   is created instead of on every operation. If the event could not be
   created because the device was out of memory, the operation's future
   never resolved. Now the stream is not created; a new stream is dropped and
   `nabto_device_virtual_stream_new()` returns `NULL`.
 * Fixed a NULL dereference in `nabto_device_get_attach_certificate_expiration()`
   when the device was not attached, e.g. before the first attach or while
   reattaching. It now returns `NABTO_DEVICE_EC_NOT_ATTACHED`, as documented.
 * Fixed a memory leak when a CoAP listener is stopped while requests are
   queued on it. The queued requests were answered with 503 but never freed,
   so every such request leaked, including the whole virtual CoAP request
   for requests made on virtual connections.
 * Fixed undefined behaviour when trace logging CoAP packets with a Uri-Path or
   Uri-Host option. The option length was passed as a `size_t` where `printf`
   expects an `int` precision, which on 64 bit platforms could print garbage or
   crash.
 * The device no longer passes a `NULL` string to the logger when the
   basestation answers a TURN server or service invoke request with an error
   whose payload is marked as CBOR but cannot be parsed.
 * Fixed a use-after-free of the hostname during DNS resolution. The core made
   its own copy of the hostname for a resolve, but gave the caller's string to
   the platform's DNS module. If the STUN or basestation hostname was changed
   during the resolve, the old string was freed while the DNS module could
   still be using it. The unix DNS resolver (`nm_unix_dns`), which reads the
   hostname later on its own thread, was affected.
 * A device kept sending to a client on the relay after the client had moved
   the connection to a direct (P2P) channel. Traffic from the client used the
   direct channel while traffic from the device stayed on the relay, which
   cost relay bandwidth and gave device to client traffic the latency and
   throughput of the relay. Keep alive requests the client sent on a new
   channel were also answered on the old channel, and the
   `NABTO_DEVICE_CONNECTION_EVENT_CHANNEL_CHANGED` connection event was never
   emitted. This affected the default build, where the device is the DTLS
   server, with mbedTLS, wolfSSL and OpenSSL, since 5.11.0. Builds with
   `NABTO_DEVICE_DTLS_CLIENT_ONLY` were not affected.
 * `nabto_device_future_wait` could return before the future was resolved
   when the condition variable woke up spuriously, which the operating system
   is allowed to do. It then returned `NABTO_DEVICE_EC_OK` for an operation
   which had not completed. It now waits until the future is resolved.
 * The IAM CoAP endpoint for adding a fingerprint to a user,
   `PUT /iam/users/{user}/fingerprints/{fingerprint}`, now rejects
   fingerprints which are not 64 characters and fingerprint names longer than
   the display name limit, as setting a fingerprint already did. Such values
   were saved and made the saved IAM state fail to load at the next start.
 * Local initial pairing now refuses a client whose fingerprint already
   belongs to another user, with 409, as the other pairing modes do, and
   `GET /iam/pairing` no longer lists LocalInitial for such a client.
   Previously the fingerprint was added to the initial user as well, so one
   fingerprint could belong to two users and which user a connection was
   treated as depended on the order of the users.
 * Local open and password open pairing now respect `nm_iam_set_max_users`.
   Only creating users through the IAM API was limited, so open pairing
   could add users beyond the limit. A state with more users than the limit
   is rejected when it is loaded, so the device could fail to load its own
   saved state at the next start.
 * Fixed a memory leak in IAM password open pairing. A client which sent a
   `Password` in the request (the unsupported 5.1 pairing flow) leaked the
   client fingerprint on every request.
 * The keep-alive request and response length was written through a `size_t*`
   pointing at the 16-bit length of the DTLS send context, overwriting the
   channel id and padding next to it. On big-endian 64-bit targets the length
   ended up as 0, so empty keep-alives were sent and connections and the
   basestation attachment were closed by keep-alive timeout.
 * When sending a keep-alive request or response failed immediately, for
   example while the DTLS connection was not ready, the keep-alive stayed
   marked as sending. No further keep-alives were sent or answered on the
   connection or the basestation attachment, and keep-alive timeouts were no
   longer detected.
 * Fixed a data race in the libevent DNS resolver which could corrupt its list
   of outstanding requests. A new request was added to the list without the
   lock which protects it, while an answered request was removed from it on the
   libevent thread.
 * Stopping an authorization request listener now detaches it from the
   device. Previously the device kept using the listener after it was stopped
   and freed, so the next authorization request accessed freed memory, and
   `nabto_device_authorization_request_init_listener` returned
   `NABTO_DEVICE_EC_IN_USE` for any new listener.
 * `nabto_device_listener_free()` stops a listener which has not been
   stopped, so the device does not keep using a freed listener.
 * TCP tunnel connections were freed while an operation on the stream or the
   TCP connection could still be outstanding, e.g. when the device was
   stopped while a tunnel was in use.
 * The libevent UDP and TCP modules could complete an operation twice when a
   socket was aborted while the libevent thread completed the same
   operation, and a TCP read could write into the buffer of a read which had
   already been aborted.
 * The DTLS client used for the basestation attach could report that the
   connection was closed twice, when a packet was being sent as the
   connection failed.
 * Creating a DTLS connection which failed half way, e.g. when out of memory,
   leaked the partially created connection.
 * A DTLS packet for a client connection on an unknown channel is now dropped
   instead of blocking all further packets on the connection.
 * The libevent TCP module resolved the wrong completion event when
   `np_tcp_async_read` was called while a read was already pending. The
   pending read was completed with `NABTO_EC_OPERATION_IN_PROGRESS`, and later
   completed a second time, while the new read was never completed. Now the new
   read fails with `NABTO_EC_OPERATION_IN_PROGRESS` and the pending read is left
   alone, as in the select_unix module. `np_tcp_async_connect` on a socket
   which is already connecting is rejected the same way, instead of replacing
   the pending connect. Operations started on an aborted socket fail with
   `NABTO_EC_ABORTED`.
 * The select_unix TCP and UDP modules could complete an operation twice when
   a socket was aborted while the network thread completed the same
   operation.
 * The unix DNS resolver could complete a request after the device was
   stopped, and wrote the result into memory the device had already freed.
   It now copies the host name and only writes the result if the request is
   still outstanding.
 * Freeing a TCP probe with an outstanding reachability check used freed
   memory. The check is now aborted and its future resolved.
 * A CoAP packet which could not be handed to the DTLS connection, e.g.
   because the connection was closing, stalled the CoAP server or client for
   all connections. Such a packet is now dropped. A stream RST which could
   not be sent blocked all later RSTs in the same way.
 * Fixed a race in the thread event queue used by the Linux and macOS
   platforms and by custom platforms built on `thread_event_queue`. An event
   which was cancelled or destroyed just as the event queue thread picked it
   up could still have its callback executed, after the event had been freed.
 * `thread_event_queue_stop_blocking()` no longer leaves the queue mutex
   locked when it is called on a queue which is already stopped.
 * Fixed a use-after-free when `nabto_device_stream_free()` was called while
   an accept, read, write or close operation on the stream was outstanding.
   The futures of such operations are now resolved when the stream is freed,
   typically with `NABTO_DEVICE_EC_ABORTED`.
 * Fixed a use-after-free and double free when
   `nabto_device_virtual_stream_open()` was called with a port that had no
   stream listener. The open future now resolves with
   `NABTO_DEVICE_EC_STOPPED`, and the virtual stream can be freed safely.
 * The `nabto_device_virtual_stream_open()` future now resolves with
   `NABTO_DEVICE_EC_STOPPED` when the application frees the new stream without
   accepting it, as documented. Previously it never resolved.
 * Fixed a use-after-free when `nabto_device_virtual_stream_free()` was called
   while an operation on the virtual stream was outstanding. The futures of
   such operations are resolved with `NABTO_DEVICE_EC_ABORTED`.
 * Freeing a virtual connection now stops the streams on it, instead of
   leaving them with a pointer to the freed connection.
 * Fixed a data race when listeners were created and freed from several
   threads at once. `nabto_device_listener_new()` added the listener to the
   device's list of listeners without holding the device lock, which could
   corrupt the list and crash. `nabto_device_stop()` also walked the list
   without holding the lock while another thread could free a listener.
 * Fixed a crash in `nm_select_unix_init` when `pipe()` failed. The error was
   logged with `%s` but given `errno`, an `int`, so the logger read it as a
   string pointer. The error is now logged with `strerror(errno)`.
 * Fixed log statements whose arguments did not match their format strings.
   Stream IDs and the SCT version are 64 bit and were printed with `%u`, which
   prints the wrong value and shifts any later arguments on 32 bit targets.
   `size_t` values passed for `%d`/`%u` are now cast. The UDP receive error log
   in the core read an argument that was never passed, and now prints the error
   code.
 * Fixed a stream which stalled for good when the ack reopening a closed
   receive window was lost. The sender now probes a closed window.
 * Fixed CoAP observe registrations being accepted for a request whose
   connection was already closed, and the CoAP client sending a queued ACK or
   RST on a connection after it was removed.
 * Fixed a number of stream issues found in the same audit: fast retransmit
   stopped working after the stream's logical stamp wrapped, a stream whose
   connection died reported a clean close although sent data was still unacked
   (and an abort although both fins had been exchanged), the syn retransmission
   backoff grew faster than intended, and the read closed event was never
   raised.
 * Fixed CoAP observers being dropped. The server's observe sequence number
   was not wrapped at 24 bits, so an observer was removed after 2^24
   notifications, and the client answered a notification arriving before the
   previous one had been handled with a RST, which cancelled the observation.
 * Fixed a number of CoAP block transfer, retransmission and memory leak
   issues, and stream segment size negotiation and congestion window
   accounting, found in the same audit.
 * Fixed the hostname from a basestation redirect being allocated with
   `calloc()` but freed with the SDK allocator. On platforms which set a custom
   allocator this freed memory the allocator did not own.
 * Fixed rendezvous client requests not being answered. The connection id in
   the request was compared one byte off against the connection ids of the
   open connections, so the device did not recognise the connection and did
   not send a rendezvous response.
 * The select_unix network module never fell back to an IPv4 UDP socket when
   IPv6 socket creation failed. It checked the old socket field, which is
   still invalid at that point, instead of the newly created IPv4 socket, so
   UDP socket creation failed and the IPv4 socket was leaked. When setting
   `IPV6_V6ONLY` failed, the new socket was also leaked instead of closed.
 * Fixed a crash in the select based unix platform (`nm_select_unix`) when a
   TCP socket had been created but not yet connected while the select loop
   handled other sockets. The socket's invalid file descriptor was passed to
   `FD_ISSET`, which aborts the process with "bit out of range 0 - FD_SETSIZE
   on fd_set" when built with `_FORTIFY_SOURCE`, the default on Ubuntu.
 * When binding a UDP socket failed, for example because the port was in use,
   the select_unix module and the mDNS sockets of the select_unix and
   libevent modules closed the socket but kept its descriptor number. Freeing
   the socket closed that number again, and if it had been reused in the
   meantime, it closed an unrelated file or socket in the process.
 * If `nabto_device_virtual_coap_request_set_payload()` or
   `nabto_device_service_invocation_set_message()` failed to allocate memory
   after a previous successful call, the old length was kept with a missing
   buffer, and executing the request read from a NULL pointer. A failed call
   now leaves the request without a payload. The virtual CoAP request also no
   longer leaks the previous payload when the payload is set twice.
 * Fixed a use-after-free when `nabto_device_stream_close()` was called while
   an earlier close of the same stream was outstanding. The second close now
   resolves with `NABTO_DEVICE_EC_OPERATION_IN_PROGRESS`, as documented, and
   the first close is not affected.
 * `nabto_device_stream_init_listener` and
   `nabto_device_stream_init_listener_ephemeral` returned with the device
   mutex locked when they failed, for example when the stream port was
   already in use, so the device hung on the next call. When the port was in
   use the listener was also left pointing at freed memory. Both now unlock
   on every path and leave the listener unused on failure.
 * A stream stopped sending packets if a DTLS send was rejected, because the
   connection was closing. The failed packet is now treated as lost, and the
   stream continues, retransmitting it.
 * `nabto_device_add_tcp_tunnel_service` freed nothing when adding the
   service failed, leaking the service. It now also returns
   `NABTO_DEVICE_EC_IN_USE` for a service id which is already in use.
   Previously the second service was added but could never be reached, as
   lookups by id found the first one. The TCP tunnel device app therefore
   stops at startup if its services file has two services with the same id.
 * On a platform without a TCP module, `nabto_device_add_tcp_tunnel_service()`,
   `nabto_device_remove_tcp_tunnel_service()`,
   `nabto_device_add_tcp_tunnel_service_metadata()`,
   `nabto_device_remove_tcp_tunnel_service_metadata()` and
   `nabto_device_limit_tcp_tunnel_connections()` now return
   `NABTO_DEVICE_EC_NOT_IMPLEMENTED`. They used to dereference the TCP tunnel
   state, which is not initialized without a TCP module.
 * Fixed a crash in the unix DNS resolver (`nm_unix_dns`) when it was stopped
   while DNS requests were still queued. Stopping the resolver dereferenced a
   NULL pointer instead of failing the queued requests with
   `NABTO_EC_STOPPED`. The resolver is used by the select_unix platform
   integration example and the platform integration steps.
 * `nabto_device_virtual_coap_request_execute()` on a request which has been
   executed resolves with `NABTO_DEVICE_EC_INVALID_STATE`. It replaced the
   first request, which was leaked, and a first request still in flight
   resolved the second future.
 * `nabto_device_virtual_connection_close()` resolves its future with
   `NABTO_DEVICE_EC_NOT_IMPLEMENTED`. The future was never resolved. A virtual
   connection is closed by freeing it.
 * `nabto_device_virtual_connection_set_client_fingerprint()` requires 64 hex
   characters like the device fingerprint setter, and neither setter can
   crash when out of memory.
 * `nabto_device_virtual_coap_request_get_response_content_format()` and
   `_get_response_payload()` return `NABTO_DEVICE_EC_NO_DATA`, as documented,
   when the response has no content format or payload. They returned
   `NABTO_DEVICE_EC_UNKNOWN`, or content format 0.
 * A virtual CoAP request without a payload or content format looks like one
   on a real connection to the application:
   `nabto_device_coap_request_get_payload()` and
   `nabto_device_coap_request_get_content_format()` no longer return an empty
   payload and content format 0.
 * Setting the response payload of a virtual CoAP request twice, or sending
   an error response after setting it, no longer leaks the first payload.
 * A virtual CoAP request freed by the application with
   `nabto_device_coap_request_free()` without a response now gets a 500
   response, as a request on a real connection does. The virtual request's
   future was not resolved until the virtual connection was freed.
 * Aborting or freeing the application's end of a virtual stream now resolves
   the virtual client's outstanding read, write and close with
   `NABTO_DEVICE_EC_ABORTED`. They were never resolved, and reads started
   afterwards were not resolved either.
 * Aborting or freeing a virtual stream now resolves the application's close
   when it waits for an outstanding write.
 * When one end of a virtual stream closed while its write was only partly
   read, the other end got `NABTO_DEVICE_EC_EOF` on its next read. The rest of
   the data was lost and the write and close were never resolved. The reader
   now gets the rest of the data first, then EOF.
 * A read all which is not filled when the other end closes resolves with
   `NABTO_DEVICE_EC_EOF` in both directions. The application's read all
   resolved with `NABTO_DEVICE_EC_OK` in this case.
 * `nabto_device_virtual_stream_close()` resolves with
   `NABTO_DEVICE_EC_STOPPED` on an aborted stream, like
   `nabto_device_virtual_stream_write()`. It resolved with
   `NABTO_DEVICE_EC_OK`.
 * `nabto_device_virtual_stream_read_all()` and `_read_some()` on a virtual
   stream which has been aborted now resolve with `NABTO_DEVICE_EC_ABORTED`.
   The read used to be stored and never resolved, so the future hung, the
   stream was leaked and `nabto_device_stop()` waited for its drain timeout.
 * `nabto_device_virtual_stream_read_all` returned without releasing the device
   mutex when a read was already in progress on the stream. The future was
   resolved with `NABTO_DEVICE_EC_OPERATION_IN_PROGRESS`, but every later call
   into the device, and the device's own event thread, then blocked forever.
 * wolfSSL builds: if setting the SNI hostname of the DTLS connection to the
   basestation failed, e.g. when out of memory, the freed connection was kept
   by the attacher and freed again later, leading to a use after free and a
   double free.
 * With wolfSSL, the DTLS sequence number given to the connection was read one
   byte too late in the record header, so it held the low epoch byte, the
   sequence number and the first byte of the record length instead of the epoch
   and sequence number. It now matches the value mbedtls reports. The value
   decides which channel a client connection switches to.
 * With the wolfSSL DTLS module, a failure to sign the device certificate was
   not detected. The negative error code was then used as the certificate
   length when converting it to PEM, which read past the certificate buffer.
 * Fixed a busy spin in the event queue thread on 32 bit platforms. The absolute deadline given to `pthread_cond_timedwait` was narrowed to `long` before being divided, which on a 32 bit target placed it in 1970. Every timed wait then returned `ETIMEDOUT` immediately and an idle device consumed a full CPU core.

### Security
 * A password authentication request (`POST /p2p/pwd-auth/1`) whose CBOR
   payload is not a map is now rejected with 4.00 Bad Request. It was read as a
   map anyway, which aborted the device in builds with assertions enabled, and
   was undefined behaviour otherwise. Any client could send it before
   authenticating.
 * An ICE servers response from the basestation with an element which is not a
   map is now rejected as a bad response, instead of being read as a map.
 * A client connection now switches to a new client endpoint (ip and port)
   only after DTLS has authenticated a packet from it. Before, any packet
   carrying the connection id moved the device's traffic for the connection
   to the packet's source, before DTLS had checked it. Anyone who had seen the
   connection id, e.g. on the network path, could then redirect the device's
   traffic to themselves and stop the connection from working. The traffic
   stayed encrypted.
 * CoAP request bodies are now limited to 1 MB. A body sent in Block1 chunks
   is reassembled in memory before the resource handler is called, and there
   was no limit, so a single client could make the device allocate memory
   until it ran out. A larger request is answered with 4.13 Request Entity Too
   Large and never reaches the handler.
 * `nabto_device_set_server_url()`, `nabto_device_set_product_id()`,
   `nabto_device_set_device_id()`, `nabto_device_set_app_name()` and
   `nabto_device_set_app_version()` now return
   `NABTO_DEVICE_EC_INVALID_STATE` after `nabto_device_start()`. They used to
   free the old string while the device still used it for attaching to the
   basestation, which was a use-after-free on the next attach. The
   documentation already required these to be called before
   `nabto_device_start()`.
 * The DTLS modules now keep datagrams 16 bytes smaller than a communication
   buffer. Datagrams on client connections get a 16 byte connection id header
   inserted in front of them in the same buffer, and a datagram filling the
   whole buffer was written up to 16 bytes past its end. With the default
   1500 byte communication buffer no datagram was large enough to trigger
   this, but builds with a smaller `NABTO_COMMUNICATION_BUFFER_LENGTH` could
   be affected during the DTLS handshake. CoAP packets are now limited to 16
   bytes less than before, to keep room for the header.
 * Fixed a heap buffer overflow in the mbedtls and wolfSSL DTLS modules. A
   DTLS record larger than a communication buffer was copied into one without
   a length check. The DTLS MTU is now set to the communication buffer size,
   records which still do not fit are dropped, and the CoAP client and server
   leave room for the DTLS record overhead (`NP_DTLS_MAX_RECORD_OVERHEAD`).
 * * With wolfSSL the MTU is only set when wolfSSL is built with
     `WOLFSSL_DTLS_MTU` (`--enable-dtls-mtu`), which is recommended.
 * Fixed a use-after-free in `nabto_device_fcm_stop()` and
   `nabto_device_service_invocation_stop()` when called after the request had
   completed.
 * `nabto_device_fcm_notification_free()` and
   `nabto_device_service_invocation_free()` now abort a request which is still
   in progress, and resolve its future with `NABTO_DEVICE_EC_STOPPED`.
   Previously a late response from the basestation was written into the freed
   object.
 * Fixed the IAM CoAP handlers sending several responses to a request with an
   invalid content format or a CBOR payload which could not be parsed. Each
   extra response leaked the payload of the previous one, so a client could
   exhaust the memory of the device. Exactly one response is now sent.
 * Fixed a use-after-free in the IAM `POST /iam/users/{user}/fcm-test` handler
   when sending the test notification failed, for example because the device
   was not attached.
 * Fixed a crash when a client sent `null` as an item in the notification
   categories of `PUT /iam/users/{user}/notification-categories`. The payload
   was decoded before the access check, so any connected client could crash
   the device. The access check is now done before the payload is decoded and
   `null` items are rejected with 400.
 * Fixed a crash when a client with `IAM:CreateUser` sent `null` as the
   `Username` to `POST /iam/users`. It is now rejected with 400.
 * Fixed a crash in `nabto_device_stop()` when an ICE servers request had been
   created with `nabto_device_ice_servers_request_new()` but not sent. The same
   crash happened when the basestation connection was reset before the request
   was sent. A request sent after the device had reattached used the old,
   freed basestation connection.
 * `nabto_device_ice_servers_request_new()` no longer touches the device
   without holding its lock.
 * `nabto_device_ice_servers_request_free()` now resolves the future of a
   request which is still in progress with `NABTO_DEVICE_EC_STOPPED`.
   Previously the future was never resolved.
 * Fixed a division by zero, and a keep alive timer spinning the event loop,
   when the basestation sent keep alive settings with a zero or very small
   retry interval. The settings were also truncated to 32 bit before use. Keep
   alive settings which are out of range are now ignored and the defaults are
   kept.
 * A connection authorized with `nm_iam_authorize_connection` no longer keeps
   a pointer to the user. Deleting the user, or loading a new state with
   `nm_iam_load_state`, freed the user while the connection was still open,
   after which access checks and `GET /iam/me` read freed memory and could
   send it to the client. The connection is now authorized as the username,
   which is looked up each time it is used: if the user is deleted, the
   connection is treated as unpaired.
 * * `struct nm_iam_authorized_connection` now holds `char* username` instead
   of `struct nm_iam_user* user`.
 * A client connection which was closed while the device was still sending a
   DTLS packet on it was never freed. A remote peer could trigger this without
   authenticating, e.g. with a DTLS ClientHello the device rejects, and leak
   one connection per packet until the device ran out of memory. Such a
   connection is now freed once the packet is done, and the DTLS layer no
   longer calls into a connection which has already been closed.
 * Initializing a listener which is already initialized, e.g. calling
   `nabto_device_coap_init_listener()` or `nabto_device_stream_init_listener()`
   twice with the same listener, now fails with
   `NABTO_DEVICE_EC_INVALID_STATE`. The first registration used to stay in
   place, pointing at the listener, so a CoAP request or stream for it was
   delivered to the listener after it had been freed. A stopped listener can
   still be initialized again.
 * Updated nabto-common with a second round of security audit fixes. A
   connected client could previously make the device allocate stream receive
   buffers without bound by sending data the application did not read, bypass
   stream replay protection by sending a syn|ack to the device, and crash the
   device by removing a CoAP resource in the middle of a Block1 transfer or by
   sending requests to a route with a `{parameter}` segment while the device
   was out of memory.
 * Updated nabto-common with a third round of security audit fixes. A
   replayed stream syn could previously make a client establish a stream it
   never opened, and a single large stream write queued segments until memory
   ran out, ignoring the congestion window, the receiver's window and the send
   list limit. A large write now queues what the stream can send and reports
   the rest as not written.
 * Updated nabto-common with the fixes from its security audit. A connected
   client could previously read device heap memory or crash the device through
   a CoAP Block2 request, exhaust device memory with a single stream packet, a
   long CoAP Block1 request or many CoAP observers, and a single mDNS packet
   could hang or crash the device. STUN responses are now checked against the
   transaction id of the request they answer.
 * * The CoAP request body size and the number of CoAP observers can now be
     limited, but nabto-common defaults both to unlimited; the SDK does not set
     them yet.
 * Files written by the POSIX file system module, such as the private key of the
   device, were created with the default mode, typically readable by all users.
   They are now created with mode 0600 and are written to a temporary file which
   is renamed over the target, so a crash while writing no longer leaves a
   truncated file. An existing key file keeps its old permissions until it is
   written again.
 * The select_unix network module now refuses sockets whose file descriptor
   does not fit in an `fd_set`. When the process file descriptor limit is
   above `FD_SETSIZE` (1024), as in many container setups, `FD_SET` and
   `FD_ISSET` on such a descriptor wrote and read outside the `fd_set`. TCP
   tunnel connections opened by clients could push descriptors that high.
 * `nabto_device_set_root_certs` now replaces the trusted root certificates,
   as documented, instead of adding to them. Previously the default
   "Nabto Root CA 1" stayed trusted next to the certificates given, so a
   device configured to trust only its own root still accepted basestation
   certificates issued under the default root. If the certificates cannot be
   loaded, no root certificates are trusted until the call succeeds.
 * The username a connection is password authenticated as now only changes
   when a password authentication completes. Previously the first step of a
   new password authentication on the connection replaced it.
   `nabto_device_connection_get_password_authentication_username` returns the
   username of the last successful password authentication, and
   `NABTO_DEVICE_EC_INVALID_STATE` until one has succeeded.
 * Password authentication (SPAKE2) step 1 now spends a token of the rate
   limiter. It was only spent by a failed step 2, so a client could make the
   device do the expensive key computation as fast as it could send requests.
   Step 1 leaves a token for step 2, so a legitimate pairing still completes
   when the limiter is nearly empty.
 * Fixed a possible NULL dereference in password authentication step 2 when the
   connection is gone, and the rate limiter token count can no longer underflow.
 * Fixed a one byte heap over-read when a client sent a stream packet which
   ended right after the stream id. The byte past the packet was read as the
   stream flags. Such packets are now dropped.
 * STUN responses are now only accepted from the STUN server endpoints the
   device queried. Before, a Binding Success with the right transaction id was
   accepted from any address, so anyone who could reach the device's UDP port
   during a STUN analysis could choose the external endpoint which the device
   publishes to clients for rendezvous.
 * Fixed a STUN send being started while the previous one was still in
   progress. Any UDP packet which looked like STUN, arriving at the device
   while a STUN analysis was sending, reused the send buffer and completion
   event of the outstanding send. With lifetime checks enabled this aborted
   the device. On a platform with asynchronous UDP sends the buffer was
   overwritten while it was being sent.
 * Fixed NULL pointer dereferences when an allocation failed while handling a
   CoAP request, resolving a DNS host name, requesting ICE servers, or sending
   a CoAP error response on a virtual connection. A CoAP request which cannot
   be allocated is now answered with 5.00, and DNS and ICE server requests fail
   with `OUT_OF_MEMORY`.
 * Fixed a buffer overflow in the unix DNS resolver (`nm_unix_dns`) when a
   hostname resolved to more addresses than the caller's array could hold. The
   bound check used a counter which was only updated after the loop, so every
   address was written. The core passes room for 4 addresses per family, so a
   DNS answer with 5 or more A or AAAA records for the basestation or STUN
   hostname overflowed it. The resolver is used by the select_unix platform
   integration example and the platform integration steps; the libevent
   resolver was not affected.
 * Fixed an out-of-bounds read and write in
   `nabto_device_virtual_coap_request_new()` when the path was an empty
   string. The byte before the path buffer was read and could be cleared.
 * Fixed a use after free when a virtual connection was freed while the
   application handled a password authentication request on it. Setting the
   password afterwards wrote the key into the freed connection. The request is
   now answered with 500 as for a closed real connection.
 * Fixed a use-after-free when a virtual CoAP request was freed with
   `nabto_device_virtual_coap_request_free()` before the device application
   had answered it. The later response, or closing the virtual connection,
   wrote into the freed request. Freeing a virtual CoAP request which has not
   been answered now resolves its future with `NABTO_DEVICE_EC_STOPPED`.
 * Fixed `nabto_device_connection_get_device_fingerprint()` on a virtual
   connection returning a string which was not NUL terminated. Using it as a C
   string read past the end of the allocation. It also returns
   `NABTO_DEVICE_EC_OUT_OF_MEMORY` now if the allocation fails.
 * Fixed a NULL dereference when `nabto_device_virtual_stream_read_all()`,
   `_read_some()`, `_write()`, `_close()` or `_abort()` was called on a virtual
   stream which had not been opened, or whose open failed, e.g. because the
   limit set with `nabto_device_limit_streams()` was reached. These now
   resolve the future with `NABTO_DEVICE_EC_INVALID_STATE`, and abort does
   nothing.
 * When a virtual stream open resolved with `NABTO_DEVICE_EC_STOPPED`, e.g.
   because there was no stream listener, a later read on the stream was never
   resolved. Operations on such a stream, and on a stream whose open future
   has not resolved yet, now resolve with `NABTO_DEVICE_EC_INVALID_STATE`, and
   the stream can be opened again.
 * `nabto_device_virtual_stream_open()` on a stream which is open or being
   opened now resolves with `NABTO_DEVICE_EC_INVALID_STATE`. It used to
   replace the first stream, which was leaked.
 * Fixed a memory leak in the wolfSSL DTLS client. Each lookup of the peer's
   fingerprint leaked a copy of its certificate. In builds with
   `NABTO_DEVICE_DTLS_CLIENT_ONLY`, client connections use the DTLS client, so
   a connected client could make the device leak memory with every request
   which checks its fingerprint.
 * wolfSSL builds: when no password was given for a password authentication
   request (`nabto_device_password_authentication_request_set_password()` with
   `NULL`, or a request freed without a password), the device should use a
   random password but used the value 0 instead. A client which knew this could
   complete password authentication for such a username without a password.
   With the IAM module that covers unknown usernames and users without a
   password, and the connection got the role of that user. mbedtls builds were
   not affected.

## [5.15.1] 2026-09-01

### Bug fixes
 * Fixed a busy spin in the event queue thread on 32 bit platforms. The absolute deadline given to `pthread_cond_timedwait` was narrowed to `long` before being divided, which on a 32 bit target placed it in 1970. Every timed wait then returned `ETIMEDOUT` immediately and an idle device consumed a full CPU core.

## [5.15.0] 2026-05-12

### Added
 * new experimental functions to get statistics from a stream.

### Changed
 * upgraded dependencies.

### Bug fixes
 * Fixed a few minor shutdown issues.

## [5.14.1] 2026-09-01

### Bug fixes
 * Fixed a busy spin in the event queue thread on 32 bit platforms. The absolute deadline given to `pthread_cond_timedwait` was narrowed to `long` before being divided, which on a 32 bit target placed it in 1970. Every timed wait then returned `ETIMEDOUT` immediately and an idle device consumed a full CPU core.

## [5.14.0] 2025-04-25

### Added
 * Code linting to generally improve code quality.
 * Two new device events. A `WATCHDOG_FAILURE` if the core attacher stops unexpectedly. A `PLATFORM_FAILURE` if a platform integration module fails with an unrecoverable error.


### Bug fixes
 * Reintroduce the mistakenly removed `Fingerprint` field to user objects in IAM CoAP responses.
 * Add breaking change warning to 5.13.0 changelog
 * A lot of minor findings from code linting.
 * Fix bug where bad coap request payloads could break the core.

### Changed
 * The reintroduced `Fingerprint` field is deprecated.
 * The following functions has been moved out of experimental:
 * * `nabto_device_add_tcp_tunnel_service_metadata()`
 * * `nabto_device_remove_tcp_tunnel_service_metadata()`
 * * `nabto_device_service_invocation_get_response_message_format()`
 * * `nabto_device_ice_servers_request_*()`
 * Cmake build has been changed to rely on vcpkg if dependencies are not provided by the system.
 * Updated mbedtls to latest version


## [5.13.0] 2024-03-21

### Breaking changes
 * The IAM state structure has been updated to support multiple fingerprints for a single user. This means the `fingerprint` field has been replaced with the `fingerprints` field.

### Added
 * Experimental `nabto_device_get_attach_certificate_expiration()` function
 * New file system abstraction used by examples to ease persistence on embedded targets. [Details](src/modules/file/README.md).
 * Experimental functions for querying the basestation for ICE server credentials to use in WebRTC applications (`nabto_device_ice_servers_request_...()`).
 * New virtual connections feature (in new [header file](include/nabto/nabto_device_virtual.h)) making it possible to create a client connection programmatically through the API. This is used to invoke normal CoAP endpoints and create Nabto Streams through a WebRTC data channel.
 * Added option to build with mbedtls version 3. We expect version 3 to become default in the next release.
 * IAM users now have an `oauthSubject` field. (and accompanying get/set/limiting functions and CoAP endpoints)
 * New IAM function `nm_iam_authorize_connection()` which can be used to manually mark a connection as authorized as a specified IAM user. This is used for authorizing using oauth.

### Bug Fixes
 * IAM passwords now have a minimum length since clients could easily make the mistake of setting the password to the empty string with the intent of removing the password.
 * Using mallocfail revealed some places where we did not handle allocation errors properly, fixed these.

### Changed
 * An IAM user can now have multiple fingerprints. This results in the following changes:
 * * New CoAP endpoint `PUT /iam/users/:username/fingerprints/:fingerprint` to add a fingerprint to a user
 * * New CoAP endpoint `DELETE /iam/users/:username/fingerprints/:fingerprint` to remove a fingerprint from a user
 * * The `PUT /iam/users/:username/fingerprint` endpoint is now deprecated. If used, it will now set/remove the first fingerprint on a user.
 * * Fingerprints now has a `FingerprintName` to identify which device it belongs to. This is added as an optional field in existing pairing CoAP endpoints.
 * * The IAM state serializer now has a new JSON format for an IAM user. This means the resulting JSON objects will have their `Version` field bumped to `2`. The serializer still understands `Version: 1` and will translate to the new format. This means running a new version of eg. the TCP Tunnel Device application will overwrite the state with the new format breaking the state for old applications.
 * If a connection is password authenticated as an IAM user, any action made on the connection will now be authenticated as that user. (previously, only password based pairing accepted password based authentication.)
 * MbedTLS upgraded to v2.28.7
 * libevent upgraded to v2.2.1-alpha


## [5.12.0] 2022-12-16

### Added
 * Friendly name for the device added to the IAM state. This results in the following additions:
 * * New IAM action: `IAM:SetDeviceInfo`. The Tcp Tunnel App also supports this, however, existing IAM configuration files must be recreated before users will have access to this action.
 * * New CoAP endpoint: `PUT /iam/device-info/friendly-name`
 * * A `FriendlyName` field is added to the CoAP response for `GET /iam/pairing`
 * --demo-init option to tcp_tunnel_device
 * Interactive initialization of thermostat_device
 * Experimental TCP Probe
 * Connections, stream segments and stream limits is exposed as tcp_tunnel_device options.
 * TCP Tunnelling meta data feature.
 * Support for MbedTLS 3.

### Bug Fixes
 * nabto_device_listener_stop returned another NabtoDeviceError than the documentation stated.
 * Using mallocfail revealed some places where we did not handle allocation errors properly, fixed these.

### Changed
 * A situation could be created where the streaming congestion window would grow
   huge, that could result in a large memory consumption. We have limited the
   amount of unacked data on the stream to rougly the max observed flight size.


## [5.11.0]

### Added
 * limit functions from 5.6.0 moved out of experimental
 * simple_speed_test example to benchmark crypto operations
 * all dynamic memory allocation is done through a replacable memory allocator (src/platform/np_allocator.h)
 * `nabto_device_service_invocation_get_response_message_format()` function to help decode service invocation responses after more lax requirements from the basestation to the format of service invocation responses.
 * SDK can now be compiled with wolfssl instead of mbedtls with `NABTO_DEVICE_WOLFSSL`. Wolfssl must be installed on the system to work. Mbedtls is provided as submodule.
 * Password authentication can be disabled using `NABTO_DEVICE_NO_PASSWORD_AUTHENTICATION`
 * Device can now be compiled without a DTLS server using `NABTO_DEVICE_DTLS_CLIENT_ONLY`. In this mode, the Embedded SDK will respond with a DTLS clientHello request when a Nabto Client sends a clientHello request. When the Nabto Client receives a clientHello request, it will terminate its DTLS client connection, and start a DTLS server for the connection instead. This mode requires Nabto Client SDK v5.10.0 or later.
 * Simple examples adds `demosct` as server connect token to simplify example guides. This is simpler as remote client connections no longer requires a server key if they use server connect tokens.


### Changed
 * tcp_tunnel_device user experience updates
 * memory allocation updates to significantly reduce memory usage
 * fix some handling of device initialization failures


#### Breaking Changes

### Removed

## [5.7.0] - 2021-09-21

### Added
 * 3 new device events for failed attach attempts, `UNKNOWN_FINGERPRINT`, `WRONG_PRODUCT_ID`, `WRONG_DEVICE_ID`

### Changed
 * Fixed issues with attacher not resetting properly when disabling/enabling attach using `nabto_device_set_basestation_attach()`.
 * Fixed handling of sigpipe in TCP tunnels
 * fix several minor leaks/bugs


#### Breaking Changes

### Removed

## [5.6.0] - 2021-05-07

### Added
 - added protection against replay attacks in streams

#### Feature: Limit number of concurrent tcp tunnelling connections

We have added a feature such that the amount of concurrent tcp tunnelling
connections of a certain type can be limited. The limit is based on the tcp
tunnel service type. This feature can be used on devices where certain tcp
tunnels needs to be limited. It could be a device which both have RTSP and HTTP
services where RTSP needs to be limited to a single connections while HTTP can
have many connections. The feature can be controlled with the function
`nabto_device_tcp_tunnel_service_limit_concurrent_connections_by_type` which
currently resides in nabto_device_experimental.h

#### Feature: size limits in the IAM module

We have added max lengths to strings users can store in the IAM module to nm_iam.h to enable
developers to put a bound on the persistant storage space needed for the module. The number of users
that can be stored in the IAM module can also be limited.

#### Feature: control basestation attach

The `nabto_device_set_basestation_attach()` function is added to the API. This can be used to turn
basestation attach on or off both before `nabto_device_start()` and at runtime. This replaces the
`nabto_device_disable_remote_access()` function from the experimental header, which did not work at
runtime, and could not enable attach. This is useful in some user privacy situations where user
acceptance is required before contacting a remote server. In that case, attach would be disabled
before starting the device, but can then be enabled later without the requirement of starting a new
device.

### Changed
#### Password guess throttle

Password authentication towards the device is now throttled using a device global token bucket
filter instead of limiting attempts pr. connection. The token bucket has a default max size 10 and
only decreased by a client providing an invalid username or password. Meaning no throttling will
occur before 10 incorrect attempts has been made. After this, tokens are replenished at a default
rate of 1 pr. sec. This will increase usability connections no longer needs to be reconnected after
3 invalid attempts, while providing better protection against brute force password crack attacks.

#### Breaking Changes
`nabto_device_disable_remote_access()` in the experimental header is now deprecated. This being an
experimental function, it is likely to be removed completely in the near future.

### Removed

## [5.5.0] - 2021-03-10

### Added

 - Service invocation api
 - Service invocation example

#### Feature: Service Invocation

A feature has been added such that the device can invoke an https service
through the basestation. The device uses the connection between the device and
the basestation to instruct the basestation to invoke an https service. The
service which is invoked is configured in the nabto cloud console.


## [5.3.0] - 2021-01-27

### Added

 - Simple MDNS example
 - Simple Push Device example

#### Feature: Push Notifications through FCM

The device has been given the functionality to send push notifications to
subscribing clients. The system is using FCM to send the actual messages. It is
implemented transparent such that most options from FCM send is available to the
device sending the push notifications.

### Changes

 - FCM Token, project id and notification categories has been added to IAM users
   and serialization formats for the IAM persistence functionality.

#### Breaking Changes


## [5.2.0] - 2020-10-24

### Added

 - Custom mDNS txtItems
 - Custom mDNS subtypes
 - PAKE based password authentication
 - Direct UDP ping to be used with direct candidates for a better user experience.

### Changed

### Breaking Changes

#### The experimental IAM system from 5.1 is incompatible with the stable iam system in 5.2

IAM was included in 5.1 as an experimental feature, we have had some feedback and changed several coap paths and functions. The overall functionality is the same.

#### The signature for the function post_maybe_double has changed.

The event queue function which can double post events has changed signature.
Before the function returned void now it returns a boolean describing if the event was posted to the event queue or discarded because it was double posted.

```
void (*post_maybe_double)(struct np_event* event);
```

to

```
bool (*post_maybe_double)(struct np_event* event);
```

This should give a compile time error/warning.

#### The mdns interface signature has been changed.

The mdns signature is changed from

```
void (*publish_service)(struct np_mdns* obj, uint16_t port, const char* productId, const char* deviceId);
```

to

```
void(*publish_service)(struct np_mdns* obj, uint16_t port, const char* instanceName, struct nn_string_set* subtypes, struct nn_string_map* txtItems);
```

This should give a compile time error.

## [5.1.1] - 2020-08-03

### Changed
 - Fixed attach issue if multiple basestations where available.

## [5.1] - 2020-06-30

### Added

 - Platform adapters
 - TCP tunnelling
 - Server Connect Tokens
 - Authorization API

### Changed

### Removed

## [5.0] - 2019-12-01

Release of Nabto edge.
