### Bug fixes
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
