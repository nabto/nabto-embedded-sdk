### Security
 * Fixed a use after free when a virtual connection was freed while the
   application handled a password authentication request on it. Setting the
   password afterwards wrote the key into the freed connection. The request is
   now answered with 500 as for a closed real connection.

### Bug fixes
 * A virtual CoAP request freed by the application with
   `nabto_device_coap_request_free()` without a response now gets a 500
   response, as a request on a real connection does. The virtual request's
   future was not resolved until the virtual connection was freed.
