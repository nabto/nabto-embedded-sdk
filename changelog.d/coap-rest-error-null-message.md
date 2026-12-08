### Bug fixes
 * The device no longer passes a `NULL` string to the logger when the
   basestation answers a TURN server or service invoke request with an error
   whose payload is marked as CBOR but cannot be parsed.
