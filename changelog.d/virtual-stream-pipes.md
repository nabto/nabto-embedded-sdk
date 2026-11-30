### Bug fixes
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
