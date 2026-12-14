### Bug fixes
 * A device now attaches again after it failed to create the DTLS connection
   of an attach, for example because it was out of memory. Before, the device
   stayed offline until the application restarted it and the event queue
   thread used a full CPU core.
