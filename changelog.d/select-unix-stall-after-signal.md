### Bug fixes
 * The network thread of the `select_unix` module no longer stops serving its
   sockets when a signal interrupts its `select` call. Before, the thread
   blocked on its notify pipe until the next socket operation was started, so
   an idle device stopped receiving packets. Only platforms which use
   `src/modules/select_unix` were affected, not the default libevent platform.
