### Bug fixes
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
