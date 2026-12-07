### Security
 * A client connection now switches to a new client endpoint (ip and port)
   only after DTLS has authenticated a packet from it. Before, any packet
   carrying the connection id moved the device's traffic for the connection
   to the packet's source, before DTLS had checked it. Anyone who had seen the
   connection id, e.g. on the network path, could then redirect the device's
   traffic to themselves and stop the connection from working. The traffic
   stayed encrypted.
