### Security
 * STUN responses are now only accepted from the STUN server endpoints the
   device queried. Before, a Binding Success with the right transaction id was
   accepted from any address, so anyone who could reach the device's UDP port
   during a STUN analysis could choose the external endpoint which the device
   publishes to clients for rendezvous.
