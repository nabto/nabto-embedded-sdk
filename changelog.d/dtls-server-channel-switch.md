### Bug fixes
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
