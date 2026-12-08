#ifndef NABTO_DEVICE_EXPERIMENTAL_H_
#define NABTO_DEVICE_EXPERIMENTAL_H_

#include "nabto_device.h"

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Set a private key for the device.
 *
 * An ecc key pair consists of a private key and a public key. For the
 * ECC group secp256r1 there is an element G which is a generator for
 * the group. The public key is simple k*G, where k is the private key
 * and a simple number. The argument given to this function is the 32
 * bytes which a private key consists of.
 *
 * These bytes can be found using openssl ec -in key.pem -text and
 * looking into the `priv:` section or using an asn1 parser. Or they
 * can be generated.
 *
 * Not all 32 byte strings are valid private keys. The range of valid
 * private keys for secp256r1 are [1,n-1] where n = FFFFFFFF 00000000
 * FFFFFFFF FFFFFFFF BCE6FAAD A7179E84 F3B9CAC2 FC632551
 *
 * @param device [in]  the device
 * @param key [in]  The key as 32 bytes data.
 * @param keyLength [in]  Must be 32.
 * @return NABTO_DEVICE_EC_OK  iff the key could be set.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API
nabto_device_set_private_key_secp256r1(NabtoDevice* device, const uint8_t* key, size_t keyLength);


/**
 * @Deprecated
 * Disable remote access. When disabled, the device will not attempt to connect to the Nabto
 * Basestation and clients will only be able to connect to the device directly (local connection
 * using mdns discovery or with direct candidates). This function must be called before
 * nabto_device_start();
 *
 * This function is in the experimental header as a more clean approach that supports explicit
 * enabling/disabling at runtime will be added in a future release. Currently, to enable again, you
 * will have to stop and start the device instance.
 *
 * TODO: change name to nabto_device_disable_basestation_attach
 *
 * @param device [in]  The device.
 * @return NABTO_DEVICE_EC_OK on success
 *         NABTO_DEVICE_INVALID_STATE if device is started
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API
nabto_device_disable_remote_access(NabtoDevice* device);

/**
 * Crypto Speed test
 *
 * this test the performance of some of the crucial crypto operations used in
 * the nabto platform. The speedtest prints the result using info log
 * statements. The timing information relies on the underlying timestamp
 * integration which is not neccessary guaranteed to be super precise so use the
 * result wisely.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API
nabto_device_crypto_speed_test(NabtoDevice* device);

/**
 * Set a custom allocator.
 *
 * This needs to be called before any allocations has happened. If this is not
 * called the default platform calloc and free are used. This does not change
 * the allocator used in mbedtls or libevent.
 */
typedef void* (*NabtoDeviceAllocatorCalloc)(size_t n, size_t size);
typedef void (*NabtoDeviceAllocatorFree)(void* ptr);

NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API
nabto_device_set_custom_allocator(NabtoDeviceAllocatorCalloc customCalloc, NabtoDeviceAllocatorFree customFree);

/**
 * A TCP probe is used to probe for tcp reachability from the device
 * perspective. The intention is that this feature can be used in conjunction
 * with TCP Tunnels to test if the configured services are reachable. Often
 * there are problems on embedded devices with TCP reachability, either the
 * services are not running, people specify the wrong port numbers or the
 * loopback interface is simply not enabled. This leads to confusion about why
 * things are not working, so this is a tool to help debugging these issues.
*/
typedef struct NabtoDeviceTcpProbe_ NabtoDeviceTcpProbe;

/**
 * Create a TCP Probe instance.
 *
 * A TCP Probe instance can be used for a single reachability check. If it is
 * reused for more than one check, the behavior is undefined.
 *
 * @param device [in]  The device.
 * @return A new instance or NULL it the instance could not be allocated.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceTcpProbe* NABTO_DEVICE_API nabto_device_tcp_probe_new(NabtoDevice* device);

/**
 * Free a TCP probe instance.
 * @param probe [in]  The TCP probe to be freed.
 */
NABTO_DEVICE_DECL_PREFIX void NABTO_DEVICE_API nabto_device_tcp_probe_free(NabtoDeviceTcpProbe* probe);

/**
 * Stop a TCP probe. This is a nonblocking stop function.
 * @param probe [in]  The TCP probe to be freed.
 */
NABTO_DEVICE_DECL_PREFIX void NABTO_DEVICE_API nabto_device_tcp_probe_stop(NabtoDeviceTcpProbe* probe);

/**
 * Check reachability of a tcp service. This function makes a tcp connect
 * to the defined service. If the connect is OK the future resolves with
 * NABTO_DEVICE_EC_OK else an appropriate error is returned.
 *
 * Future Status:
 *   NABTO_DEVICE_EC_OK  if it was possible to make a TCP connection to the TCP service.
 *   Something else if the reachability check failed.
 *
 * @param probe [in]  The TCP probe to be freed.
 * @param host [in]   The IPV4 host of the TCP service
 * @param port [in]   The port number of the TCP service
 * @param future [in] The future to resolve when the result is ready.
 */
NABTO_DEVICE_DECL_PREFIX void NABTO_DEVICE_API nabto_device_tcp_probe_check_reachability(NabtoDeviceTcpProbe* probe, const char* host, uint16_t port, NabtoDeviceFuture* future);


/**
 * Get the certificate expiration as a unix timestamp from the certificate which was used when attaching to the basestation.
 *
 * @param device [in]  The device context
 * @param expiry [out] The unix timestamp for when the certificate expires.
 * @retval NABTO_DEVICE_EC_OK  if the device is attached and an expiry is available.
 * @retval NABTO_DEVICE_EC_NOT_ATTACHED if the device is not attached *
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API nabto_device_get_attach_certificate_expiration(NabtoDevice* device, uint64_t* expiration);


/**
 * Get number of bytes received by a specified stream.
 *
 * @param stream [in]  The stream to get stats from.
 * @param result [out] Where to store the result.
 * @retval NABTO_DEVICE_EC_OK iff the result was written.
 * @retval NABTO_DEVICE_EC_INVALID_ARGUMENT if stream or result is NULL.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API nabto_device_stream_stats_get_bytes_received(NabtoDeviceStream* stream, uint64_t* result);

/**
 * Get number of bytes sent by a specified stream.
 *
 * @param stream [in]  The stream to get stats from.
 * @param result [out] Where to store the result.
 * @retval NABTO_DEVICE_EC_OK iff the result was written.
 * @retval NABTO_DEVICE_EC_INVALID_ARGUMENT if stream or result is NULL.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API nabto_device_stream_stats_get_bytes_sent(NabtoDeviceStream* stream, uint64_t* result);

/**
 * Get number of packets received by a specified stream.
 *
 * Counts incoming UDP payloads with a valid stream header that were dispatched
 * to this stream. Packets that fail header parsing are not counted.
 *
 * @param stream [in]  The stream to get stats from.
 * @param result [out] Where to store the result.
 * @retval NABTO_DEVICE_EC_OK iff the result was written.
 * @retval NABTO_DEVICE_EC_INVALID_ARGUMENT if stream or result is NULL.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API nabto_device_stream_stats_get_received_packets(NabtoDeviceStream* stream, uint64_t* result);

/**
 * Get number of packets sent by a specified stream.
 *
 * Counts outgoing UDP payloads that carried at least one data or retransmission
 * segment. Combined with nabto_device_stream_stats_get_lost_packets this can
 * be used to estimate the packet loss probability on the network as
 * lost / sent.
 *
 * @param stream [in]  The stream to get stats from.
 * @param result [out] Where to store the result.
 * @retval NABTO_DEVICE_EC_OK iff the result was written.
 * @retval NABTO_DEVICE_EC_INVALID_ARGUMENT if stream or result is NULL.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API nabto_device_stream_stats_get_sent_packets(NabtoDeviceStream* stream, uint64_t* result);

/**
 * Get number of lost packets for a specified stream.
 *
 * A packet is considered lost if at least one of the segments it carried was
 * detected lost via triple-ACK, or if a retransmission timeout has occurred.
 * Segments sent in the same outgoing UDP packet are collapsed to one packet
 * loss event. Packets reordered by more than 2 packets count as lost.
 *
 * @param stream [in]  The stream to get stats from.
 * @param result [out] Where to store the result.
 * @retval NABTO_DEVICE_EC_OK iff the result was written.
 * @retval NABTO_DEVICE_EC_INVALID_ARGUMENT if stream or result is NULL.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API nabto_device_stream_stats_get_lost_packets(NabtoDeviceStream* stream, uint64_t* result);



/*************************
 * Udp tunnels
 *************************/

/**
 * @intro UDP Tunnelling
 *
 * The UDP Tunnelling API makes UDP services on the device's network available to clients through a
 * Nabto connection. The device application adds the services, each a host and a UDP port. A client
 * opens a tunnel to a service by its id and gets a local UDP port, and an existing UDP client
 * application talks to the service by sending to that port. Neither the client application nor the
 * service has to know about Nabto. See the [UDP tunnel
 * guide](/docs/developer/guides/udp-tunnels/intro.html) for an introduction.
 *
 * UDP tunnels are unreliable like UDP itself: Packets can be lost and reordered. A packet which is
 * delivered is delivered exactly as it was sent. Use the [TCP tunnel
 * feature](/docs/developer/api-reference/embedded-device-sdk/tcp_tunnelling/Introduction.html) for
 * TCP services.
 *
 * The device decides who can use a service through the authorization API, with the actions
 * UdpTunnel:ListServices, UdpTunnel:GetService and UdpTunnel:Connect.
 *
 * The UDP Tunnelling API is experimental, it is declared in nabto_device_experimental.h and can
 * change in future releases without notice.
 */

/**
 * Add a udp tunnel service to the device. A client opens flows to the
 * service, each flow tunnels the udp packets of one udp source on the client
 * side to host:port in datagrams on the connection.
 *
 * Flows are authorized by the IAM actions UdpTunnel:GetService and
 * UdpTunnel:Connect with the attributes UdpTunnel:ServiceId and
 * UdpTunnel:ServiceType. Listing services uses UdpTunnel:ListServices.
 *
 * The CoAP endpoints of the udp tunnels, all below /experimental/udp-tunnels,
 * are registered when the first service is added and stay until the device
 * is freed. A device which never adds a service has none of them and its
 * application can use every CoAP path. From the first service on,
 * "experimental" is a path segment of the SDK, like "iam" and "tcp-tunnels":
 * an application route with a parameter as its first segment, such as
 * /{name}/status, no longer matches a path which starts with /experimental.
 *
 * @param device [in]        The device instance.
 * @param serviceId [in]     The unique id of the service, not empty, without
 *                           '/' and at most 255 bytes, as it is one CoAP
 *                           path segment.
 * @param serviceType [in]   The type of the service, e.g. dns, rtp, wireguard.
 * @param host [in]          The IPv4 address of the udp service, e.g. "127.0.0.1".
 * @param port [in]          The udp port of the service.
 * @retval NABTO_DEVICE_EC_OK if the service was added.
 * @retval NABTO_DEVICE_EC_INVALID_ARGUMENT if the host could not be parsed as IPv4
 *         or the id is empty, contains '/' or is longer than 255 bytes.
 * @retval NABTO_DEVICE_EC_IN_USE if a service with the id exists.
 * @retval NABTO_DEVICE_EC_OUT_OF_MEMORY if the service could not be allocated.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API
nabto_device_add_udp_tunnel_service(NabtoDevice* device, const char* serviceId, const char* serviceType, const char* host, uint16_t port);

/**
 * Remove a udp tunnel service. Its open flows are closed.
 *
 * @param device [in]     The device instance.
 * @param serviceId [in]  The id of the service to remove.
 * @retval NABTO_DEVICE_EC_OK if the service was removed.
 * @retval NABTO_DEVICE_EC_NOT_FOUND if the service was not found.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API
nabto_device_remove_udp_tunnel_service(NabtoDevice* device, const char* serviceId);

/**
 * Add a key-value pair to the metadata of a udp tunnel service. An existing
 * value for the key is overwritten.
 *
 * @param device [in]     The device instance.
 * @param serviceId [in]  The id of the service.
 * @param key [in]        The key of the pair.
 * @param value [in]      The value of the pair.
 * @retval NABTO_DEVICE_EC_OK if the key-value pair was added.
 * @retval NABTO_DEVICE_EC_INVALID_ARGUMENT if key or value is NULL.
 * @retval NABTO_DEVICE_EC_NOT_FOUND if the service was not found.
 * @retval NABTO_DEVICE_EC_OUT_OF_MEMORY if the pair could not be stored.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API
nabto_device_add_udp_tunnel_service_metadata(NabtoDevice* device, const char* serviceId, const char* key, const char* value);

/**
 * Remove a key-value pair from the metadata of a udp tunnel service.
 *
 * @param device [in]     The device instance.
 * @param serviceId [in]  The id of the service.
 * @param key [in]        The key of the pair.
 * @retval NABTO_DEVICE_EC_OK if the pair was removed or did not exist.
 * @retval NABTO_DEVICE_EC_INVALID_ARGUMENT if key is NULL.
 * @retval NABTO_DEVICE_EC_NOT_FOUND if the service was not found.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API
nabto_device_remove_udp_tunnel_service_metadata(NabtoDevice* device, const char* serviceId, const char* key);

/**
 * Limit the number of concurrent udp tunnel flows to services of a type.
 * The device allows at most 32 flows in total regardless of this limit. A
 * flow request above a limit is answered with 429. Existing flows are not
 * closed when a limit is lowered.
 *
 * @param device [in]       The device instance.
 * @param serviceType [in]  The type of services to limit.
 * @param limit [in]        The largest number of flows to services of the type.
 * @retval NABTO_DEVICE_EC_OK if the limit is set.
 * @retval NABTO_DEVICE_EC_INVALID_ARGUMENT if serviceType is NULL.
 * @retval NABTO_DEVICE_EC_OUT_OF_MEMORY if the limit could not be stored.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API
nabto_device_limit_udp_tunnel_flows(NabtoDevice* device, const char* serviceType, size_t limit);

/**
 * Set the idle timeout of udp tunnel flows. A flow without traffic in either
 * direction for this long is closed. The client is told the value when it
 * creates a flow, so a new value applies to flows created afterwards. The
 * default is 120 seconds.
 *
 * @param device [in]   The device instance.
 * @param seconds [in]  The idle timeout, 1 to 86400 seconds (one day). There
 *                      is no value for no timeout.
 * @retval NABTO_DEVICE_EC_OK if the timeout is set.
 * @retval NABTO_DEVICE_EC_INVALID_ARGUMENT if seconds is out of range, the
 *         timeout is not changed.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API
nabto_device_set_udp_tunnel_idle_timeout(NabtoDevice* device, uint32_t seconds);

/**
 * Set the MaxDatagramSize of the device for udp tunnel flows: the largest
 * udp payload a client may send to the device on a flow. The device also
 * reads at most this many bytes of a reply from a service, a larger reply is
 * dropped, as a bound on its memory. The client is told the value when it
 * creates a flow, so a new value applies to flows created afterwards. The
 * default is 2048 bytes.
 *
 * A flow holds buffers of up to this many bytes for its service socket, its
 * reassemblies and one reply waiting for send slots, so the memory of a flow
 * grows with the value. A reply which needs more fragments than there are
 * free send slots waits for slots, at most one for each flow. A further
 * reply which would have to wait meanwhile is dropped.
 *
 * @param device [in]           The device instance.
 * @param maxDatagramSize [in]  1 to 65507 bytes.
 * @retval NABTO_DEVICE_EC_OK if the size is set.
 * @retval NABTO_DEVICE_EC_INVALID_ARGUMENT if the size is out of range, the
 *         size is not changed.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API
nabto_device_set_udp_tunnel_max_datagram_size(NabtoDevice* device, size_t maxDatagramSize);

/**
 * Set the fragment threshold of the device for udp tunnel flows: the largest
 * udp payload the device sends to a client on a flow in one packet.
 *
 * A udp payload of at most this many bytes is sent as one datagram, a larger
 * one is split into fragments, which all have to arrive for the client to
 * get the payload. No packet the device sends on a flow, fragment or not,
 * carries more than this many bytes plus 1 of udp tunnel data, which is the
 * udp payload and the udp tunnel header. So a lower value gives smaller
 * packets on the network for every payload and a higher value fragments
 * fewer payloads. The value is the same whatever the datagram port of the
 * flow is. The default is 1024 bytes, which keeps the packets on the network
 * well below the common mtu of 1500 bytes.
 *
 * The fragment threshold decides what gets through in one packet, the
 * MaxDatagramSize decides what gets through at all, see
 * nabto_device_set_udp_tunnel_max_datagram_size: a udp payload larger than
 * the MaxDatagramSize of the device or of the client is dropped. A udp
 * payload which would need more than 255 fragments is dropped too, so a
 * small threshold also lowers the largest udp payload which gets through. A
 * threshold above the default only works if the network path between the
 * device and the client carries the larger packets, else they are lost.
 *
 * The value only concerns what the device sends, it is not negotiated with
 * the client and the device receives packets up to its communication buffer
 * whatever the value is. A new value applies to flows created afterwards.
 *
 * @param device [in]  The device instance.
 * @param bytes [in]   1 to 1423 bytes. 1423 is the largest value with the
 *                     communication buffers of 1500 bytes of the standard
 *                     platforms. The largest value is read from the
 *                     platform of the device when the function is called:
 *                     A platform with smaller communication buffers has
 *                     their size minus 77 as its largest value (947 with
 *                     buffers of 1024 bytes). A platform with larger
 *                     buffers still has 1423. If the default of 1024 is
 *                     above the largest value of the platform, the device
 *                     fragments to what its connections can carry.
 * @retval NABTO_DEVICE_EC_OK if the threshold is set.
 * @retval NABTO_DEVICE_EC_INVALID_ARGUMENT if bytes is out of range, the
 *         threshold is not changed.
 * @retval NABTO_DEVICE_EC_INVALID_STATE if the device has been stopped.
 * @retval NABTO_DEVICE_EC_OUT_OF_MEMORY if no communication buffer could be
 *         allocated to read its size, the threshold is not changed.
 */
NABTO_DEVICE_DECL_PREFIX NabtoDeviceError NABTO_DEVICE_API
nabto_device_set_udp_tunnel_fragment_threshold(NabtoDevice* device, size_t bytes);


#ifdef __cplusplus
} // extern c #endif
#endif

#endif
