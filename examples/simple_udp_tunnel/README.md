# Simple Udp Tunnel

The simple udp tunnel device offers udp services on its network to Nabto
Edge clients through udp tunnels. A client opens a udp tunnel to a service
by its id and gets a local udp port; every application which sends to that
port talks to the service, and the replies of the service come back to the
application. Each source address and port of the client is a flow of its
own on the device. Use it with the simple udp tunnel client of the client
SDK (`examples/simple_udp_tunnel` in the client SDK).

The example shows how a device

- adds udp tunnel services with `nabto_device_add_udp_tunnel_service`,
- answers the authorization requests for the udp tunnel actions
  `UdpTunnel:GetService` and `UdpTunnel:Connect`,
- tunes the idle timeout, the MaxDatagramSize and the fragment threshold
  of new flows with `nabto_device_set_udp_tunnel_idle_timeout`,
  `nabto_device_set_udp_tunnel_max_datagram_size` and
  `nabto_device_set_udp_tunnel_fragment_threshold`.

Udp tunnels are an experimental feature, the functions are declared in
`nabto/nabto_device_experimental.h`.

Like the other examples the device attaches to the basestation, announces
itself with mDNS and accepts the server connect token `demosct`, so the
product id and the device id must exist in the Nabto Cloud Console with the
fingerprint the device prints. With `--offline` it does neither: clients
then reach it with a direct candidate on its local port, which needs no
basestation. This is how the walk-through below runs.

The device allows every authorization request, so any client which can
reach the device can use its services. A real device
decides with its IAM policies, as the
[tcp tunnel device app](../../apps/tcp_tunnel_device) does for tcp tunnels.
Like the other examples the device keeps its private key in the file
`device.key` in the current directory. It creates the key the first time it
starts there, so the fingerprint stays the same on every later start from
that directory.

## Building

The example is built as part of the SDK, see the
[build instructions](../../README.md). On macOS, from the root of the SDK:

```
cmake --preset mac_fetchcontent_universal
cmake --build build/mac_fetchcontent_universal --target simple_udp_tunnel_device
```

## Walk-through

The walk-through runs a udp echo service, the device example and the
client example on one machine and sends a payload through the tunnel. It
needs the simple udp tunnel device of the
[embedded SDK](https://github.com/nabto/nabto-embedded-sdk)
(`examples/simple_udp_tunnel`) and the simple udp tunnel client of the
[client SDK](https://github.com/nabto/nabto-client-sdk)
(`examples/simple_udp_tunnel`), and `python3`.

Set the build directories of the two SDKs in every terminal, for example:

```
export DEVICE_BUILD=$HOME/nabto-embedded-sdk/build/mac_fetchcontent_universal
export CLIENT_BUILD=$HOME/nabto-client-sdk/build
```

Build the two examples:

```
cmake --build "$DEVICE_BUILD" --target simple_udp_tunnel_device
cmake --build "$CLIENT_BUILD" --target simple_udp_tunnel_client
```

Terminal 1, a udp echo service on 127.0.0.1:4100, the service the device
offers:

```
python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 4100))
print("udp echo service on 127.0.0.1:4100", flush=True)
while True:
    data, sender = s.recvfrom(65535)
    s.sendto(data, sender)
'
```

Terminal 2, the device. It offers the echo service as the udp tunnel
service `echo` and listens for clients on udp port 5592. With `--offline`
it does not attach to the basestation:

```
"$DEVICE_BUILD/examples/simple_udp_tunnel/simple_udp_tunnel_device" --product-id=pr-example --device-id=de-example --local-port=5592 --offline --service=echo:echo:127.0.0.1:4100
```

It prints its local port and fingerprint followed by `READY`.

Terminal 3, the client. It connects to the device with a direct candidate
on 127.0.0.1:5592, without local discovery and basestation, and opens a
udp tunnel to the service `echo` on local port 4101:

```
"$CLIENT_BUILD/examples/simple_udp_tunnel/simple_udp_tunnel_client" --productid pr-example --deviceid de-example --direct-port 5592 --service echo --local-port 4101
```

It prints `Udp tunnel to the service echo is open on 127.0.0.1:4101`.

Terminal 4, an application which sends a payload to the tunnel and prints
the reply of the echo service:

```
python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.sendto(b"hello through the udp tunnel", ("127.0.0.1", 4101))
print("reply:", s.recvfrom(65535)[0].decode())
'
```

It prints `reply: hello through the udp tunnel`. Every source address and
port which sends to the tunnel gets its own flow on the device, so several
applications can use the tunnel at a time. Stop the client, the device and
the echo service with Ctrl-C.

## Through the basestation

Without `--offline` the device attaches to the basestation, so a client can
reach it from another network. Create the product and the device in the
Nabto Cloud Console, start the device once to read its fingerprint and
register that fingerprint for the device:

```
"$DEVICE_BUILD/examples/simple_udp_tunnel/simple_udp_tunnel_device" --product-id=<product id> --device-id=<device id> --service=echo:echo:127.0.0.1:4100
```

It prints `Attached to the basestation` when it is attached. If the
basestation does not know the fingerprint, it says so instead. The client
then connects with the server connect token `demosct`. A remote connection
needs either a server connect token or the server key of an app of the
product, the token is enough here:

```
"$CLIENT_BUILD/examples/simple_udp_tunnel/simple_udp_tunnel_client" --productid <product id> --deviceid <device id> --sct demosct --service echo --local-port 4101
```

## Options

```
--product-id <id>       Product ID, clients connect with the same.
--device-id <id>        Device ID, clients connect with the same.
--service <id:type:host:port>
                        Offer the udp service on host:port as a udp tunnel
                        service with the id and type, repeatable, at least one.
--local-port <port>     Local udp port for direct candidates, 0 picks a free
                        port (default 0). The port is printed when ready.
--offline               Do not attach to the basestation and do not use mDNS,
                        clients connect with a direct candidate on the local port.
--log-level <level>     error, warn, info or trace (default info).
```

Tuning, experimental:

```
--idle-timeout <s>      Idle timeout of new flows, 1 to 86400 seconds (default 120).
--max-datagram-size <n> MaxDatagramSize of new flows, 1 to 65507 bytes (default 2048).
--fragment-threshold <bytes>  Largest udp payload new flows send in one packet,
                        1 to 1423 bytes (default 1024).
```

The MaxDatagramSize is the largest udp payload a flow carries in either
direction. The device also bounds the replies of a service by it, as a
memory bound: a flow holds buffers of up to this size for the service
socket, its reassemblies and one reply waiting for send slots. Larger
payloads are dropped. On macOS the operating system refuses udp payloads
above 9216 bytes from the device to the service, as the device sends with
the default socket buffer of the platform.

The fragment threshold is the largest udp payload the device sends to the
client in one packet, a larger payload is split into fragments which all
have to arrive. It only concerns what the device sends, the client has its
own. A lower value gives smaller packets on the network, a higher value
fragments fewer payloads but only works if the network path between the
device and the client carries the larger packets. The largest value, 1423
bytes, is for the communication buffers of 1500 bytes of the standard
platforms. The device reads the largest value from its platform, so a
platform with smaller buffers has a smaller one.

Test options, used by the interop test of the client SDK and not needed
otherwise:

```
--deny <id>             Deny GetService and Connect for a service, repeatable.
--flow-limit <type:n>   Limit the flows to services of a type, repeatable.
```
