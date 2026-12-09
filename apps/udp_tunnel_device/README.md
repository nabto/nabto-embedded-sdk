# UDP Tunnel Device

The Nabto Edge UDP Tunnel Device app is installed in front of existing UDP
services, for example a game server, to allow remote access from a UDP
client. A client opens a udp tunnel to a service by its id and gets a local
UDP port. Every application which sends to that port talks to the service
and the replies of the service come back to the application.

**Nabto Edge UDP tunnels are experimental.** The udp tunnel functions of the
device SDK are declared in `nabto/nabto_device_experimental.h`. The protocol
and this app can change in future releases without notice.

This app is the UDP counterpart of the
[`tcp_tunnel_device`](../tcp_tunnel_device) and works the same way: It has the
same configuration files, pairing modes and Nabto Edge
[access control capabilities](https://docs.nabto.com/developer/guides/iam/intro.html).
UDP packets can be lost and reordered on the way like UDP itself. A packet
which is delivered is delivered exactly as it was sent.

For a quick proof-of-concept evaluation without access control, you can also
consider the much simpler
[`simple_udp_tunnel`](../../examples/simple_udp_tunnel) example app.

## Configuration files

The UDP tunnel uses several configuration files. They are separate from the
files of the TCP tunnel device, except `device.json` and `device.key`, see
below.

### `udp_tunnel_device_services.json`

This file defines the services which the tunnel exposes. A service
consists of a service ID, a service type, a host as an IPv4 address and a
UDP port number. A service can have metadata, a map of strings to strings
that a client can retrieve.

Example services file
```
[
  {
    "Id": "unreal",
    "Type": "unreal",
    "Host": "127.0.0.1",
    "Port": 7777
  },
  {
    "Id": "dns",
    "Type": "dns",
    "Host": "192.168.1.1",
    "Port": 53,
    "Metadata": { "description": "dns server of the lan" }
  }
]
```

The ID and type are sent to the authorization requests in the IAM system
as the attributes `UdpTunnel:ServiceId` and `UdpTunnel:ServiceType`, such
that it is possible to limit a group of users to certain types of services
or specific services.

### `device.json`

The device config is a static file containing the configuration of
device ID, product ID and which server to use. For normal use, the server will
default to the Nabto basestations and does not need to be provided.

```json
{
  "ProductId": "...",
  "DeviceId": "...",
  "Server": "..."
}
```

The file has the same name as the one of the TCP tunnel device. If both apps
use the same home directory, they are the same device with the same product
ID and device ID.

### `udp_tunnel_device_iam_config.json`

This file can be generated using the `--init` argument for the UDP
tunnel, provided from elsewhere for custom IAM configuration or modified
after creation. It contains IAM policies and roles. This file
is not updated by the application. The udp tunnel actions are
`UdpTunnel:ListServices`, `UdpTunnel:GetService` and `UdpTunnel:Connect`.

Example policy which only accepts connections to Services of type unreal

```
{
  "Id": "TunnelUnreal",
  "Statements": [
    {
      "Actions": [
        "UdpTunnel:Connect", "UdpTunnel:GetService", "UdpTunnel:ListServices"
      ],
      "Effect": "Allow",
      "Conditions": [
        { "StringEquals": { "UdpTunnel:ServiceType": [ "unreal" ] } }
      ]
    }
  ]
}
```

Example Role using the policy:

```
{
  "Id": "Tunneller",
  "Policies": [
    "TunnelUnreal"
  ]
}
```

### `udp_tunnel_device_iam_state.json`

The state of the UDP Tunnel. This file is also generated with the
`--init` argument to set initial values for state parameters. This
file is updated by the application at runtime.

### `device.key`

Key file for the device. If this file does not exist, it is
created. This file is not updated by the application afterwards. The file
has the same name as the one of the TCP tunnel device, so both apps have
the same fingerprint if they use the same home directory.

## Tuning

The udp tunnels can be tuned with these options, see `--help`:

- `--limit-flows <type>:<limit>` limits the concurrent flows to services of
  a type. The device allows at most 32 flows in total.
- `--idle-timeout <seconds>` closes a flow without traffic for this long.
- `--max-datagram-size <bytes>` is the largest udp payload a flow carries.
- `--fragment-threshold <bytes>` is the largest udp payload the device sends
  to a client in one packet. A larger payload is fragmented.

`--limit-connections` limits the concurrent Nabto connections like in the
TCP tunnel device.

## Usage

The UDP Tunnel Device should first be run with the `--init` argument
to generate the configuration files described above, or with
`--demo-init` for a quick demo setup with open pairing. `--demo-init`
offers an `unreal` service at 127.0.0.1 port 7777, an Unreal Engine listen
server, and services with an id, type and port of your choice. If desired,
these files can then be modified so the device exposes the right services
and has the right policies to enforce access to these.

Finally, start the device without the `--init` argument to start it. The
device announces itself on the local network with mDNS with the subtype
`udptunnel`.

The device is now ready to accept connections from clients. The first
connection should be used to pair an Administrator with the
device. This can either be done using `initial local pairing` or
`invite-only password pairing` modes.

If the TCP tunnel device runs on the same machine, start one of them with
`--random-ports` or other `--local-port` and `--p2p-port` values, as both
bind the UDP ports 5592 and 5593 by default.
