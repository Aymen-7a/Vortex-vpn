# Vortex VPN Native Core IPC Protocol

This document defines the Unix Domain Socket IPC protocol between the **Vortex VPN** Android service (`com.github.vortexvpn.service.VortexVpnService`) and the native engine (`libvortexcore.so`).

## Roles
- **Server**: Vortex VPN Android service (`VortexVpnService`)
- **Client**: Native engine (`libvortexcore.so`)

## Environment Variables
- `IPC_PATH`: Path to the Unix domain socket listener (typically `/data/data/com.github.vortexvpn/cache/ipcsock`).
- `XRAY_LOCATION_ASSET`: Application files directory containing geo assets.
- `VORTEX_DNS_SERVERS`: Optional comma-separated bootstrap DNS IP addresses, with optional port and `tcp://` or `udp://` prefix. The core retries the next configured server when a query times out or fails. The built-in list is used when the variable is unset or blank.
- `VORTEX_SOCKET_BUFFER_BYTES`: Optional socket send/receive buffer size in bytes. The kernel sizes TCP buffers automatically by default, while the core sizes UDP queues according to device memory and network type.

After passing the TUN descriptor, the service streams one UTF-8 JSON configuration into the child process through standard input and closes the pipe. The core reads its configuration from this stream.

## Packets

### Ping (Clientbound & Serverbound)
```text
ping\n
```
Receiver replies with `pong\n`. `VortexVpnService` sends the initial `ping\n` together with the ancillary TUN file descriptor.

### Pong (Clientbound & Serverbound)
```text
pong\n
```

### Stop (Clientbound)
```text
stop\n
```
Instructs `libvortexcore.so` to cleanly stop the Xray core instance and exit.

### OpenVPN verifier startup outcome (Serverbound)
These fixed, argument-free lines report evidence from the selected OpenVPN
`verifier-in` flow only. They are never emitted for ordinary traffic or an
unknown native failure. The service accepts only a line from the current
startup generation of an OpenVPN profile, before connectivity is verified.

| Line (each ends in LF) | Meaning | Automatic retry |
| --- | --- | --- |
| `openvpn_profile_invalid` | The OpenVPN verifier's profile could not be prepared | No |
| `openvpn_local_credentials` | Local credentials could not be prepared, not a peer rejection | No |
| `openvpn_auth_failed` | The peer reported fatal `AUTH_FAILED` | No |
| `openvpn_tls_verify_failed` | OpenVPN TLS verification or TLS policy failed | No |
| `openvpn_endpoint_dns_failed` | OpenVPN endpoint resolution failed | Existing backoff |
| `openvpn_connect_timeout` | The native connection attempt timed out | Existing backoff |

No credentials, profile contents, peer values, or native library diagnostics
are sent. The messages cannot set the VPN's verified/connected state.

### Protect (Serverbound)
```text
protect\n
```
Sent by `libvortexcore.so` with an ancillary socket file descriptor to be protected via `VpnService.protect(fd)`.

### Protect Ack (Clientbound)
```text
protect_ack\n
```
Sent by `VortexVpnService` once the socket file descriptor has been protected.

### Find Process (Serverbound)
```text
find_process tcp/udp local_ip local_port remote_ip remote_port\n
```
Requests Android 10+ connection owner UID resolution for per-app routing.

### Find Process Response (Clientbound)
```text
find_process_resp [uid]\n
```
Returns the resolved owner UID, or `-1` if unknown.

### Stats Request (Clientbound)
```text
stats\n
```

### Stats Response (Serverbound)
```text
stats_resp [uplink_bytes] [downlink_bytes]\n
```
Returns the cumulative uplink and downlink bytes across the `tun-in` and `verifier-in` inbounds.
