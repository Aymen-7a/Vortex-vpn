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
The receiver replies with `pong\n`. Before line parsing starts, Android passes the TUN descriptor with a single zero byte. The native process consumes that byte and the descriptor together.

### Pong (Clientbound & Serverbound)
```text
pong\n
```

### Stop (Clientbound)
```text
stop\n
```
Instructs `libvortexcore.so` to cleanly stop the Xray core instance and exit.

### Protect (Serverbound)
```text
protect [request_id]\n
```
Sent by `libvortexcore.so` with an ancillary socket file descriptor to be protected via `VpnService.protect(fd)`.

### Protect Ack (Clientbound)
```text
protect_ack [request_id]\n
protect_failed [request_id]\n
```
Android acknowledges a protected socket or reports failure. The core permits one pending request and accepts only its matching ID within five seconds. Refusal or timeout fails the dial.

### OpenVPN event (Serverbound)
```text
ovpn_event [outbound_index] [event]\n
```
The index is the position in this process's outbound array. Events contain only fixed status codes. The selected session must report `CONNECTED` after attaching its virtual interface. `RECONNECTING` clears readiness. A terminal event or service stop prevents stale callbacks from reopening that session. No profile, credential or native diagnostic string is sent.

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
stats_resp [uplink_bytes] [downlink_bytes] [verifier_up] [verifier_down]\n
```
The first pair sums the `tun-in` and `verifier-in` counters. The last pair counts only the password-protected loopback verifier. Android checks for growth in both verifier counters during a successful HTTPS 204 exchange. Ordinary TUN traffic cannot replace either counter.
