---
name: vortex-vpn-tunnel-architect
description: Architectural standards for Vortex VPN tunnel engines — managing VpnService lifecycle, libvortexcore.so (Xray/Sing-box/HevSocks5Tunnel), SSH (JSch), OpenVPN, custom DNS routing without leaks, zero-idle anti-DPD keepalive supervisors, foreground notification chronometer/actions, and HTTP/TLS/SNI/Payload local ingress chaining over shared ports (80, 443, 8080).
---

# Vortex VPN Tunnel Architect (`com.github.vortexvpn`)

## 1. Core Architecture & Native Binary (`libvortexcore.so`)
- **Sanitized Native Core**: Vortex VPN executes its native proxy/TUN core exclusively via `libvortexcore.so` (`resolveVortexCoreBinaryPath()`), with zero dependencies or references to legacy upstream package names (`libxivpn.so` is excluded from APK packaging).
- **Zero-Trace Ephemeral Config Wiping**:
  - Whenever `VortexVpnService` writes `config.json` for `libvortexcore.so`, schedule and execute `VortexNativeBridge.secureWipeAndDeleteFile(configFile)` once the core process has ingested the configuration, and again inside `stopVortexCore()`, so plaintext proxy credentials, UUIDs, and keys never linger on disk.
- **Single-Owner TUN Lifecycle**:
  - Only one active tunnel owner (`libvortexcore.so` core process or local engine fallback) may hold the `VpnService` TUN `ParcelFileDescriptor` at a time.
  - Always protect outbound sockets (`VpnService.protect(socket)`) before connecting to remote proxy endpoints to prevent routing loops.

## 2. Multi-Protocol & Local Ingress Chaining (`LocalTunnelEngine`, `SshTunnelEngine`, `OpenVpnTunnelEngine`)
- **Supported Tunnel Topologies**:
  - **Standard Xray/Core Protocols**: `VLESS`, `VMess`, `Trojan`, `Shadowsocks`, `WireGuard`, `SOCKS5`, `HTTP`.
  - **Custom & Injected Modes**: `SSH` (Direct, HTTP Proxy + Payload, SSL/TLS SNI, SlowDNS), `OpenVPN` (TCP/UDP Direct, Custom Payload Injection, TLS SNI Wrapping), and multi-layer local ingress loops (`Payload -> TLS/SNI -> SSH/OpenVPN/Core -> Local SOCKS5 10808 -> TUN`).
- **Shared Port & Header Injection (`80`, `443`, `8080`, `8443`)**:
  - Support full HTTP/1.1 & WebSocket upgrade payload templates (`[host]`, `[port]`, `[host_port]`, `[sni]`, `[cr]`, `[lf]`, `[crlf]`, `[crlf][crlf]`, `[ua]`, `[method]`, `[protocol]`, `[split]`, `[instant_split]`, `[delay_split]`).
  - Strip or normalize hop-by-hop headers cleanly, enforce explicit TLS `SNI` (`SNIHostName`) and ALPN negotiation (`h2`, `http/1.1`), and handle HTTP `101 Switching Protocols` or `200 Connection established` handshakes deterministically.

## 3. Zero-Idle Always-Active Anti-Disconnect Architecture
- **Preventing Carrier/Firewall Idle Drops (Screen-Off & Doze Immunity)**:
  - Acquire and maintain both a partial CPU `WakeLock` (`PowerManager.PARTIAL_WAKE_LOCK`) and a high-performance Wi-Fi lock (`WifiManager.WIFI_MODE_FULL_HIGH_PERF` / `WIFI_MODE_FULL_LOW_LATENCY`) throughout the active VPN session.
  - Run the **Zero-Idle Supervisor** inside `VortexVpnService` alongside protocol-level keepalives:
    - **SSH (`SshTunnelEngine`)**: Dual-layer keepalive combining JSch `setServerAliveInterval(8_000)` + `setServerAliveCountMax(15)` with an active watchdog (`sendKeepAliveMsg()` + local SOCKS5 port readiness probe) and automatic seamless session recovery on drop.
    - **Local Ingress / Payload / TLS Loops (`LocalTunnelEngine`)**: High-speed 64 KB NIO/socket buffer pumps (`TCP_NODELAY = true`, `SO_KEEPALIVE = true`, `IPTOS_LOWDELAY | IPTOS_THROUGHPUT = 0x18`) with periodic synthetic SOCKS5/TCP heartbeat probes so carrier NAT/DPI state tables never expire when the device screen is off for 5+ minutes.
    - **OpenVPN (`OpenVpnTunnelEngine`)**: Automatic injection of `keepalive 8 40` into parsed `.ovpn` configurations when absent, plus real-time socket health monitoring.

## 4. Leak-Free Custom DNS Architecture
- **DNS Routing & Interception**:
  - Route all system DNS queries through the configured `DnsSettingsManager` servers (Plain UDP/TCP DNS, DoH `https://`, DoT `tls://`) inside the encrypted tunnel.
  - Never fall back to unencrypted ISP resolvers when the tunnel is active; ensure `VpnService.Builder.addDnsServer(...)` registers the user's selected primary/secondary DNS addresses and routes them through the tunnel interface.

## 5. Interactive Foreground Notification & Real-Time Telemetry
- **Foreground Service Compliance (`FOREGROUND_SERVICE_TYPE_SPECIAL_USE`)**:
  - Immediately promote `VortexVpnService` via `startForeground(...)` with a live `NotificationCompat.Builder` notification displaying:
    - Active profile label and connection state (`Connected`, `Connecting`, `Reconnecting`).
    - Hardware-accurate live session timer (`setUsesChronometer(true)`, `setWhen(connectedSinceEpochMs)`).
    - Real-time upload/download throughput (`↑ / ↓`) and total session traffic.
    - Direct notification action buttons (**Disconnect** / **Reconnect**) wired via immutable `PendingIntent`s.
