# VortexCore (`libvortexcore.so`)

`native/core/` contains the Go source code for **VortexCore** (`libvortexcore.so`), the native tunnel engine packaged with **Vortex VPN** (`com.github.vortexvpn`).

## Role of VortexCore

VortexCore runs as the native tunnel process managed by `VortexVpnService` and provides:

- **TUN Interface & Xray-Core Execution**: Receives the Android VPN TUN file descriptor (`XRAY_TUN_FD`) over Unix domain socket IPC and routes traffic through the embedded Xray-core instance.
- **Socket Protection & Kernel Tuning**: Protects outbound sockets via `VpnService.protect(fd)` over IPC and applies Vortex VPN's socket buffer (`SO_SNDBUF` / `SO_RCVBUF`) and TCP keepalive/nodelay tuning.
- **Resilient Multi-Server DNS Resolution**: Resolves hostnames through the configured `VORTEX_DNS_SERVERS` list with automatic per-server fallback.
- The Android service streams the runtime configuration to the core through its private stdin pipe.
- **Traffic Telemetry**: Reports cumulative uplink and downlink byte counters across `tun-in` and `verifier-in` inbounds over IPC (`stats` / `stats_resp`).

## Build Requirements

- Android NDK `27.0.12077973`
- Go `1.26.4`
- Bash, curl, tar, patch, sha256sum, flock, Perl and make on Linux
- Network access on first use to fetch Go modules and the pinned C/C++ sources

The OpenVPN build checks archive SHA-256 values before extraction. It builds static libraries under `$XDG_CACHE_HOME/vortex-openvpn` or `~/.cache/vortex-openvpn`. Set `VORTEX_OPENVPN_CACHE` to choose another private build directory and `VORTEX_BUILD_JOBS` to limit parallel make jobs. The Xray overlays are applied in a temporary module tree. The shared Go module cache stays unchanged.

When invoked in `patch` mode, `build.sh` automatically provisions the Go `1.26.4` toolchain and applies `goruntime-boottime-over-monotonic.diff`.

## Build

From `native/core/`, run:

```bash
./build.sh all patch
```

The default output directory is `../../app/build/generated/jniLibs/`. To specify a custom output directory, pass it as the third argument:

```bash
./build.sh all patch /path/to/jniLibs
```

Supported targets:

| Target | Android ABI | Output Binary |
| --- | --- | --- |
| `arm64` | `arm64-v8a` | `arm64-v8a/libvortexcore.so` |
| `x86_64` | `x86_64` | `x86_64/libvortexcore.so` |
| `armv7a` | `armeabi-v7a` | `armeabi-v7a/libvortexcore.so` |

The root Gradle task `:app:buildVortexCore` invokes `native/core/build.sh` automatically during Android builds.

## Testing the tunnels

From the repository root, use Linux with Go 1.26.4, gcc, g++ with C++20, OpenSSL development headers, and OpenVPN 2.7+ built with Unix socket TUN support. Set `VORTEX_OPENVPN_SERVER` to that server executable if it is outside PATH. The JVM suite also needs the normal Android SDK, NDK, JDK 21 and Gradle test prerequisites.

```bash
bash native/core/test.sh --linux-only
bash native/core/test.sh
bash native/core/test.sh --soak
```

The first command runs Go vet and native tests. The second runs those checks and the Debug JVM suite, including the loopback peers in `app/src/interop`. The last holds three application streams idle for 15, 30 and 60 minutes in one native OpenVPN session and checks echo data before and after each interval. Tests use synthetic accounts, private virtual IP stacks and temporary certificates. They require local sockets and do not install host routes or a device VPN.

## OpenVPN and payload behavior

OpenVPN 3 creates an authenticated layer-3 session for the Xray outbound. The server sees the original profile trust directives. Only the transport endpoint is replaced when a Java TCP relay is active. The internal gVisor stack sends destination traffic and DNS through that session. A profile needs inline trust material plus a client certificate/key pair or user credentials. TCP supports the relay layers. Direct UDP disallows TCP-only wrappers.

Existing profiles default to Legacy. In Accept Payloads mode a bare proxy host and port select a standalone listener. Omitting the proxy selects the configured server. Explicit HTTP CONNECT or SOCKS5 negotiation, when configured, precedes the single CRLF-terminated header block. The proxy consumes that block and returns its raw 101 acknowledgment. TLS, the selected transport handshake and protocol authentication follow. A successful outer response alone never verifies a tunnel. TCP/RAW, WebSocket, HTTPUpgrade, gRPC and XHTTP over HTTP/1.1 or HTTP/2 retain their native client transport.

## Documentation & Licenses

- [`IPC.md`](IPC.md) — Unix domain socket IPC protocol between `VortexVpnService` and `libvortexcore.so`.
- [`SOURCE_NOTICES.md`](SOURCE_NOTICES.md) — Upstream source revisions, third-party dependencies, and modification log.
- [`LICENSE`](LICENSE) — GNU General Public License v3.0 (`GPL-3.0-or-later`).
