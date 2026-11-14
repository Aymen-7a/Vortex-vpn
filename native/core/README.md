# VortexCore (`libvortexcore.so`)

`native/core/` contains the Go source code for **VortexCore** (`libvortexcore.so`), the native tunnel engine packaged with **Vortex VPN** (`com.github.vortexvpn`).

## Role of VortexCore

VortexCore runs as the native tunnel process managed by `VortexVpnService` and provides:

- **TUN Interface & Xray-Core Execution**: Receives the Android VPN TUN file descriptor (`XRAY_TUN_FD`) over Unix domain socket IPC and routes traffic through the embedded Xray-core instance.
- **Socket Protection & Kernel Tuning**: Protects outbound sockets via `VpnService.protect(fd)` over IPC and applies Vortex VPN's socket buffer (`SO_SNDBUF` / `SO_RCVBUF`) and TCP keepalive/nodelay tuning.
- **Resilient Multi-Server DNS Resolution**: Resolves hostnames through the configured `VORTEX_DNS_SERVERS` list with automatic per-server fallback.
- **Zero-Trace Ephemeral Config Handling**: Immediately zero-wipes and unlinks the temporary `config.json` file upon loading it into memory without logging sensitive configuration contents.
- **Traffic Telemetry**: Reports cumulative uplink and downlink byte counters across `tun-in` and `verifier-in` inbounds over IPC (`stats` / `stats_resp`).

## Build Requirements

- Android NDK `27.0.12077973`
- Go `1.26.4`
- Internet access to download Go modules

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

## Documentation & Licenses

- [`IPC.md`](IPC.md) — Unix domain socket IPC protocol between `VortexVpnService` and `libvortexcore.so`.
- [`SOURCE_NOTICES.md`](SOURCE_NOTICES.md) — Upstream source revisions, third-party dependencies, and modification log.
- [`LICENSE`](LICENSE) — GNU General Public License v3.0 (`GPL-3.0-or-later`).
