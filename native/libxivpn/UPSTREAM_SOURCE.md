# Vortex Core (`libvortexcore.so`) — Upstream Source & License Notice

## 1. Upstream Origin & Pinned Commits

The native core binary `libvortexcore.so` in **Vortex VPN** is compiled directly from the licensed Go source code of **XiVPN / libxivpn**:

- **Upstream Application Repository**: <https://github.com/Exclude0122/xivpn>
  - **Pinned Release Tag**: `v1.11.1`
  - **Pinned Commit**: `eeac17bf12c4a1fbee2980a2cd64fb4f55900c69`
- **Upstream Native Core Submodule (`libxivpn`)**: <https://github.com/Exclude0122/libxivpn>
  - **Pinned Commit**: `ebf47f43cea3922e8cfab2b85a404e89f7d761c1`
- **License**: **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** — see [`LICENSE`](./LICENSE) in this directory.

## 2. Embedded / Linked Go Dependencies

- **Xray-core** (`github.com/xtls/xray-core` `v1.260327.1-0.20260728075948-5ca6f4b7d4dc`):
  - **Repository**: <https://github.com/XTLS/Xray-core>
  - **License**: **Mozilla Public License 2.0 (`MPL-2.0`)**
- **gVisor netstack** (`gvisor.dev/gvisor` `v0.0.0-20260122175437-89a5d21be8f0`):
  - **License**: **Apache License 2.0 (`Apache-2.0`)**
- **uTLS** (`github.com/refraction-networking/utls` `v1.8.3-0.20260301010127-aa6edf4b11af`):
  - **License**: **BSD 3-Clause**
- **quic-go** (`github.com/apernet/quic-go` `v0.59.1-0.20260425001925-6c6cc9bcb716`):
  - **License**: **MIT**
- **sing / sing-shadowsocks** (`github.com/sagernet/sing` `v0.5.1`, `github.com/sagernet/sing-shadowsocks` `v0.2.7`):
  - **License**: **GPL-3.0-or-later / MIT**

## 3. Modifications Made by Vortex VPN

In accordance with Section 5 of the GNU General Public License v3.0, the following minimal modifications were made to the upstream `libxivpn` source in `native/libxivpn/` on **2026-11-14**:

1. **Module & Process Output Naming (`go.mod`, `main.go`, `libxivpn.go`, `build.sh`)**:
   - Renamed the Go module identifier from `libxivpn` to `vtx_core` and updated runtime log prefixes from `libxivpn` to `vtx_core`.
   - Configured `build.sh` to compile directly to `libvortexcore.so` inside Android ABI directories (`arm64-v8a/libvortexcore.so`, `x86_64/libvortexcore.so`, `armeabi-v7a/libvortexcore.so`) using deterministic flags (`-buildmode=pie -trimpath -buildvcs=false -ldflags="-s -w -buildid="`) and 16 KB page alignment (`-Wl,-z,max-page-size=16384`).
   - Preserved 100% of the upstream Unix domain socket IPC protocol (`ping`, `pong`, `protect`, `protect_ack`, `find_process`, `find_process_resp`, `stats`, `stats_resp`, `stop`), `XRAY_TUN_FD` file descriptor passing, and `config.json` loading.
2. **Compile-Time Go Source Overlays (`overlays/transport_security.go`, `overlays/tls_config.go`)**:
   - Replaced legacy post-build binary patching with clean compile-time Go source overlays (`go build -overlay`) on `github.com/xtls/xray-core`:
     - `infra/conf/transport_security.go`: Retains backward compatibility with `allowInsecure` in `TLSConfig.Build()` without triggering a fatal `PrintRemovedFeatureError`.
     - `transport/internet/tls/config.go`: Delegates certificate verification through `RandCarrier.verifyPeerCert` and allows carrier bug-host SNI (`verifyPeerCertByName`) connections to complete when no SHA-256 leaf/CA pin (`pinnedPeerCertSha256`) is enforced.
