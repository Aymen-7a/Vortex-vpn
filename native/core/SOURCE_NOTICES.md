# VortexCore (`libvortexcore.so`) — Source Notices & Modification Log

## 1. Upstream Origin & Pinned Commits

The native core binary `libvortexcore.so` in **Vortex VPN** is derived from the licensed Go source code of **XiVPN / libxivpn**:

- **Upstream Application Repository**: <https://github.com/Exclude0122/xivpn>
  - **Pinned Release Tag**: `v1.11.1`
  - **Pinned Commit**: `eeac17bf12c4a1fbee2980a2cd64fb4f55900c69`
- **Upstream Native Core Repository**: <https://github.com/Exclude0122/libxivpn>
  - **Pinned Commit**: `ebf47f43cea3922e8cfab2b85a404e89f7d761c1`
- **License**: **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)** — see [`LICENSE`](./LICENSE) in this directory.

## 2. Linked Open-Source Go Dependencies

- **Xray-core** (`github.com/xtls/xray-core` `v1.260327.1-0.20260728075948-5ca6f4b7d4dc`):
  - **Repository**: <https://github.com/XTLS/Xray-core>
  - **License**: **Mozilla Public License 2.0 (`MPL-2.0`)**
- **gVisor netstack** (`gvisor.dev/gvisor` `v0.0.0-20260122175437-89a5d21be8f0`):
  - **Repository**: <https://github.com/google/gvisor>
  - **License**: **Apache License 2.0 (`Apache-2.0`)**
- **uTLS** (`github.com/refraction-networking/utls` `v1.8.3-0.20260301010127-aa6edf4b11af`):
  - **Repository**: <https://github.com/refraction-networking/utls>
  - **License**: **BSD 3-Clause**
- **quic-go** (`github.com/apernet/quic-go` `v0.59.1-0.20260425001925-6c6cc9bcb716`):
  - **Repository**: <https://github.com/apernet/quic-go>
  - **License**: **MIT**
- **sing / sing-shadowsocks** (`github.com/sagernet/sing` `v0.5.1`, `github.com/sagernet/sing-shadowsocks` `v0.2.7`):
  - **Repository**: <https://github.com/SagerNet/sing>
  - **License**: **GPL-3.0-or-later / MIT**

## 3. Modifications Made for Vortex VPN (`native/core/`)

In accordance with Section 5 of the GNU General Public License v3.0, the following modifications were made to the upstream source in `native/core/` on **2026-11-14**:

1. **VortexCore Module & Architecture (`go.mod`, `main.go`, `vortexcore.go`, `build.sh`)**:
   - Organized the native Go source under `native/core/` with module name `vortexcore` and source file `vortexcore.go` (`vortexcoreStart`, `vortexcoreStop`, `vortexcoreStats`, `vortexcoreVersion`).
   - Configured `build.sh` to compile directly to `libvortexcore.so` inside Android ABI directories (`arm64-v8a/libvortexcore.so`, `x86_64/libvortexcore.so`, `armeabi-v7a/libvortexcore.so`) using deterministic flags (`-buildmode=pie -trimpath -buildvcs=false -ldflags="-s -w -buildid="`) and 16 KB page alignment (`-Wl,-z,max-page-size=16384`).
   - Switched the runtime configuration handoff to a private stdin pipe and removed configuration dumps.
   - Added native socket tuning (`tuneVortexSocket`), multi-server resilient DNS resolution (`VORTEX_DNS_SERVERS`), graceful signal handling (`SIGTERM`/`SIGINT`), and aggregated traffic accounting across `tun-in` and `verifier-in` inbounds.
2. **Compile-Time Go Source Overlays (`overlays/transport_security.go`, `overlays/tls_config.go`)**:
   - Applied compile-time Go source overlays on `github.com/xtls/xray-core`:
     - `infra/conf/transport_security.go`: Retains backward compatibility with `allowInsecure` in `TLSConfig.Build()`.
     - `transport/internet/tls/config.go`: Delegates certificate verification through `RandCarrier.verifyPeerCert` and supports carrier bug-host SNI (`verifyPeerCertByName`) connections when no SHA-256 certificate pin (`pinnedPeerCertSha256`) is specified.

On 2026-11-25, Vortex added `overlays/hysteria_client_tls.patch` to make the Hysteria 2 QUIC client verify the system certificate chain and server name. Profiles can also supply a certificate pin or explicitly enable insecure TLS.

## 4. OpenVPN transport and verification changes on 2026-12-20

The Android native build links the following dependencies. The source archives and SHA-256 checks are specified in `openvpn/build.sh`. The installed app displays license texts in `app/src/main/assets/licenses.txt`.

- [OpenVPN 3 Core 3.11.8](https://github.com/OpenVPN/openvpn3/tree/release/3.11.8) under the MPL 2.0 option. The upstream files remain unmodified. Vortex supplies the client callbacks in `openvpn/native/bridge.cpp`.
- [Asio 1.32.0](https://github.com/chriskohlhoff/asio/tree/asio-1-32-0) under the Boost Software License 1.0.
- [OpenSSL 3.5.10](https://github.com/openssl/openssl/tree/openssl-3.5.10) under Apache 2.0 on Android. Host tests use system OpenSSL.
- [LZ4 1.10.0 library](https://github.com/lz4/lz4/tree/v1.10.0/lib) under BSD 2-Clause.

Vortex added the OpenVPN 3 outbound and private gVisor stack, correlated Android socket protection replies and verifier traffic accounting. The Xray change in `overlays/socket_protection.patch` returns the controller error before opening an unprotected outbound socket. The module overlay step runs in a private copy for both Android and Linux.
