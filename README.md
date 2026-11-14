# Vortex VPN

Vortex VPN is an Android VPN client supporting SSH, OpenVPN, and Xray-based tunnel transports.

## Requirements

- Android 9.0 (API 28) or later
- JDK 21
- Android SDK Platform 36
- Android NDK 27.0.12077973
- Go 1.26.4 for the VortexCore native engine build
- Internet access to download build and Go module dependencies

The native build script can provision its patched Go toolchain when needed.

## Build

Clone the repository and build the debug APK:

```bash
git clone https://github.com/Aymen-7a/Vortex-vpn.git
cd Vortex-vpn
./gradlew :app:assembleDebug
```

The debug APK is generated at `app/build/outputs/apk/debug/app-debug.apk`.

Debug builds use the separate package ID `com.github.vortexvpn.debug`. The installable release package ID remains `com.github.vortexvpn`.

## Release Builds

The GitHub Actions workflow in [`.github/workflows/release.yml`](.github/workflows/release.yml) runs for pushes to `main` and manual workflow dispatches. It builds and verifies the permanently signed release APK, then publishes one release asset named `Vortex-VPN.apk`.

Release updates must use the original signing key so Android can install them over an existing release. Keep the keystore and passwords in GitHub Actions Secrets; never commit signing material.

## Native Core (`VortexCore`)

The VortexCore Go source is maintained in [`native/core/`](native/core/). The Android build compiles `libvortexcore.so` directly from source for `arm64-v8a`, `x86_64`, and `armeabi-v7a`.

See the [VortexCore build guide](native/core/README.md), [IPC protocol specification](native/core/IPC.md), and [source notices](native/core/SOURCE_NOTICES.md).

## Open-Source Attribution

Vortex VPN incorporates and adapts components from the following open-source projects:

| Component | Upstream Repository | License |
| --- | --- | --- |
| Android VPN client base & native IPC bridge | [Exclude0122/xivpn](https://github.com/Exclude0122/xivpn) & [Exclude0122/libxivpn](https://github.com/Exclude0122/libxivpn) | `GPL-3.0-or-later` |
| Xray proxy core (`github.com/xtls/xray-core`) | [XTLS/Xray-core](https://github.com/XTLS/Xray-core) | `MPL-2.0` |
| Userspace TCP/IP network stack (`gvisor.dev/gvisor`) | [google/gvisor](https://github.com/google/gvisor) | `Apache-2.0` |
| TLS fingerprint transport (`github.com/refraction-networking/utls`) | [refraction-networking/utls](https://github.com/refraction-networking/utls) | `BSD-3-Clause` |
| SSH2 client transport (`com.github.mwiede:jsch`) | [mwiede/jsch](https://github.com/mwiede/jsch) | `BSD-3-Clause` |
| Android Storage Access Framework provider | [termux/termux-app](https://github.com/termux/termux-app) | `GPL-3.0` |

## License

Vortex VPN is licensed under the **GNU General Public License v3.0 or later (`GPL-3.0-or-later`)**. See [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), [`native/core/LICENSE`](native/core/LICENSE), and [`native/core/SOURCE_NOTICES.md`](native/core/SOURCE_NOTICES.md) for full license terms and third-party notices.
