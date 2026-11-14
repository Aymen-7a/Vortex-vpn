# Vortex VPN

Vortex VPN is an Android VPN client supporting SSH, OpenVPN, and Xray-based tunnel transports.

## Requirements

- Android 9.0 (API 28) or later
- JDK 21
- Android SDK Platform 36
- Android NDK 27.0.12077973
- Go 1.26.4 for the native core build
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

## Native Core

The native Go source is maintained in [`native/libxivpn/`](native/libxivpn/). The Android build compiles `libvortexcore.so` for `arm64-v8a`, `x86_64`, and `armeabi-v7a`.

See the [native build notes](native/libxivpn/README.md), [IPC documentation](native/libxivpn/IPC.md), and [upstream source notice](native/libxivpn/UPSTREAM_SOURCE.md).

## License

See the existing [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [native core license](native/libxivpn/LICENSE) files for project and third-party license information.
