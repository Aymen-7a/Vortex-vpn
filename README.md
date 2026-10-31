# Vortex VPN

Multi-protocol Android VPN client (`VLESS`, `VMess`, `OpenVPN TCP/UDP`, `SSH`, `Shadowsocks`, `Trojan`, `WireGuard`, `Hysteria2`) with custom HTTP Payload injection, Remote Proxy, TLS/SNI tunneling, and Xray core.

## Official Application Identity

- **Application Name:** `Vortex VPN`
- **Package Name (`applicationId` & `namespace`):** `com.github.vortexvpn`
- **Signing Key Alias:** `upload`
- **Public Certificate SHA-256 Fingerprint:**
  `9B:87:5F:19:3F:52:1C:C0:6C:B0:FA:72:D7:4C:85:3F:11:08:6A:91:1D:FC:B5:15:0D:E0:3C:19:A6:F2:07:78`

## CI/CD Workflows & Downloading the Correct APK

The repository enforces two strictly separated build pipelines:

1. **Debug CI (`Vortex VPN - Debug CI (test-only)` — `.github/workflows/gradle.yml`):**
   - Runs unit tests (`:app:testDebugUnitTest`) and builds `:app:assembleDebug` using an ephemeral debug keystore.
   - Uploads artifact **`Vortex-VPN-DEBUG-TEST-ONLY`** (`app-debug.apk`).
   - **Never use `app-debug.apk` for production installs or upgrades**—its ephemeral debug signature changes across CI runs.

2. **Signed Release (`Vortex VPN - Signed Release APK` — `.github/workflows/release-signed.yml`):**
   - Triggered manually via `workflow_dispatch` on `main` or via `v*` release tags originating from `main`.
   - Recovers the permanent owner-controlled JKS into `$RUNNER_TEMP` from GitHub Actions Secrets, verifies key alias `upload` and the pinned SHA-256 certificate fingerprint before and after building `:app:assembleRelease`, and verifies `applicationId = com.github.vortexvpn` and `versionCode`.
   - Uploads artifact **`Vortex-VPN-SIGNED-RELEASE`** containing:
     - `Vortex-VPN-Release.apk`
     - `SHA256SUMS.txt`

See [Android Release Signing and Upgrade Policy](docs/ANDROID_RELEASE_SIGNING.md) for full details on running official builds, verifying APK signatures, handling one-time migration from Debug builds, and preserving in-place Android updates. Never commit or upload any `.jks`/`.keystore` files or passwords into the repository.

