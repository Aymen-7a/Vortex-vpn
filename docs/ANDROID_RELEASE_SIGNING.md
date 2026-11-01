# Vortex VPN — Android Release Signing and Upgrade Policy

## 1. Official Permanent Identity

All official releases of **Vortex VPN** are permanently bound to the following Android identity and signing certificate:

- **Application Name:** `Vortex VPN`
- **Package Name (`applicationId`):** `com.github.vortexvpn`
- **Namespace (`namespace`):** `com.github.vortexvpn`
- **Current Source Version:** `2.0.2` (`versionCode = 52` for local builds; signed CI uses `1000 + github.run_number`)
- **Signing Key Alias:** `upload`
- **Pinned Public Certificate SHA-256 Fingerprint:**
  `9B:87:5F:19:3F:52:1C:C0:6C:B0:FA:72:D7:4C:85:3F:11:08:6A:91:1D:FC:B5:15:0D:E0:3C:19:A6:F2:07:78`
  *(Normalized lowercase hex: `9b875f193f521cc06cb0fa72d74c853f11086a911dfcb5150de03c19a6f20778`)*

Neither `applicationId` (`com.github.vortexvpn`) nor the release signing key may be changed in future releases, as Android requires both to match identically for seamless in-place updates (`adb install -r` or package installer upgrades).

---

## 2. Separation Between Debug CI and Signed Release

- **Debug CI (`.github/workflows/gradle.yml` — `Vortex VPN - Debug CI (test-only)`):**
  - Runs on pushes and pull requests to execute `:app:testDebugUnitTest` and `:app:assembleDebug`.
  - Uses an isolated, ephemeral `debug.keystore` (`androiddebugkey`).
  - Does **not** access production secrets and never runs `assembleRelease`.
  - Publishes artifact `Vortex-VPN-DEBUG-SEPARATE-APP-TEST-ONLY` (`app-debug.apk`), which uses a separate package `com.github.vortexvpn.debug`, strictly for disposable local testing. Debug builds still have ephemeral signing certificates.

- **Signed Release (`.github/workflows/release-signed.yml` — `Vortex VPN - Signed Release APK`):**
  - Runs on every push to **`main`** (automatically), manual `workflow_dispatch` from `refs/heads/main`, or `v*` tags whose commit is verified to be on `main`.
  - Recovers the permanent JKS into `$RUNNER_TEMP/vortex-release.jks` from GitHub Actions Secrets, validates the store password, private key password for alias `upload`, and public certificate SHA-256 before building `:app:assembleRelease`. The signed build sets `VORTEX_VERSION_CODE = 1000 + github.run_number` so each new run on the same workflow gets a higher Android version code.
  - Fails closed if any secret is missing, invalid, or if the certificate fingerprint does not match.
  - Always deletes temporary signing files (`$RUNNER_TEMP/vortex-release.jks`) in an `if: always()` cleanup step.
  - Publishes artifact `Vortex-VPN-SIGNED-RELEASE` containing `Vortex-VPN-Release.apk` and `SHA256SUMS.txt`.

---

## 3. Required GitHub Actions Secrets

The repository `Aymen-7a/Vortex-vpn` must have three **Repository Actions Secrets** configured:

- `VORTEX_KEYSTORE_BASE64`: Base64-encoded contents of the original `vortex-release.jks`.
- `VORTEX_STORE_PASSWORD`: Keystore password.
- `VORTEX_KEY_PASSWORD`: Private key password for alias `upload`.

Store the original JKS and passwords in encrypted offline backups. Never commit any `.jks`, `.keystore`, `.p12`, `.pfx`, or `.keystore.base64` file to Git.

---

## 4. How to Run an Official Signed Release Build

1. Merge verified changes into the `main` branch.
2. Open **GitHub → Actions → Vortex VPN - Signed Release APK**. The workflow runs automatically for each new `main` commit.
3. If needed, click **Run workflow** on `main` to create an additional installable signed build (or push a `v*` tag on `main`).
4. Wait for the `Build and verify permanently signed APK` job to succeed and review the **Step Summary** (which outputs `com.github.vortexvpn`, `versionCode`, public certificate SHA-256, and file SHA-256).
5. Download the **`Vortex-VPN-SIGNED-RELEASE`** artifact, extract `Vortex-VPN-Release.apk` and `SHA256SUMS.txt`, and verify:
   ```bash
   sha256sum -c SHA256SUMS.txt
   ```

---

## 5. How to Verify an APK Certificate and Identity Locally

Using Android SDK `build-tools` (`apksigner` and `aapt`):

```bash
# 1. Verify signature schemes and print certificate digests
apksigner verify --verbose --print-certs Vortex-VPN-Release.apk

# Confirm Signer #1 certificate SHA-256 digest equals:
# 9b875f193f521cc06cb0fa72d74c853f11086a911dfcb5150de03c19a6f20778

# 2. Verify package name (com.github.vortexvpn) and versionCode
aapt dump badging Vortex-VPN-Release.apk | sed -n '1p'
```

---

## 6. One-Time Migration from Old Debug or Legacy Installations

Android enforces signature matching on package updates (`INSTALL_FAILED_UPDATE_INCOMPATIBLE`). If a device currently has an older `com.github.vortexvpn` Debug APK installed (signed with an ephemeral CI debug key):

1. Open **Vortex VPN → Settings → Backup / Restore** and export a full backup `.zip` of all proxies, subscriptions, rules, and DNS settings.
2. Uninstall the old Debug installation from the device.
3. Install `Vortex-VPN-Release.apk` (from `Vortex-VPN-SIGNED-RELEASE`).
4. Import the backup `.zip` via **Settings → Backup / Restore**.
5. All subsequent `Vortex-VPN-Release.apk` builds will install directly over this installation as seamless in-place updates without uninstalling or losing data.

---

## 7. Future Release & Upgrade Verification Rules

For every new release:

1. Keep `applicationId = "com.github.vortexvpn"` and `namespace = "com.github.vortexvpn"` unchanged.
2. Increment `versionCode` monotonically (e.g., `51` → `52`) and update `versionName` in `app/build.gradle.kts`.
3. Build exclusively via `Vortex VPN - Signed Release APK` using the permanent `upload` key.
4. **In-Place Upgrade Test (when an Android device or emulator is available):**
   ```bash
   # Install previous signed release (e.g. versionCode 51)
   adb install Vortex-VPN-Release-v51.apk

   # Upgrade in place to new signed release (e.g. versionCode 52) without wiping app data
   adb install -r Vortex-VPN-Release-v52.apk

   # Confirm package versionCode updated while /data/data/com.github.vortexvpn databases remain intact
   adb shell dumpsys package com.github.vortexvpn | grep -E "versionCode|versionName"
   ```

---

## 8. Native Library (`libxivpn.so`) Integrity Pinning

Both `app/build.gradle.kts` (`ensureNativeLibs`) and the GitHub Actions workflows verify the exact SHA-256 checksums of the precompiled native libraries before packaging:

- `app/src/main/jniLibs/arm64-v8a/libxivpn.so`:
  `21c1ff02f2252408c0435a3b09beeb95fb3229d96f1d36455fb603919cbc85a8`
- `app/src/main/jniLibs/x86_64/libxivpn.so`:
  `53f96a1aed7db5421399ba45a16f9183c92589c5247cfb3ba450f7f14605e74d`

If either binary is corrupted or differs from its pinned SHA-256 digest, the build fails closed immediately.


---

## Automatic signed upgrade lane and safe testing

- The only installable **upgrade** to the production package `com.github.vortexvpn` is the **`Vortex-VPN-SIGNED-RELEASE`** artifact. It is signed by the pinned certificate SHA-256 and has a monotonic version code (`1000 + github.run_number`).
- `app-debug.apk` is a **different package** (`com.github.vortexvpn.debug`), uses a disposable debug key, and must never be used to replace an installed production package. Its ephemeral identity still prevents installing one debug run over another debug run.
- Previously distributed `com.github.vortexvpn` Debug APKs have a different key. Without the previous private key, Android does not permit an in-place update. Back up/export profiles **before** a one-time removal and signed release installation; subsequent signed releases upgrade in place.
- Protect the GitHub `main` branch, require reviews and passing CI, and restrict write permissions. The automatic signed workflow must only ever run for trusted code on `main`.
- Signed releases require the original `vortex-release.jks` secrets and will refuse to publish any artifact when signature verification fails. Never bypass certificate-pinning failures.
