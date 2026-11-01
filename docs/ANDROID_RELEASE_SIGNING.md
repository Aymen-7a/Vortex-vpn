# Vortex VPN — One permanent-signing build and direct APK downloads

## Invariant identity

- Android `applicationId`: `com.github.vortexvpn`
- Android `namespace`: `com.github.vortexvpn`
- Signing JKS alias: `upload`
- Pinned public certificate SHA-256: `9B:87:5F:19:3F:52:1C:C0:6C:B0:FA:72:D7:4C:85:3F:11:08:6A:91:1D:FC:B5:15:0D:E0:3C:19:A6:F2:07:78`

## Only supported GitHub build path

File: `.github/workflows/release-signed.yml`

Trigger: a push to trusted `main` or manual dispatch on `main`. The workflow does not publish Debug builds or GitHub Actions ZIP artifacts.

1. Check out and validate the exact trusted main commit.
2. Verify pinned hashes of the native libraries.
3. Restore the private JKS exclusively from the GitHub Actions secrets `VORTEX_KEYSTORE_BASE64`, `VORTEX_STORE_PASSWORD`, `VORTEX_KEY_PASSWORD`.
4. Verify the JKS, the private key, alias `upload`, and the certificate SHA-256.
5. Build `:app:assembleRelease` with the permanent key. (The current Android Gradle plugin configuration does not expose a `testReleaseUnitTest` task.)
6. Verify APK signature using Android SDK `apksigner`, validate all reported certificate digests, and check `aapt` package and versionCode.
7. Publish **only `Vortex-VPN.apk`**, without compression, as a single asset on a GitHub Release tagged `build-VERSIONCODE`.
8. Remove temporary signing files even when the job fails.

Official direct download:

**https://github.com/Aymen-7a/Vortex-vpn/releases/latest/download/Vortex-VPN.apk**

GitHub account access is required because the repository is private. GitHub automatically includes source archives on its Release pages; they are not extra build assets and are not part of the APK download.

No JKS, keys, Base64, passwords, `SHA256SUMS.txt`, Debug APKs, ZIP artifacts, or user-facing instructions are uploaded by the workflow.

## Upgrades

Signed workflow runs assign `versionCode = 1000 + github.run_number` (monotonically increasing across runs of the same workflow). Later APKs will have a larger versionCode and the identical release certificate, allowing in-place upgrades from earlier **permanently signed** `com.github.vortexvpn` builds.

An old `com.github.vortexvpn` APK signed with a different ephemeral Debug certificate cannot be upgraded in place without the original signing private key or pre-established signing rotation. Back up app data before the one-time uninstall. This limitation is enforced by Android, not by CI.

For future changes, protect `main` with review requirements and keep release secrets restricted to trusted code. Build failures must never bypass signing or certificate checks.
