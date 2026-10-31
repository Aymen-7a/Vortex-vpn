# Vortex VPN - Android release signing and upgrade policy

## What changed

- Debug APKs are **test-only** and are not guaranteed to update each other. GitHub's build job currently generates a new debug key in its temporary runner environment.
- Signed Release APKs use the original owner-controlled JKS stored in GitHub Actions secrets, and a verification job checks the resulting signature against the owner's **public** certificate fingerprint.
- Current release candidate is **2.0.1**, `versionCode = 51`, `applicationId = io.github.exclude0122.xivpn`. Keep `applicationId` unchanged for existing installed users.

## Configure signing (once)

The GitHub repository must have three **repository Actions secrets**:

- `VORTEX_KEYSTORE_BASE64`: Base64 representation of the original `vortex-release.jks` created on the Android phone.
- `VORTEX_STORE_PASSWORD`: JKS file password.
- `VORTEX_KEY_PASSWORD`: password for private key alias `upload` (can be the same as the store password).

The pinned **public** signing certificate fingerprint is:

`9B:87:5F:19:3F:52:1C:C0:6C:B0:FA:72:D7:4C:85:3F:11:08:6A:91:1D:FC:B5:15:0D:E0:3C:19:A6:F2:07:78`

Store the JKS and its passwords in encrypted backups outside GitHub. Never commit it, paste it in an issue, or send its Base64 to a chat.

## Build the correct APK

Open **Actions → Vortex VPN - Signed Release APK → Run workflow** on the `main` branch after merging this patch. When the job succeeds, download `Vortex-VPN-SIGNED-RELEASE` from **Artifacts**. Extract **Vortex-VPN-Release.apk** and verify `SHA256SUMS.txt`. The workflow verifies the APK signature and unchanged Android package identity.

Only `Vortex-VPN-Release.apk` should be distributed to update users who already installed the permanently signed Release version. `app-debug.apk` is an unstable CI test artifact.

## Critical one-time migration

Android refuses to install an APK signed by a different certificate over an existing installation with the same package name. If the current phone installation is signed with an old disposable Debug key, changing version numbers or adding GitHub secrets **cannot** change that fact. There is no safe bypass.

1. Export all VPN profiles, credentials, subscriptions and settings using the application's supported export facility if available. Check that backups are readable and securely stored.
2. If you still possess the exact old signing keystore, it may be preferable to reuse that key; compare certificate fingerprints before choosing to migrate.
3. Otherwise, once a new Release APK has successfully built and been verified, uninstall the old Debug app **only after protecting the data** and install the new Release APK. This is a one-time migration for that device.
4. Confirm the new install and settings, then test the next higher `versionCode` signed with the **same release JKS** installs in place without data loss.

## Future releases

For every release:
- Increment `versionCode` and use an appropriate `versionName`.
- Build using `Vortex VPN - Signed Release APK` with the **same three secrets**.
- Do not modify `applicationId` or rotate the signing certificate without a planned migration.
- Verify an in-place upgrade on a test device, and perform VPN connectivity checks before distribution.

## Limitations

Successful signing only certifies APK provenance, not VPN security or protocol correctness. The existing Gradle build downloads an external native `libxivpn.so` from an upstream APK without a pinned SHA-256. Audit and pin that artifact in a separate, tested supply-chain change.
