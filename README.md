# Vortex VPN

Android VPN tunnel project built with GitHub Actions.

## Downloading the correct APK

**For daily development and tests:** the `Vortex VPN - Debug CI (test-only)` workflow builds `app-debug.apk`; its ephemeral signature is **not suitable for upgrades**.

**For installation and upgrades:** use the `Vortex VPN - Signed Release APK` workflow and download `Vortex-VPN-Release.apk` from the `Vortex-VPN-SIGNED-RELEASE` artifact.

See [Android release signing and migration instructions](docs/ANDROID_RELEASE_SIGNING.md). Never commit or upload the signing JKS or its passwords into the repository.
