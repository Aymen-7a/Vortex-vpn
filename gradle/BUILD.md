# Build a Vortex VPN APK

[العربية](BUILD.ar.md) · [Protection and compatibility](PROTECTION.md)

A fork can sign its own APK without the upstream owner's credentials. Keep **both** the signing key and the build secret across updates. Android requires the original signing identity for an in-place update. Changing the secret or signer makes existing protected data unavailable. A fork using the same application ID cannot update an installation from a different signer.

## Requirements

Use Linux x86-64, JDK 21, the included Gradle wrapper, Git, Bash, GCC/G++, make, Perl, patch, curl, tar, OpenSSL and standard Linux tools. Install Android command-line tools and set `ANDROID_HOME`. In a recursive clone of your repository, run the following commands at the project root.

```bash
git submodule update --init --recursive
"$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" --install \
  "platforms;android-36.1" "build-tools;36.0.0" "ndk;27.0.12077973" platform-tools
```

The first build needs internet access. The [native builder](../native/core/README.md#build-requirements) verifies and prepares Go 1.26.4 automatically. The application code, file format, key derivation, native glue and patches are in this repository. Gradle resolves libraries from Google and Maven Central. Native dependencies include [Go modules](../native/core/go.sum), [HEV](../native/core/hev/sources.lock) and [OpenVPN](../native/core/openvpn/build.sh). No upstream Vortex APK, private repository or Google Services configuration is required.

## Create your own credentials once

Use a new private directory outside the checkout. Choose a long, unique password at the prompt. With PKCS12 the key and store use the same password. Back up these files securely. Keep them out of source control, chat and build logs.

```bash
umask 077
keys="$HOME/.config/vortex-publisher"
mkdir -p "$keys"
test -e "$keys/build.hex" || openssl rand -hex 32 > "$keys/build.hex"
keytool -genkeypair -storetype PKCS12 -keystore "$keys/upload.p12" -alias upload \
  -keyalg RSA -keysize 3072 -validity 10000 -dname "CN=My Android Publisher"
```

## Local or Android Studio

Set the environment for each build session. The build accepts a random 32–128 byte secret encoded as 64–256 hexadecimal digits, with no `0x` prefix. Use the same values for later builds.

```bash
keys="$HOME/.config/vortex-publisher"
export KEYSTORE_PATH="$keys/upload.p12"
export VORTEX_BUILD_SECRET_HEX="$(cat "$keys/build.hex")"
read -rs -p "Keystore password " VORTEX_STORE_PASSWORD && echo
export VORTEX_STORE_PASSWORD VORTEX_KEY_PASSWORD="$VORTEX_STORE_PASSWORD"
bash gradlew --no-daemon :app:assembleRelease
```

The APK is at `app/build/outputs/apk/release/app-release.apk`. For Android Studio, launch the IDE from that environment, open the repository root, select JDK 21 for Gradle and run `:app:assembleRelease`. The build reads the public certificate from the configured keystore. Re-signing the APK afterwards changes its identity.

`:app:assembleRelease` runs R8 and [checks the APK](../buildSrc/src/main/java/vortex/verification/ReleasePackage.java) for accidental inclusion of build inputs and test code. Keep the mapping file under `app/build/outputs/mapping/release/` private for crash reports. Publish only the APK.

## GitHub Actions

1. Put the reviewed source on your repository's **default branch**. Enable Actions, then open **Settings → Secrets and variables → Actions**. Use repository secrets and limit write access to trusted maintainers.
2. Add the four values below. Use your own secrets even when the repository is a fork.
3. Run **Actions → Build your own APK → Run workflow** on the default branch. Download `signed-apk` within seven days. It contains the signed APK and `SHA256SUMS`. The workflow has read-only repository permissions and publishes no release.

| Secret | Value |
| --- | --- |
| `VORTEX_BUILD_SECRET_HEX` | Contents of `build.hex` |
| `VORTEX_KEYSTORE_BASE64` | Single-line Base64 of the keystore. Generate privately with `base64 -w0 "$keys/upload.p12" > "$keys/upload.b64"` |
| `VORTEX_STORE_PASSWORD` | Keystore password |
| `VORTEX_KEY_PASSWORD` | Password for the private key named `upload` |

The [workflow](../.github/workflows/independent.yml) uses a disposable identity to fetch dependencies before signing offline. [The signing script](ci-sign.sh) compares the keystore certificate, app pin and finished APK signature. The official publication workflow is restricted to the upstream repository.

## Development and updates

- For a debug build, use a standard `debug.keystore` at the repository root, alias `androiddebugkey` and an independent test secret. Run `bash gradlew :app:assembleDebug`. Debug uses `com.github.vortexvpn.debug`.
- On `dev/from-1083`, `vortexVersion` in [gradle.properties](../gradle.properties) selects the test build. Version 1.5 has Android code 10005, followed by 1.6 with 10006. Stable releases on `main` use whole numbers. Release 1 had code 1 and release 2 uses 20000. Android blocks downgrades. Uninstalling removes local profiles and their device key.
- Run `bash gradlew :app:testDebugUnitTest` with test material. For the device suite, use an Android 35 emulator and `bash gradlew :app:connectedDebugAndroidTest`. See [native tests](../native/core/README.md#testing-the-tunnels) for local protocol peers.
- The [Release check](../.github/scripts/verify-release.sh) uses disposable signing inputs on an isolated Android 35 emulator. A separate [instrumentation APK](../app/src/releaseTest/java/com/github/vortexvpn/verify/ReleaseSharingSmoke.java) opens the editor and imports the short link and encrypted attachment through the app UI. It captures the share request locally.
