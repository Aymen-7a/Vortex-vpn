# Local Android build

Use Linux x86-64, JDK 21 and the [native build prerequisites](../native/core/README.md#build-requirements). Set `ANDROID_HOME` to an Android SDK with platform 36.1, Build Tools 36.0.0, NDK 27.0.12077973 and Platform Tools. The repository includes the Gradle wrapper.

## Versions

The test branch `dev/from-1083` uses `vortexVersion` in `gradle.properties`. Increment the last number for each reviewed test build. A retry of the same build keeps its number. The signed test APK stays in Actions. Stable releases on `main` take the next whole number from the last published `build-N` tag.

Use the version name alone in the interface and reports. Android needs a separate integer for update ordering.

| Channel | Version name | Android versionCode |
| --- | --- | ---: |
| Original release | 1 | 1 |
| Previous test | 1.1 | 10001 |
| Current test | 1.2 | 10002 |
| Next test | 1.3 | 10003 |
| Next stable | 2 | 20000 |

Both channels use the same application ID and signing certificate. A test APK updates the installed app in place. Android blocks a downgrade to the older stable APK. Uninstalling clears local data, including locked profiles.

## Debug APK

1. Place a standard Android **debug** keystore at `debug.keystore` in the repository root.
2. Set `VORTEX_BUILD_SECRET_HEX` to an independent, randomly generated test value, such as 32 random bytes encoded as 64 hex digits. Keep production credentials out of local builds.
3. From the repository root, run `bash gradlew :app:assembleDebug`.

The debug app uses `com.github.vortexvpn.debug`. Its APK is under `app/build/outputs/apk/debug/`. The [Android build script](../app/build.gradle.kts) can write local settings to `local.properties`. Keep that file, `.env` and the keystore private.

## Checks

The [native test guide](../native/core/README.md#testing-the-tunnels) covers the Linux and JVM suites and their local test peers. For the Android UI suite, use an Android 35 emulator and run `bash gradlew :app:connectedDebugAndroidTest`.
