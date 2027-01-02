#!/usr/bin/env bash
# Only on the isolated Android CI emulator, with disposable Release inputs.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${ANDROID_SERIAL:-}" == emulator-5554 ]]
[[ "$(adb shell getprop ro.boot.qemu | tr -d '\r')" == 1 || "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" == 1 ]]
[[ -z "${VORTEX_KEYSTORE_BASE64:-}${VORTEX_STORE_PASSWORD:-}${VORTEX_KEY_PASSWORD:-}${KEYSTORE_PATH:-}" ]]
unset VORTEX_BUILD_SECRET_HEX
temp="$(mktemp -d "$RUNNER_TEMP/release-test.XXXXXXXX")"
trap 'rm -rf -- "$temp"' EXIT
bash gradle/ci-sign.sh test-release |& tee "$temp/compile.log"
grep -Eq '^Verified release contents including [1-9][0-9]* DEX files\.$' "$temp/compile.log"
if grep -Eq 'Exception in thread .*ksp\.com\.intellij' "$temp/compile.log"; then exit 1; fi

adb install -t app/build/outputs/apk/release/app-release.apk
adb install -t app/build/outputs/apk/androidTest/release/app-release-androidTest.apk
adb shell pm grant com.github.vortexvpn android.permission.POST_NOTIFICATIONS
timeout 360 adb shell am instrument -w -r \
  com.github.vortexvpn.test/com.github.vortexvpn.verify.ReleaseSharingSmoke | tr -d '\r' > "$temp/result"
if ! grep -Fxq 'INSTRUMENTATION_CODE: -1' "$temp/result" ||
   ! grep -Fxq 'INSTRUMENTATION_RESULT: compact_link=passed' "$temp/result" ||
   ! grep -Fxq 'INSTRUMENTATION_RESULT: protected_file=passed' "$temp/result"; then
  echo "::error::Protected sharing tests failed on the minified Release APK."
  grep -E '^INSTRUMENTATION_RESULT: failure_(stage|type)=[a-zA-Z0-9_]+$|^INSTRUMENTATION_CODE:' "$temp/result" || true
  exit 1
fi
echo "Release protected sharing passed (2 tests)."
