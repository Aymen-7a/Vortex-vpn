#!/usr/bin/env bash
# Synthetic data and a disposable CI emulator only. The official signing key is never available.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${ANDROID_SERIAL:-}" == emulator-5554 ]]
[[ "$(adb shell getprop ro.boot.qemu | tr -d '\r')" == 1 || "$(adb shell getprop ro.kernel.qemu | tr -d '\r')" == 1 ]]
[[ -z "${VORTEX_KEYSTORE_BASE64:-}${VORTEX_STORE_PASSWORD:-}${KEYSTORE_PATH:-}" ]]
: "${VORTEX_BUILD_SECRET_HEX:?Missing test material}" "${VORTEX_LOCAL_DEBUG_PASSWORD:?Missing debug password}"
test -f debug.keystore
app=com.github.vortexvpn.debug
apk=app/build/outputs/apk/debug/app-debug.apk
tests=app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
method=com.github.vortexvpn.service.sharing.ProtectedSharingDeviceTest#portableArchiveMatchesItsPublisherAfterReinstall
temp="$(mktemp -d "$RUNNER_TEMP/fixture.XXXXXXXX")"
trap 'rm -rf -- "$temp"' EXIT
tools="$ANDROID_HOME/build-tools/36.0.0"

publisher() {
  "$tools/apksigner" verify --print-certs "$apk" |
    sed -n 's/^Signer #1 certificate SHA-256 digest: //p'
}

run_case() {
  local mode="$1" data="$temp/$1.txt"
  shift
  timeout 180 adb shell am instrument -w -r -e class "$method" -e vortexFixtureMode "$mode" "$@" \
    "$app.test/androidx.test.runner.AndroidJUnitRunner" | tr -d '\r' > "$data"
  if ! grep -Fxq 'INSTRUMENTATION_CODE: -1' "$data" || ! grep -Eq '^OK \(1 tests?\)' "$data"; then
    echo "::error::Protected sharing check failed for $mode"
    grep -E '^INSTRUMENTATION_STATUS: (test|class)=|^INSTRUMENTATION_STATUS_CODE:' "$data" || true
    exit 1
  fi
  echo "Protected sharing check passed for $mode"
}

reinstall() {
  adb uninstall "$app.test"
  adb uninstall "$app"
  adb install -t "$apk"
  adb install -t "$tests"
  run_case "$1" -e vortexArchive "$fixture" -e vortexRecord "$record"
}

rebuild() {
  bash gradlew --offline --no-daemon --no-configuration-cache --no-build-cache --max-workers=3 \
    --console=plain --no-parallel :app:assembleDebug :app:assembleDebugAndroidTest \
    |& tee "$temp/compile.log"
  if grep -Eq 'Exception in thread .*ksp\.com\.intellij' "$temp/compile.log"; then exit 1; fi
}

first="$(publisher)"
[[ "$first" =~ ^[0-9a-f]{64}$ ]]
run_case create
fixture="$(sed -n 's/^INSTRUMENTATION_STATUS: vortexArchive=//p' "$temp/create.txt")"
record="$(sed -n 's/^INSTRUMENTATION_STATUS: vortexRecord=//p' "$temp/create.txt")"
[[ "$fixture" =~ ^[A-Za-z0-9+/]+=*$ && ${#fixture} -le 16384 ]]
[[ "$record" =~ ^[A-Za-z0-9+/]+=*$ && ${#record} -le 16384 ]]
reinstall same

original="$VORTEX_BUILD_SECRET_HEX"
VORTEX_BUILD_SECRET_HEX="$(openssl rand -hex 32)"
[[ "$VORTEX_BUILD_SECRET_HEX" != "$original" ]]
rebuild
[[ "$(publisher)" == "$first" ]]
reinstall material

VORTEX_BUILD_SECRET_HEX="$original"
mv debug.keystore "$temp/first.keystore"
keytool -genkeypair -keystore debug.keystore -storetype PKCS12 \
  -storepass:env VORTEX_LOCAL_DEBUG_PASSWORD -keypass:env VORTEX_LOCAL_DEBUG_PASSWORD \
  -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 2 -dname "CN=Second Test Publisher"
rebuild
second="$(publisher)"
[[ "$second" =~ ^[0-9a-f]{64}$ && "$second" != "$first" ]]
reinstall publisher
