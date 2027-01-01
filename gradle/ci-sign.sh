#!/usr/bin/env bash
# Resolve Release dependencies with disposable inputs. Use only a reviewed, offline build for signing.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/.."
mode="${1:-}"
approved="${2:-}"
scratch="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/vortex-build.XXXXXXXX")"
trap 'rm -rf -- "$scratch"' EXIT
export KEYSTORE_PATH="$scratch/upload.jks"
args=(--no-daemon --no-configuration-cache --no-build-cache --console=plain --max-workers=3)
case "$mode" in
  prepare)
    [[ -z "${VORTEX_KEYSTORE_BASE64:-}${VORTEX_STORE_PASSWORD:-}${VORTEX_KEY_PASSWORD:-}${VORTEX_BUILD_SECRET_HEX:-}" ]]
    STORE_PASSWORD="$(openssl rand -hex 24)"
    KEY_PASSWORD="$STORE_PASSWORD"
    VORTEX_BUILD_SECRET_HEX="$(openssl rand -hex 32)"
    export STORE_PASSWORD KEY_PASSWORD VORTEX_BUILD_SECRET_HEX
    keytool -genkeypair -storetype PKCS12 -keyalg RSA -keysize 2048 -validity 2 \
      -keystore "$KEYSTORE_PATH" -alias upload -dname "CN=Disposable Build Test" \
      -storepass:env STORE_PASSWORD -keypass:env KEY_PASSWORD >/dev/null 2>&1
    ;;
  sign)
    : "${VORTEX_KEYSTORE_BASE64:?Missing VORTEX_KEYSTORE_BASE64}"
    : "${VORTEX_KEY_PASSWORD:?Missing VORTEX_KEY_PASSWORD}"
    : "${VORTEX_STORE_PASSWORD:?Missing VORTEX_STORE_PASSWORD}"
    : "${VORTEX_BUILD_SECRET_HEX:?Missing VORTEX_BUILD_SECRET_HEX}"
    if [[ "${GITHUB_REPOSITORY_ID:-}" == 1439484310 && -z "$approved" ]]; then
      echo "The official repository requires an approved certificate." >&2
      exit 1
    fi
    encoded="$VORTEX_KEYSTORE_BASE64"
    export STORE_PASSWORD="$VORTEX_STORE_PASSWORD" KEY_PASSWORD="$VORTEX_KEY_PASSWORD"
    unset VORTEX_KEYSTORE_BASE64 VORTEX_STORE_PASSWORD VORTEX_KEY_PASSWORD
    printf '%s' "$encoded" | tr -d '[:space:]' | base64 --decode > "$KEYSTORE_PATH"
    unset encoded
    VORTEX_BUILD_SECRET_HEX="$(printf '%s' "$VORTEX_BUILD_SECRET_HEX" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//')"
    [[ "$VORTEX_BUILD_SECRET_HEX" =~ ^([0-9a-fA-F]{2}){32,128}$ ]] || {
      echo "Expected a hex-encoded secret of 32 to 128 bytes." >&2
      exit 1
    }
    export VORTEX_BUILD_SECRET_HEX
    export VORTEX_SIGNING_OFFLINE=1
    args+=(--offline)
    ;;
  *) echo "Use prepare before sign." >&2; exit 2 ;;
esac
keytool -certreq -keystore "$KEYSTORE_PATH" -alias upload -storepass:env STORE_PASSWORD \
  -keypass:env KEY_PASSWORD -file "$scratch/check.csr" >/dev/null 2>&1 || {
  echo "Check the keystore, upload alias and both passwords." >&2
  exit 1
}
pin="$(keytool -exportcert -keystore "$KEYSTORE_PATH" -alias upload -storepass:env STORE_PASSWORD \
  2>/dev/null | sha256sum | cut -d' ' -f1)"
[[ "$pin" =~ ^[0-9a-f]{64}$ && ( -z "$approved" || "$pin" == "$approved" ) ]] || {
  echo "Unexpected signing certificate." >&2
  exit 1
}
export VORTEX_BUILD_TIMESTAMP_MS="$(($(date +%s) * 1000))"
bash gradlew "${args[@]}" :app:assembleRelease
unset STORE_PASSWORD KEY_PASSWORD VORTEX_BUILD_SECRET_HEX KEYSTORE_PATH
apk=app/build/outputs/apk/release/app-release.apk
tools="${ANDROID_HOME:?Missing ANDROID_HOME}/build-tools/36.0.0"
test -s "$apk"
cfg=app/build/generated/source/buildConfig/release/com/github/vortexvpn/BuildConfig.java
grep -qF "PROTECTED_SIGNER_SHA256 = \"$pin\";" "$cfg"
"$tools/zipalign" -c -P 16 4 "$apk"
"$tools/apksigner" verify --verbose --print-certs "$apk" > "$scratch/verification"
grep -qFx 'Number of signers: 1' "$scratch/verification"
grep -qFx "Signer #1 certificate SHA-256 digest: $pin" "$scratch/verification"
# Check the packaged application as well as the generated Java source. This
# catches a stale variant or an accidental inclusion of the JVM test providers.
python3 - "$apk" "$pin" <<'PY'
import re, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as apk:
    dex = [apk.read(n) for n in apk.namelist() if re.fullmatch(r"classes\d*\.dex", n)]
    for marker in (sys.argv[2].encode("ascii"), b"vortex-shield-v6", b"vortex.local.profiles.6"):
        # All three public strings use the single-byte length form in DEX.
        encoded = bytes([len(marker)]) + marker + b"\x00"
        if not any(encoded in unit for unit in dex):
            raise SystemExit("Missing publisher or protection metadata in the APK.")
    for fixture in (b"ShadowInstalledSigner", b"ShadowDeviceVaultKey", b"ProtectedSharingDeviceTest"):
        if any(fixture in unit for unit in dex):
            raise SystemExit("Unexpected test code in the APK.")
print("Verified publisher pin and V6 metadata in the signed APK.")
PY
if [[ "$mode" == prepare ]]; then
  rm -- "$apk"
  echo "Disposable Release verified and discarded."
else
  echo "Release APK signed by the configured publisher."
fi
