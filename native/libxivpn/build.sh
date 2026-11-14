#!/usr/bin/env bash
set -euo pipefail

# Vortex VPN Native Core Builder (derived from Exclude0122/libxivpn @ ebf47f43cea3922e8cfab2b85a404e89f7d761c1, GPL-3.0-or-later)
# Usage: ./build.sh [all|arm64|x86_64|armv7a] [patch] [output_jniLibs_dir]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

ARCH="${1:-all}"
PATCH_MODE="${2:-}"
OUTPUT_DIR="${3:-$SCRIPT_DIR/../../app/build/generated/jniLibs}"

# 1. Ensure patched Go 1.26.4 toolchain is available
GO_VERSION="$(sed -n -E 's/^go (.*)/\1/p' ./go.mod | tr -d '\r')"
if [ -x "/opt/go-xivpn/go/bin/go" ]; then
  export PATH="/opt/go-xivpn/go/bin:$PATH"
elif [ "$PATCH_MODE" = "patch" ] || ! command -v go >/dev/null 2>&1; then
  if [ ! -d ".go" ]; then
    echo "Downloading Go $GO_VERSION to .go..."
    curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -o "go${GO_VERSION}.linux-amd64.tar.gz"
    tar -C ./ -xzf "go${GO_VERSION}.linux-amd64.tar.gz"
    rm -f "go${GO_VERSION}.linux-amd64.tar.gz"
    mv go .go
    if command -v patch >/dev/null 2>&1; then
      patch -d .go -p1 -b < goruntime-boottime-over-monotonic.diff
    else
      git -C .go apply "$SCRIPT_DIR/goruntime-boottime-over-monotonic.diff"
    fi
  fi
  export PATH="$SCRIPT_DIR/.go/bin:$PATH"
fi

if ! command -v go >/dev/null 2>&1; then
  echo "ERROR: Go compiler not found in PATH." >&2
  exit 1
fi

echo "Using Go compiler: $(command -v go) ($(go version))"

# 2. Resolve Android NDK LLVM prebuilt toolchain directory
if [ -z "${NDK:-}" ]; then
  SDK_CANDIDATE="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-/opt/android/sdk}}"
  if [ -d "$SDK_CANDIDATE/ndk/27.0.12077973/toolchains/llvm/prebuilt/linux-x86_64" ]; then
    NDK="$SDK_CANDIDATE/ndk/27.0.12077973/toolchains/llvm/prebuilt/linux-x86_64"
  elif [ -n "${ANDROID_NDK_HOME:-}" ] && [ -d "$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64" ]; then
    NDK="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64"
  elif [ -n "${ANDROID_NDK_ROOT:-}" ] && [ -d "$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64" ]; then
    NDK="$ANDROID_NDK_ROOT/toolchains/llvm/prebuilt/linux-x86_64"
  elif [ -d "$SDK_CANDIDATE/ndk" ]; then
    LATEST_NDK="$(find "$SDK_CANDIDATE/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)"
    if [ -n "$LATEST_NDK" ] && [ -d "$LATEST_NDK/toolchains/llvm/prebuilt/linux-x86_64" ]; then
      NDK="$LATEST_NDK/toolchains/llvm/prebuilt/linux-x86_64"
    fi
  fi
  if [ -z "${NDK:-}" ] && [ -x "$SDK_CANDIDATE/cmdline-tools/latest/bin/sdkmanager" ]; then
    echo "Installing Android NDK 27.0.12077973 via sdkmanager..."
    yes | "$SDK_CANDIDATE/cmdline-tools/latest/bin/sdkmanager" "ndk;27.0.12077973" >/dev/null
    if [ -d "$SDK_CANDIDATE/ndk/27.0.12077973/toolchains/llvm/prebuilt/linux-x86_64" ]; then
      NDK="$SDK_CANDIDATE/ndk/27.0.12077973/toolchains/llvm/prebuilt/linux-x86_64"
    fi
  fi
fi

if [ -z "${NDK:-}" ] || [ ! -d "$NDK/bin" ]; then
  echo "ERROR: Android NDK LLVM toolchain not found. Set NDK=/path/to/ndk/toolchains/llvm/prebuilt/linux-x86_64." >&2
  exit 1
fi

echo "Using Android NDK toolchain: $NDK"

# 3. Resolve xray-core module directory and apply Vortex Go source overlays
if ! XRAY_MOD_DIR="$(go list -m -f '{{.Dir}}' github.com/xtls/xray-core 2>/dev/null)" || [ -z "$XRAY_MOD_DIR" ] || [ ! -d "$XRAY_MOD_DIR" ]; then
  go mod download
  XRAY_MOD_DIR="$(go list -m -f '{{.Dir}}' github.com/xtls/xray-core)"
fi
if [ -z "$XRAY_MOD_DIR" ] || [ ! -d "$XRAY_MOD_DIR" ]; then
  echo "ERROR: Failed to resolve github.com/xtls/xray-core module directory." >&2
  exit 1
fi

if ! cmp -s "$SCRIPT_DIR/overlays/transport_security.go" "$XRAY_MOD_DIR/infra/conf/transport_security.go"; then
  chmod u+w "$XRAY_MOD_DIR/infra/conf" "$XRAY_MOD_DIR/infra/conf/transport_security.go" 2>/dev/null || true
  cp -f "$SCRIPT_DIR/overlays/transport_security.go" "$XRAY_MOD_DIR/infra/conf/transport_security.go"
fi
if ! cmp -s "$SCRIPT_DIR/overlays/tls_config.go" "$XRAY_MOD_DIR/transport/internet/tls/config.go"; then
  chmod u+w "$XRAY_MOD_DIR/transport/internet/tls" "$XRAY_MOD_DIR/transport/internet/tls/config.go" 2>/dev/null || true
  cp -f "$SCRIPT_DIR/overlays/tls_config.go" "$XRAY_MOD_DIR/transport/internet/tls/config.go"
fi

export GOOS=android
export CGO_ENABLED=1
export AR="$NDK/bin/llvm-ar"
export LD="$NDK/bin/ld"
export RANLIB="$NDK/bin/llvm-ranlib"
export STRIP="$NDK/bin/llvm-strip"
export CGO_LDFLAGS="-v -Wl,-z,max-page-size=16384"

is_so_up_to_date() {
  local so_file="$1"
  if [ "${FORCE_REBUILD:-0}" = "1" ] || [ ! -s "$so_file" ]; then
    return 1
  fi
  local src_file
  for src_file in \
    "$SCRIPT_DIR/go.mod" \
    "$SCRIPT_DIR/go.sum" \
    "$SCRIPT_DIR/main.go" \
    "$SCRIPT_DIR/libxivpn.go" \
    "$SCRIPT_DIR/overlays/transport_security.go" \
    "$SCRIPT_DIR/overlays/tls_config.go"; do
    if [ "$src_file" -nt "$so_file" ]; then
      return 1
    fi
  done
  return 0
}

build_abi() {
  local goarch="$1"
  local goarm="$2"
  local target_triple="$3"
  local abi_dir="$4"

  local cc_bin="$NDK/bin/${target_triple}21-clang"
  local cxx_bin="$NDK/bin/${target_triple}21-clang++"
  if [ ! -x "$cc_bin" ]; then
    echo "ERROR: NDK compiler not found: $cc_bin" >&2
    exit 1
  fi

  local out_dir="${OUTPUT_DIR}/${abi_dir}"
  local out_so="${out_dir}/libvortexcore.so"
  mkdir -p "$out_dir"

  if is_so_up_to_date "$out_so"; then
    echo "Up-to-date libvortexcore.so for ABI ${abi_dir} (${out_so})"
    return 0
  fi

  rm -f "$out_so"

  echo "Building libvortexcore.so for ABI ${abi_dir} (${target_triple})..."
  export CGO_CFLAGS="-target ${target_triple}21"
  export GOARCH="$goarch"
  if [ -n "$goarm" ]; then
    export GOARM="$goarm"
  else
    unset GOARM || true
  fi
  export CC="$cc_bin"
  export CXX="$cxx_bin"
  export TARGET="$target_triple"

  go build \
    -buildmode=pie \
    -trimpath \
    -buildvcs=false \
    -ldflags="-s -w -buildid=" \
    -o "$out_so" \
    .

  chmod 755 "$out_so"
  if [ ! -s "$out_so" ]; then
    echo "ERROR: Failed to produce non-empty $out_so" >&2
    exit 1
  fi
  echo "Successfully built $out_so ($(wc -c < "$out_so") bytes)"
}

if [ "$ARCH" = "all" ] || [ "$ARCH" = "arm64" ] || [ "$ARCH" = "arm64-v8a" ]; then
  build_abi "arm64" "" "aarch64-linux-android" "arm64-v8a"
fi

if [ "$ARCH" = "all" ] || [ "$ARCH" = "x86_64" ]; then
  build_abi "amd64" "" "x86_64-linux-android" "x86_64"
fi

if [ "$ARCH" = "all" ] || [ "$ARCH" = "armv7a" ] || [ "$ARCH" = "armeabi-v7a" ]; then
  build_abi "arm" "7" "armv7a-linux-androideabi" "armeabi-v7a"
fi