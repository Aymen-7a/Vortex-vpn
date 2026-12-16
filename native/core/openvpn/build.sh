#!/usr/bin/env bash
# Build the OpenVPN 3 client and its dependencies from pinned sources.
# Run from the Android build, or with "host" for Linux integration tests.
set -euo pipefail

src="$(cd "$(dirname "$0")" && pwd)"
abi="${1:?missing target ABI}"
cache="$src/../.ovpn"
out="$cache/$abi"
mkdir -p "$out"

fetch() {
  local name="$1" digest="$2" url="$3" tarball="$cache/$1.tar.gz"
  if [[ -f "$cache/$name/.source-$digest" ]]; then return; fi
  if [[ ! -s "$tarball" ]] || ! echo "$digest  $tarball" | sha256sum --check --status; then
    curl -fsSL --retry 3 --connect-timeout 20 --max-time 300 "$url" -o "$tarball"
  fi
  echo "$digest  $tarball" | sha256sum --check
  rm -rf "$cache/$name"
  mkdir -p "$cache/$name"
  tar xzf "$tarball" -C "$cache/$name" --strip-components=1
  touch "$cache/$name/.source-$digest"
}

fetch ovpn3 522faf3f7485117423a9c398606062105c4453c11d4d5ebab45e7c209cc3a9ef \
  https://codeload.github.com/OpenVPN/openvpn3/tar.gz/4f3bdef73245d4ee9e8216c5d65baccc9568f6ef
fetch asio f1b94b80eeb00bb63a3c8cef5047d4e409df4d8a3fe502305976965827d95672 \
  https://codeload.github.com/chriskohlhoff/asio/tar.gz/refs/tags/asio-1-32-0
fetch lz4 537512904744b35e232912055ccf8ec66d768639ff3abe5788d90d792ec5f48b \
  https://codeload.github.com/lz4/lz4/tar.gz/refs/tags/v1.10.0

flags=(-O2 -g0 -fPIC -ffunction-sections -fdata-sections -fvisibility=hidden "-ffile-prefix-map=$cache=.")
cxxflags=(-std=c++20 -DASIO_STANDALONE -DUSE_ASIO -DUSE_OPENSSL -DHAVE_LZ4
          "-I$cache/ovpn3" "-I$cache/asio/asio/include" "-I$cache/lz4/lib" -Wno-deprecated-enum-enum-conversion)
case "$abi" in
  arm64-v8a) ssl_target=android-arm64 ;;
  x86_64) ssl_target=android-x86_64 ;;
  armeabi-v7a) ssl_target=android-arm ;;
  host) cxxflags+=(-DUSE_TUN_BUILDER) ;;
  *) echo "Unsupported ABI" >&2; exit 1 ;;
esac

if [[ "$abi" != host ]]; then
  fetch openssl 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 \
    https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz
  ANDROID_NDK_ROOT="$(realpath "${NDK:?NDK toolchain required}/../../../..")"
  export ANDROID_NDK_ROOT
  export PATH="$NDK/bin:$PATH"
  if [[ ! -s "$out/libssl.a" || ! -s "$out/libcrypto.a" || "$src/build.sh" -nt "$out/libssl.a" ]]; then
    (
      unset CC CXX AR LD RANLIB STRIP
      mkdir -p "$out/ssl"
      cd "$out/ssl"
      "$cache/openssl/Configure" "$ssl_target" -D__ANDROID_API__=28 -Wno-macro-redefined no-shared no-tests \
        no-dso no-module no-autoload-config no-legacy no-engine no-apps no-docs "${flags[@]}"
      make -s -j"${VORTEX_JOBS:-3}" build_libs
      cp libcrypto.a libssl.a "$out/"
    )
  fi
  cxxflags+=("-I$out/ssl/include" "-I$cache/openssl/include")
fi

cd "$out"
if [[ -s libvortexovpn.a && libvortexovpn.a -nt "$src/native/bridge.cpp" &&
      libvortexovpn.a -nt "$src/bridge.h" && libvortexovpn.a -nt "$src/build.sh" ]]; then
  exit 0
fi
if [[ ! -f ovpncli.o || "$src/build.sh" -nt ovpncli.o ]]; then
  "${CC:-cc}" "${flags[@]}" -c "$cache/lz4/lib/lz4.c" -o lz4.o
  "${CXX:-c++}" "${flags[@]}" "${cxxflags[@]}" -c "$cache/ovpn3/openvpn/crypto/data_epoch.cpp" -o data_epoch.o
  "${CXX:-c++}" "${flags[@]}" "${cxxflags[@]}" -c "$cache/ovpn3/client/ovpncli.cpp" -o ovpncli.o
fi
"${CXX:-c++}" "${flags[@]}" "${cxxflags[@]}" -c "$src/native/bridge.cpp" -o bridge.o
"${AR:-ar}" rcs libvortexovpn.a bridge.o ovpncli.o data_epoch.o lz4.o
