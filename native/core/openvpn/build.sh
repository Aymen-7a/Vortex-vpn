#!/usr/bin/env bash
# Build the C++ core as a static library. Stdout is reserved for CGO_LDFLAGS.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
cache=${VORTEX_OPENVPN_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/vortex-openvpn}
mkdir -p "$cache"
cd "$cache"
cache=$PWD
exec 9>.build.lock
flock 9

source_tree() {
    local dir=$1 repo=$2 tag=$3 digest=$4
    local archive=$dir.tgz
    if ! echo "$digest  $archive" | sha256sum --status -c - 2>/dev/null; then
        curl --fail --show-error --silent --location --retry 3 "https://codeload.github.com/$repo/tar.gz/refs/tags/$tag" -o "$archive.part"
        echo "$digest  $archive.part" | sha256sum -c - >&2
        mv "$archive.part" "$archive"
    fi
    if [[ ! -d $dir ]]; then
        local stage
        stage=$(mktemp -d "$cache/.src.XXXXXXXX")
        tar -xzf "$archive" -C "$stage" --strip-components=1
        mv "$stage" "$dir"
    fi
}

source_tree openvpn3-3.11.8 OpenVPN/openvpn3 release/3.11.8 ae9849055aabf9ac70885097c14aa7abbe00e80fc7703944fb0f7f0c5bfe425f
source_tree asio-1.32.0 chriskohlhoff/asio asio-1-32-0 f1b94b80eeb00bb63a3c8cef5047d4e409df4d8a3fe502305976965827d95672
source_tree lz4-1.10.0 lz4/lz4 v1.10.0 537512904744b35e232912055ccf8ec66d768639ff3abe5788d90d792ec5f48b
core=$cache/openvpn3-3.11.8
arch=${1:-host}
case "$arch" in
    host) ;;
    arm64-v8a)    platform=android-arm64; triple=aarch64-linux-android ;;
    armeabi-v7a)  platform=android-arm; triple=armv7a-linux-androideabi ;;
    x86_64)       platform=android-x86_64; triple=x86_64-linux-android ;;
    *) echo "Unsupported OpenVPN build target" >&2; exit 1 ;;
esac
out=$cache/$arch
mkdir -p "$out"
flags=(-std=c++20 -Os -fPIC -fvisibility=hidden -ffunction-sections -fdata-sections
       -DASIO_STANDALONE -DUSE_ASIO -DUSE_OPENSSL -DHAVE_LZ4
       -I"$core" -I"$cache/asio-1.32.0/asio/include" -I"$cache/lz4-1.10.0/lib")
if [[ $arch == host ]]; then
    cc=gcc; cxx=g++; ar=ar
    flags+=(-DUSE_TUN_BUILDER)
    libs="-lssl -lcrypto -lstdc++ -lpthread -ldl"
else
    source_tree openssl-3.5.10 openssl/openssl openssl-3.5.10 e828336126e9435ae3a2e066efc0b1c9126a3bfe253454d34d2571d998cac8c1
    export ANDROID_NDK_ROOT=${NDK%/toolchains/llvm/prebuilt/*}
    export PATH="$NDK/bin:$PATH"
    cc="$NDK/bin/${triple}21-clang"
    cxx="$cc++"
    ar="$NDK/bin/llvm-ar"
    ssl=$cache/openssl-3.5.10-$platform
    if [[ ! -s $ssl/libssl.a || ! -s $ssl/libcrypto.a ]]; then
        mkdir -p "$ssl"
        (
            cd "$ssl"
            unset CC CXX AR LD RANLIB STRIP CFLAGS CXXFLAGS LDFLAGS
            ../openssl-3.5.10/Configure "$platform" -D__ANDROID_API__=21 no-shared no-tests no-apps no-module no-dso no-engine no-legacy -fPIC -Os
            make -j"${VORTEX_BUILD_JOBS:-2}" build_libs
        ) >&2
    fi
    flags+=(-I"$ssl/include" -I"$cache/openssl-3.5.10/include")
    libs="-L$ssl -lssl -lcrypto -lc++_static -lc++abi -lunwind -llog -ldl -lm -latomic"
fi

fingerprint=$( { sha256sum "$here"/native/bridge.{cpp,h} "$here/build.sh"; "$cxx" --version; } | sha256sum | cut -d' ' -f1)
lib="$out/libvortex-openvpn-$fingerprint.a"
if [[ ! -s $lib ]]; then
    "$cc" -c -Os -fPIC "$cache/lz4-1.10.0/lib/lz4.c" -o "$out/lz4.o"
    "$cxx" "${flags[@]}" -c "$core/client/ovpncli.cpp" -o "$out/ovpncli.o"
    "$cxx" "${flags[@]}" -c "$core/openvpn/crypto/data_epoch.cpp" -o "$out/data_epoch.o"
    "$cxx" "${flags[@]}" -c "$here/native/bridge.cpp" -o "$out/bridge.o"
    "$ar" rcs "$lib.tmp" "$out/bridge.o" "$out/ovpncli.o" "$out/data_epoch.o" "$out/lz4.o"
    mv "$lib.tmp" "$lib"
fi
echo "-L$out -lvortex-openvpn-$fingerprint $libs"
