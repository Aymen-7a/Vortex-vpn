#!/usr/bin/env bash
# Build the original HEV library in isolation. Never run code from a working
# checkout, a branch tip, a downloaded binary or a previous ABI's build.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
abi=${1:?expected host or Android ABI}
output=${2:?expected output directory}
mkdir -p "$output"
output=$(realpath "$output")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
src="$work/src"
cache=${VORTEX_HEV_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/vortex/hev}
export GIT_TERMINAL_PROMPT=0 GIT_NO_REPLACE_OBJECTS=1
mkdir -p "$cache" "$src"
while read -r path repo rev tree; do
    [[ -n "$path" && "$path" != '#'* ]] || continue
    [[ "$rev" =~ ^[0-9a-f]{40}$ && "$tree" =~ ^[0-9a-f]{40}$ ]]
    # A recursive checkout works offline. A regular checkout fetches exactly
    # the same Git objects and still validates all four upstream gitlinks.
    checkout="$here/../../hev-socks5-tunnel/$path"
    if [[ -e "$checkout/.git" ]] && git -C "$checkout" cat-file -e "$rev^{commit}" 2>/dev/null; then
        db="$checkout"
    else
        db="$cache/$repo.git"
        if [[ ! -d "$db" ]]; then git init --quiet --bare "$db"; fi
    fi
    if ! git -C "$db" cat-file -e "$rev^{commit}" 2>/dev/null; then
        git -C "$db" -c fetch.fsckObjects=true fetch --quiet --no-tags --depth=1 \
            "https://github.com/heiher/$repo.git" "$rev"
    fi
    [[ "$(git -C "$db" rev-parse "$rev^{tree}")" == "$tree" ]]
    if [[ "$path" == . ]]; then
        top="$db"
        base="$rev"
    else
        [[ "$(git -C "$top" rev-parse "$base:$path")" == "$rev" ]]
    fi
    mkdir -p "$src/$path"
    git -C "$db" archive --format=tar "$rev" | tar -xf - -C "$src/$path"
    echo "${rev:0:12}" > "$src/$path/.rev-id"
done < "$here/sources.lock"
patch -s --batch --fuzz=0 -p1 -d "$src" < "$here/embedded.patch"
lib=libhev-socks5-tunnel.so
case "$abi" in
    host)
        make -s -C "$src" -j"${VORTEX_BUILD_JOBS:-2}" TPSHARED=tp-static CFLAGS=-fPIC LFLAGS=-Wl,-z,defs shared
        built="$src/bin/$lib"
        nm=nm
        ;;
    arm64-v8a|armeabi-v7a|x86_64)
        ndk=$(realpath "${NDK:?expected NDK LLVM toolchain directory}/../../../..")
        # ndk-build selects the target toolchain itself.
        env -u CC -u CXX -u LD -u AR -u RANLIB -u STRIP \
          "$ndk/ndk-build" -s -j"${VORTEX_BUILD_JOBS:-2}" NDK_PROJECT_PATH="$src" \
          APP_BUILD_SCRIPT="$src/Android.mk" NDK_APPLICATION_MK="$src/Application.mk" \
          NDK_OUT="$work/obj" NDK_LIBS_OUT="$work/libs" APP_PLATFORM=android-28 \
          APP_MODULES=hev-socks5-tunnel REV_ID="${base:0:12}" APP_ABI="$abi"
        nm="$NDK/bin/llvm-nm"
        built="$work/libs/$abi/$lib"
        ;;
    *) echo "Unsupported HEV ABI" >&2; exit 2 ;;
esac
"$nm" -D --defined-only "$built" > "$work/exports"
for name in hev_socks5_tunnel_main_from_str hev_socks5_tunnel_quit vortex_hev_ready; do
    grep -Eq "[[:space:]]$name$" "$work/exports"
done
install -m 755 "$built" "$output/$lib.tmp"
mv "$output/$lib.tmp" "$output/$lib"
echo "HEV $abi built from $base"
