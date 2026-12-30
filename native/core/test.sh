#!/usr/bin/env bash
# Real loopback integration tests. No signing, release tasks or device routes.
set -euo pipefail
umask 077
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
mode=${1:-all}
case "$mode" in
    all|--linux-only|--soak) ;;
    *) echo "Usage: bash native/core/test.sh [--linux-only|--soak]" >&2; exit 2 ;;
esac
export VORTEX_OPENVPN_SERVER=${VORTEX_OPENVPN_SERVER:-$(command -v openvpn || true)}
if [[ ! -x "$VORTEX_OPENVPN_SERVER" || ! -f "$VORTEX_OPENVPN_SERVER" ]]; then
    echo "Set VORTEX_OPENVPN_SERVER to the OpenVPN 2.7+ executable with Unix TUN support." >&2
    exit 1
fi
VORTEX_OPENVPN_SERVER=$(realpath "$VORTEX_OPENVPN_SERVER")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
source overlays/prepare.sh
prepare_vortex_modules "$work"
modules=(-mod=readonly -modfile="$work/vortex.mod")
host_flags=$(bash openvpn/build.sh host)
host_go() {
    CGO_ENABLED=1 CGO_LDFLAGS="$host_flags" go "$@"
}
if [[ "$mode" == --soak ]]; then
    host_go test "${modules[@]}" -count=1 -tags interop,soak -parallel 3 -timeout 65m \
        -run '^TestOpenVPNIdleChannels$' -v .
    exit
fi
packages=(. ./openvpn ./cmd/xray-peer ./ovpnwire ./overlays/xhttp ./hev gvisor.dev/gvisor/pkg/tcpip/transport/tcp)
host_go vet "${modules[@]}" -tags interop "${packages[@]}"
host_go test "${modules[@]}" -count=1 -timeout 2m -tags interop -v "${packages[@]}"
# Exercise the standard XHTTP writer and cancellation on the exact Xray
# sources used by the app. Silent upload duplication depends on timing.
cp overlays/xhttp/stream_test.go.in "$work/xray/transport/internet/splithttp/vortex_stream_test.go"
host_go test "${modules[@]}" -race -count=1 -timeout 1m -run '^TestVortexXHTTP' -v \
    github.com/xtls/xray-core/transport/internet/splithttp
# Exercise the packaged stack with the same adjacent library layout as Android.
# Keep the existing untagged integration suite intact.
bash hev/build.sh host "$work"
host_go vet "${modules[@]}" -tags interop,vortex_hev . ./hev
host_go test "${modules[@]}" -tags interop,vortex_hev -c -o "$work/hev-stack.test" .
"$work/hev-stack.test" -test.v -test.timeout=2m -test.run='^TestHev'
if [[ "$mode" == --linux-only ]]; then exit 0; fi
export VORTEX_INTEROP_PEER="$work/interop-peer"
export VORTEX_XRAY_PEER="$work/xray-peer"
host_go test "${modules[@]}" -tags interop -c -o "$VORTEX_INTEROP_PEER" .
go build "${modules[@]}" -o "$VORTEX_XRAY_PEER" ./cmd/xray-peer
cd "$here/../.."
bash gradlew -PvortexInterop=true :app:testDebugUnitTest --rerun
