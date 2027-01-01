#!/usr/bin/env bash
# Install the pinned Linux build toolchain into this checkout, never a shared /tmp path.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")"
export GOTOOLCHAIN=local
version=1.26.4
sha=1153d3d50e0ac764b447adfe05c2bcf08e889d42a02e0fe0259bd47f6733ad7f
grep -qxF "go $version" go.mod || { echo "Update the Go version and checksum together." >&2; exit 1; }

# Several ABI builds may start concurrently. Only expose a fully patched toolchain.
exec 9<.
flock 9
if [[ -x .go/bin/go ]]; then
  .go/bin/go version | grep -Fx "go version go$version linux/amd64"
  exit 0
fi
[[ ! -e .go ]] || { echo "Incomplete native/core/.go directory." >&2; exit 1; }
scratch="$(mktemp -d .go-build.XXXXXXXX)"
trap 'rm -rf -- "$scratch"' EXIT
curl --proto '=https' --proto-redir '=https' --retry 3 -fsSL \
  "https://go.dev/dl/go$version.linux-amd64.tar.gz" -o "$scratch/go.tar.gz"
printf '%s  %s\n' "$sha" "$scratch/go.tar.gz" | sha256sum --check
tar -C "$scratch" -xzf "$scratch/go.tar.gz"
patch -d "$scratch/go" -p1 < goruntime-boottime-over-monotonic.diff
"$scratch/go/bin/go" version | grep -Fx "go version go$version linux/amd64"
mv -T "$scratch/go" .go
