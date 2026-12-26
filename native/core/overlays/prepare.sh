#!/usr/bin/env bash
# Sourced by the native build and host tests from the module root.
# Keep the pinned module cache intact. Both builds use the same private copy.
prepare_vortex_modules() {
    local work=$1 module=github.com/xtls/xray-core upstream patch_file
    upstream=$(go list -mod=readonly -m -f '{{.Dir}}' "$module" 2>/dev/null || true)
    if [[ -z "$upstream" || ! -d "$upstream" ]]; then
        go mod download "$module"
        upstream=$(go list -mod=readonly -m -f '{{.Dir}}' "$module")
    fi
    [[ -d "$upstream" ]] || { echo "Missing Xray module" >&2; return 1; }
    cp -R "$upstream" "$work/xray"
    chmod -R u+w "$work/xray"
    cp overlays/transport_security.go "$work/xray/infra/conf/transport_security.go"
    cp overlays/tls_config.go "$work/xray/transport/internet/tls/config.go"
    cp overlays/xhttp/payload_writer.go "$work/xray/transport/internet/splithttp/vortex_payload_writer.go"
    for patch_file in overlays/hysteria_client_tls.patch overlays/socket_protection.patch overlays/xhttp_payload.patch; do
        # Older Vortex builds could have applied the patch to an existing cache.
        if ! patch --force --fuzz=0 --dry-run -R -p1 -d "$work/xray" < "$patch_file" >/dev/null 2>&1; then
            patch --batch --fuzz=0 --forward -p1 -d "$work/xray" < "$patch_file" >&2
        fi
    done
    cp go.mod "$work/vortex.mod"
    cp go.sum "$work/vortex.sum"
    go mod edit -modfile="$work/vortex.mod" -replace="$module=$work/xray"
}
