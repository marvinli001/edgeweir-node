#!/usr/bin/env bash
set -euo pipefail
source_root=${1:?usage: prefetch-waf.sh SOURCE_ROOT WORK_DIR ARTIFACT_DIR GO_CACHE}
work=${2:?usage: prefetch-waf.sh SOURCE_ROOT WORK_DIR ARTIFACT_DIR GO_CACHE}
artifact=${3:?usage: prefetch-waf.sh SOURCE_ROOT WORK_DIR ARTIFACT_DIR GO_CACHE}
go_cache=${4:?usage: prefetch-waf.sh SOURCE_ROOT WORK_DIR ARTIFACT_DIR GO_CACHE}
mkdir -p "$work/tmp"
chmod 755 "$work" "$work/tmp"
flock /data/locks/check.lock bash -c '
    set -euo pipefail
    cd "$1"
    export TMPDIR="$2/tmp" GOTMPDIR="$2/tmp" GOTOOLCHAIN=go1.27.2 GOCACHE="$4"
    EDGEWEIR_PREFETCH_DIR="$2" EDGEWEIR_NATIVE_ARTIFACT="$3" \
        go test ./internal/render -run "^TestRenderWAFPrefetchFixture$" -count=1 -v
' bash "$source_root" "$work" "$artifact" "$go_cache"
flock /data/locks/heavy.lock sudo unshare --net bash -c '
    set -euo pipefail
    ip link set lo up
    exec /usr/sbin/runuser -u "$1" -- env LUA_PATH="$5" LUA_CPATH="$6" LD_LIBRARY_PATH="$7" \
        python3 "$2/packaging/openresty/test/prefetch-waf.py" "$3" "$4"
' bash "$(id -un)" "$source_root" "$work" "$artifact" \
    "${LUA_PATH:-}" "${LUA_CPATH:-}" "${LD_LIBRARY_PATH:-}"
