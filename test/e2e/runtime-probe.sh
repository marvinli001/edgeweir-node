#!/usr/bin/env bash
# Run inside an isolated network namespace with paired -6 and -7 trees.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
bin=${NODE_BIN:-$root/bin/edgeweir-node}
dir=$(mktemp -d)
pid=
cleanup() {
  if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
  if [[ $1 != 0 ]]; then tail -15 "$dir/log"; fi
  rm -rf "$dir"
}
trap 'cleanup $?' EXIT
probe() {
  local tree=$1 expected=$2
  shift 2
  : >"$dir/log"
  LD_LIBRARY_PATH="$tree/lib:$tree/luajit/lib" LUA_PATH="$tree/lualib/?.lua;$tree/lualib/?/init.lua;;" \
    LUA_CPATH="$tree/lualib/?.so;;" "$bin" run --nginx-bin "$tree/nginx/sbin/nginx" \
    --state-dir "$dir/state" --control-socket "$dir/control.sock" --origin-socket "$dir/origin.sock" \
    --diag-socket "$dir/diag.sock" --cache-dir "$dir/cache" --lua-dir "$root/lua" \
    --default-port 28982 --image-workers 0 --markdown-workers 0 --kernel-bans off --modsecurity-module off \
    --geoip-ipinfo off "$@" >"$dir/log" 2>&1 &
  pid=$!
  for i in {1..100}; do
    if grep -q 'OpenResty modules detected' "$dir/log"; then break; fi
    kill -0 "$pid"
    sleep 0.1
  done
  local result
  result=$(grep 'OpenResty modules detected' "$dir/log")
  echo "$tree $expected $result"
  case "$expected" in
    both) [[ $result == *extensions-cache-only-v1* && $result == *extensions-early-hints-v1* ]] ;;
    hints) [[ $result != *extensions-cache-only-v1* && $result == *extensions-early-hints-v1* ]] ;;
    disabled) [[ $result != *extensions-cache-only-v1* && $result != *extensions-early-hints-v1* ]] ;;
  esac
  kill "$pid"
  wait "$pid"
  pid=
}
probe "${1:?old OpenResty root}" hints
probe "${2:?new OpenResty root}" both
probe "$2" disabled --no-extensions
probe "$1" hints
