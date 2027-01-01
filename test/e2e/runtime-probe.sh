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
    --diag-socket "$dir/diag.sock" --cache-dir "$dir/cache" --lua-dir "${NODE_LUA:-$root/lua}" \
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
  if [[ $expected == both ]]; then
    local master worker
    for i in {1..100}; do
      if curl -s --max-time 1 -o /dev/null http://127.0.0.1:28982/; then break; fi
      sleep .1
    done
    for i in {1..100}; do
      master=$(pgrep -P "$pid" -x nginx | head -1 || :)
      if [[ $master ]]; then
        worker=$(pgrep -P "$master" -f '^nginx: worker process' | head -1 || :)
        [[ $worker ]] && break
      fi
      sleep .1
    done
    [[ ${worker:-} && $(readlink "/proc/$worker/exe") == "$tree/nginx/sbin/nginx" ]]
    kill -STOP "$worker"
  fi
  kill "$pid"
  if [[ $expected == both ]]; then
    for i in {1..120}; do
      kill -0 "$pid" 2>/dev/null || break
      sleep .1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -CONT "$worker" 2>/dev/null || :
      echo "master left the worker holding its log pipe" >&2
      exit 1
    fi
    grep 'nginx did not stop in time' "$dir/log"
    [[ ! -e /proc/$worker && ! -e /proc/$master ]]
    echo "PASS stopped worker and master were reaped within 12 seconds"
  fi
  wait "$pid"
  pid=
}
probe "${1:?old OpenResty root}" hints
probe "${2:?new OpenResty root}" both --manage-nginx --worker-processes 1
probe "$2" disabled --no-extensions
probe "$1" hints
