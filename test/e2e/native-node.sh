#!/usr/bin/env bash
# Run on the target Linux host in a private, loopback-only network namespace.
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/../.."
runtime=${1:?absolute path to the verified, unpacked candidate}
previous=${2:?absolute path to the previous OpenResty directory}
[[ $runtime == /* && $previous == /* && $(uname -s) == Linux ]]
case $(uname -m) in
  x86_64) arch=amd64; machine="Advanced Micro Devices X86-64" ;;
  aarch64) arch=arm64; machine=AArch64 ;;
  *) echo "unsupported host" >&2; exit 2 ;;
esac
tree=$runtime/usr/lib/edgeweir-openresty
export NODE_BIN="$runtime/edgeweir-node" NODE_LUA="$runtime/lua"
export NGINX_BIN="$tree/nginx/sbin/nginx"
export LD_LIBRARY_PATH="$tree/lib:$tree/luajit/lib"
export LUA_PATH="$tree/lualib/?.lua;$tree/lualib/?/init.lua;;" LUA_CPATH="$tree/lualib/?.so;;"
(
  cd "$runtime"
  sha256sum --quiet -c SHA256SUMS
  sha256sum --quiet -c packages/tree.sha256
)
uname -a
for elf in "$NODE_BIN" "$NGINX_BIN" "$previous/nginx/sbin/nginx" "$tree/modules/ngx_http_modsecurity_module.so"; do
  readelf -h "$elf" | grep -F Machine | grep -F "$machine"
done
for elf in "$NGINX_BIN" "$tree/modules/ngx_http_modsecurity_module.so"; do
  libraries=$(ldd "$elf")
  echo "$libraries"
  [[ $libraries != *"not found"* ]]
done
"$NODE_BIN" version | grep -F "linux/$arch"
"$NODE_BIN" version --runtime-requirements
"$NGINX_BIN" -V
bash test/e2e/runtime-probe.sh "$previous" "$tree"
bash test/e2e/cache-only.sh
bash test/e2e/sidecar-resume.sh
for round in 1 2 3; do
  echo "hook run $round"
  bash test/e2e/extension-hooks.sh "$tree"
done
