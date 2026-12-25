#!/usr/bin/env bash
# Run on InstaBox as root. Extracted-package smoke does not install host packages.
set -euo pipefail
if [ "$#" -ne 3 ] || [ "$(id -u)" -ne 0 ]; then
    printf 'Usage: sudo -n bash %s SOURCE_ROOT PACKAGE_DIR NEW_WORK_DIR\n' "$0" >&2
    exit 2
fi
source_root=$(realpath "$1")
packages=$(realpath "$2")
work=$(realpath -m "$3")
case "$work" in
    /var/tmp/edgeweir-package-smoke-*) ;;
    *) printf 'Use a new /var/tmp/edgeweir-package-smoke-* directory.\n' >&2; exit 2 ;;
esac
test ! -e "$work"
exec 9</data/locks/heavy.lock
flock 9
mkdir -p "$work"
cgroup="/sys/fs/cgroup/edgeweir-package-smoke-$$"
mkdir "$cgroup"
cleanup_package_smoke() {
    result=$?
    trap - EXIT
    set +e
    if grep -q 'populated 1' "$cgroup/cgroup.events"; then
        printf 1 > "$cgroup/cgroup.kill"
    fi
    cp "$cgroup/memory.events" "$work/memory.events"
    cp "$cgroup/memory.peak" "$work/memory.peak"
    rmdir "$cgroup"
    for format in deb rpm; do
        if [ -d "$work/$format" ]; then rm -r "$work/$format"; fi
    done
    printf 'package_smoke_exit=%s\n' "$result" > "$work/result.txt"
    exit "$result"
}
trap cleanup_package_smoke EXIT
printf 985661440 > "$cgroup/memory.max"
printf 0 > "$cgroup/memory.swap.max"
printf '200000 100000' > "$cgroup/cpu.max"
for format in deb rpm; do
    tree="$work/$format"
    mkdir -p "$tree"
    for package in "$packages/"*."$format"; do
        if [ "$format" = deb ]; then
            dpkg-deb --info "$package" >> "$work/deb-info.txt"
            dpkg-deb --extract "$package" "$tree"
        else
            bsdtar -xf "$package" -C "$tree"
        fi
    done
    runtime="$tree/usr/lib/edgeweir-openresty"
    nginx="$runtime/nginx/sbin/nginx"
    module="$runtime/modules/ngx_http_modsecurity_module.so"
    share="$tree/usr/share/edgeweir-openresty"
    test -x "$nginx"
    test -f "$module"
    unshare --net bash -s -- "$cgroup" "$source_root" "$runtime" "$share" "$work" "$format" <<'SMOKE'
set -euo pipefail
ip link set lo up
printf '%s\n' "$$" > "$1/cgroup.procs"
export LD_LIBRARY_PATH="$3/lib:$3/luajit/lib"
export LUA_PATH="$3/lualib/?.lua;$3/lualib/?/init.lua;$3/site/lualib/?.lua;;"
export LUA_CPATH="$3/lualib/?.so;;"
"$3/nginx/sbin/nginx" -V > "$5/$6-version.txt" 2>&1
python3 "$2/packaging/openresty/test/waf-native.py" \
    "$3/nginx/sbin/nginx" "$3/modules/ngx_http_modsecurity_module.so" \
    --reloads 2 --crs-dir "$4/crs" --unicode-map "$4/modsecurity/unicode.mapping" \
    --metrics "$5/$6-memory.jsonl" --cgroup "$1" > "$5/$6-waf.log" 2>&1
python3 "$2/packaging/openresty/test/waf-range.py" \
    "$3/nginx/sbin/nginx" "$3/modules/ngx_http_modsecurity_module.so" \
    > "$5/$6-range.log" 2>&1
SMOKE
    printf '%s extracted-package smoke exit=0\n' "$format"
done
