#!/usr/bin/env bash
# Invoke under the shared heavy lock after instabox-native.sh has built.
# The 940 MiB limit here applies to the test service, not the entire host.
set -euo pipefail

source_root=${1:?usage: verify-native.sh SOURCE_ROOT WORK_DIR}
work=${2:?usage: verify-native.sh SOURCE_ROOT WORK_DIR}
package="$source_root/packaging/openresty"
nginx="$work/prefix/nginx/sbin/nginx"
module="$work/prefix/modules/ngx_http_modsecurity_module.so"
nginx_tests=11755ea5a3c8bc6108f3b5b87cfc63b03d3ab992
if [ "${3:-}" = --inside ]; then
    if [ "$4" = upstream ]; then
        NATIVE_TEST_EVIDENCE="$work/upstream-failure" bash "$package/test/upstream-native.sh" "$nginx" "$module" \
            "$work/build/src/ModSecurity-nginx-v1.0.6" "$work/nginx-tests-$nginx_tests"
    elif [ "$4" = range ] || [ "$4" = range-root ]; then
        python3 "$package/test/waf-range.py" "$nginx" "$module" --evidence "$work/$4-evidence"
    elif [ "$4" = range-late ] || [ "$4" = range-late-upstream ]; then
        if [ "$4" = range-late-upstream ]; then module="$work/upstream-modsecurity.so"; fi
        python3 "$package/test/waf-range.py" "$nginx" "$module" --late-response-probe
    elif [ "$4" = runtime ]; then
        python3 -m unittest discover -s "$work/build/src/ModSecurity-nginx-v1.0.6/tests" \
            -p 'test_*_runtime.py' -v
    elif [ "$4" = crs ]; then
        mkdir -p "$work/crs"
        cp -a "$work/build/src/coreruleset-4.29.0/rules" "$work/crs/"
        install -m 0644 "$work/build/src/coreruleset-4.29.0/crs-setup.conf.example" "$work/crs/crs-setup.conf"
        python3 "$package/test/waf-native.py" "$nginx" "$module" \
            --crs-dir "$work/crs" \
            --unicode-map "$work/build/src/modsecurity-v3.0.19/unicode.mapping"
    else
        metrics="$work/waf-$4-$$-isolated.jsonl"
        python3 "$package/test/waf-native.py" "$nginx" "$module" --reloads "$4" \
            --metrics "$metrics" --cgroup "$5"
        printf 'metrics %s\n' "$metrics"
    fi
    exit
fi

test -x "$nginx"
test -f "$module"
mkdir -p "$work/tmp"
if [ ! -d "$work/nginx-tests-$nginx_tests" ]; then
    curl -fsSL --retry 3 "https://github.com/nginx/nginx-tests/archive/$nginx_tests.tar.gz" \
        -o "$work/nginx-tests.tar.gz"
    tar -xf "$work/nginx-tests.tar.gz" -C "$work"
fi
test_user=$(id -un)
cgroup=
cleanup_native_cgroup() {
    if [ -n "$cgroup" ] && [ -d "$cgroup" ]; then
        # Reap only this test's remaining processes after its result is known.
        sudo bash -c 'if grep -q "populated 1" "$1/cgroup.events"; then
            printf 1 >"$1/cgroup.kill"
        fi' bash "$cgroup"
        sudo rmdir "$cgroup"
    fi
}
trap cleanup_native_cgroup EXIT
result=0
cases=("${@:3}")
if [ "${#cases[@]}" -eq 0 ]; then cases=(42 240 runtime upstream crs); fi
for rounds in "${cases[@]}"; do
    case_user=$test_user
    if [ "$rounds" = range-root ]; then case_user=root; fi
    cgroup="/sys/fs/cgroup/edgeweir-native-$$-$rounds"
    sudo mkdir "$cgroup"
    printf 'START native %s %s\n' "$rounds" "$(date -u +%FT%TZ)"
    code=0
    sudo bash -s -- "$cgroup" "$case_user" "$source_root" "$work" "$rounds" <<'NATIVE' || code=$?
set -euo pipefail
printf 985661440 >"$1/memory.max"
printf 0 >"$1/memory.swap.max"
printf '%s\n' "$$" >"$1/cgroup.procs"
exec unshare --net bash -c '
    set -euo pipefail
    ip link set lo up
    exec /usr/sbin/runuser -u "$2" -- env TMPDIR="$4/tmp" bash \
        "$3/packaging/openresty/test/verify-native.sh" "$3" "$4" --inside "$5" "$1"
' bash "$@"
NATIVE
    printf 'END native %s exit=%s %s\n' "$rounds" "$code" "$(date -u +%FT%TZ)"
    if [ "$code" -ne 0 ]; then result=1; fi
    for metric in memory.peak memory.events memory.swap.current; do
        printf '%s ' "$metric"
        cat "$cgroup/$metric"
    done
    cleanup_native_cgroup
    cgroup=
done
exit "$result"
