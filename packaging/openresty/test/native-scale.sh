#!/usr/bin/env bash
# The caller queues each case separately, so another heavy workload can run first.
# P1_EXPECT_MASTER_TRIM=1 validates a separately built trim module.
set -euo pipefail
source_root=${1:?usage: native-scale.sh SOURCE_ROOT WORK_DIR [CASE ROUNDS OPTIONS...]}
work=${2:?usage: native-scale.sh SOURCE_ROOT WORK_DIR [CASE ROUNDS OPTIONS...]}
testdir="$source_root/packaging/openresty/test"
if [ "${3:-}" = --prepare ]; then
    prefix=${4:?native prefix required}
    crs=${5:?CRS source directory required}
    unicode_map=${6:?unicode.mapping required}
    if [ "${P1_SCALE_LOCKED:-}" != 1 ]; then
        exec flock /data/locks/heavy.lock env P1_SCALE_LOCKED=1 bash "$0" "$@"
    fi
    test ! -e "$work/artifact"
    mkdir -p "$work/artifact/lib" "$work/tmp"
    cp -a "$prefix/nginx/sbin/nginx" "$prefix/modules/ngx_http_modsecurity_module.so" "$work/artifact/"
    cp -a "$prefix/lib/"libmodsecurity.so* "$prefix/luajit/lib/"libluajit*.so* "$work/artifact/lib/"
    cp -a "$crs" "$work/crs"
    cp "$work/crs/crs-setup.conf.example" "$work/crs/crs-setup.conf"
    cp "$unicode_map" "$work/unicode.mapping"
    sha256sum "$work/artifact/nginx" "$work/artifact/ngx_http_modsecurity_module.so" \
        "$work/artifact/lib/libmodsecurity.so.3.0.19" >"$work/artifact.sha256"
    LD_LIBRARY_PATH="$work/artifact/lib" "$work/artifact/nginx" -V >"$work/nginx-V.txt" 2>&1
    exit
fi
if [ "$#" -eq 2 ]; then
    result=0
    for repeat in 1 2 3; do
        for rounds in 42 240; do
            bash "$0" "$source_root" "$work" "baseline-$rounds-$repeat" "$rounds" || {
                python3 "$testdir/native-scale.py" --work "$work" --summarize
                exit 1
            }
        done
    done
    for variant in sites-6 sites-24 servers-12 servers-48 listeners-2 locations-1 locations-8 body-tiers-2 body-tiers-4 body-131072 body-16777216; do
        case "$variant" in
            sites-*) option=--sites ;;
            servers-*) option=--servers ;;
            listeners-*) option=--listeners ;;
            locations-*) option=--locations ;;
            body-tiers-*) option=--body-tiers ;;
            body-*) option=--body-limit ;;
        esac
        bash "$0" "$source_root" "$work" "$variant" 42 "$option" "${variant##*-}" || {
            python3 "$testdir/native-scale.py" --work "$work" --summarize
            exit 1
        }
    done
    python3 "$testdir/native-scale.py" --work "$work" --summarize
    exit "$result"
fi
case_name=$3
rounds=$4
shift 4
if [ "${P1_SCALE_LOCKED:-}" != 1 ]; then
    exec flock /data/locks/heavy.lock env P1_SCALE_LOCKED=1 \
        bash "$0" "$source_root" "$work" "$case_name" "$rounds" "$@"
fi
if [ "${P1_EXPECT_MASTER_TRIM:-0}" = 1 ]; then
    set -- --expect-master-trim "$@"
fi
test -x "$work/artifact/nginx"
test ! -e "$work/$case_name"
if [ -n "$(docker ps -q)" ]; then
    printf 'SKIP %s exit=75 active containers\n' "$case_name"
    exit 75
fi
mkdir -p "$work/tmp"
gcc -shared -fPIC -O2 -Wall -Wextra -Werror \
    "$testdir/native-scale-probe.c" -ldl -o "$work/probe.so"
cgroup="/sys/fs/cgroup/edgeweir-p1-scale-$$"
sudo mkdir "$cgroup"
cleanup_scale() {
    sudo bash -c 'if grep -q "populated 1" "$1/cgroup.events"; then
        printf 1 >"$1/cgroup.kill"
    fi' bash "$cgroup"
    sudo rmdir "$cgroup"
}
trap cleanup_scale EXIT
code=0
printf 'START %s rounds=%s %s\n' "$case_name" "$rounds" "$(date -u +%FT%TZ)"
sudo bash -s -- "$cgroup" "$(id -un)" "$testdir" "$work" "$case_name" "$rounds" "$@" <<'SCALE' || code=$?
set -euo pipefail
printf 985661440 >"$1/memory.max"
printf 0 >"$1/memory.swap.max"
printf '200000 100000' >"$1/cpu.max"
printf '%s\n' "$$" >"$1/cgroup.procs"
exec unshare --net bash -c '
    set -euo pipefail
    ip link set lo up
    cg=$1 test_user=$2 testdir=$3 work=$4 case_name=$5 rounds=$6
    shift 6
    exec /usr/sbin/runuser -u "$test_user" -- env TMPDIR="$work/tmp" \
        python3 "$testdir/native-scale.py" --work "$work/$case_name" \
        --artifact "$work/artifact" --probe "$work/probe.so" --cgroup "$cg" \
        --crs-dir "$work/crs" --unicode-map "$work/unicode.mapping" \
        --reloads "$rounds" "$@"
' bash "$@"
SCALE
printf 'END %s exit=%s %s\n' "$case_name" "$code" "$(date -u +%FT%TZ)"
for metric in memory.peak memory.events memory.swap.current; do
    printf '%s ' "$metric"
    cat "$cgroup/$metric"
done
exit "$code"
