#!/usr/bin/env bash
# Run on InstaBox as root. The private daemon leaves shared Docker storage alone.
set -euo pipefail

if [ "$#" -ne 2 ] || [ "$(id -u)" -ne 0 ]; then
    printf 'Usage: sudo -n bash %s SOURCE_ROOT NEW_WORK_DIR\n' "$0" >&2
    exit 2
fi
source_root=$(realpath "$1")
work=$(realpath -m "$2")
case "$work" in
    /var/tmp/edgeweir-native-packages-*) ;;
    *) printf 'Use a new /var/tmp/edgeweir-native-packages-* directory.\n' >&2; exit 2 ;;
esac
if [ -e "$work" ]; then
    printf 'Work directory already exists; preserve earlier build evidence.\n' >&2
    exit 2
fi
exec 9</data/locks/heavy.lock
flock 9
available=$(df -B1 --output=avail /var/tmp | tail -1)
printf 'private build filesystem available_bytes=%s\n' "$available"
mkdir -p "$work/client" "$work/packages"
printf '{}\n' > "$work/daemon.json"
builder="edgeweir-native-$$"
socket="unix://$work/docker.sock"
daemon_pid=
build_exit=1

private_docker() {
    docker --config "$work/client" --host "$socket" "$@"
}

cleanup_native_packages() {
    result=$?
    trap - EXIT
    set +e
    if [ -n "$daemon_pid" ]; then
        private_docker buildx rm "$builder" >> "$work/cleanup.log" 2>&1
        kill -TERM "$daemon_pid" 2>/dev/null
        wait "$daemon_pid"
    fi
    if mountpoint -q "$work/run/netns/default"; then
        umount "$work/run/netns/default" >> "$work/cleanup.log" 2>&1
    fi
    # All images, volumes and build cache belong to this private daemon.
    for directory in docker run client; do
        if [ -d "$work/$directory" ]; then
            rm -r "$work/$directory" >> "$work/cleanup.log" 2>&1
        fi
    done
    printf 'build_exit=%s runner_exit=%s\n' "$build_exit" "$result" > "$work/result.txt"
    exit "$result"
}
trap cleanup_native_packages EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

dockerd --config-file "$work/daemon.json" \
    --host "$socket" --data-root "$work/docker" --exec-root "$work/run" \
    --pidfile "$work/dockerd.pid" --storage-driver overlay2 \
    --bridge none --iptables=false --ip6tables=false --ip-forward=false --userland-proxy=false \
    > "$work/dockerd.log" 2>&1 &
daemon_pid=$!
ready=0
for attempt in $(seq 1 120); do
    if private_docker info > "$work/docker-info.txt" 2>&1; then
        ready=1
        break
    fi
    if ! kill -0 "$daemon_pid" 2>/dev/null; then
        cat "$work/dockerd.log" >&2
        exit 1
    fi
    sleep 0.25
done
if [ "$ready" -ne 1 ]; then
    printf 'Private Docker daemon did not become ready within 30 seconds.\n' >&2
    exit 1
fi
private_docker buildx create --name "$builder" --driver docker-container \
    --driver-opt network=host,memory=2g,cpu-period=100000,cpu-quota=200000 \
    "$socket" > "$work/builder.txt"
set +e
private_docker buildx build --builder "$builder" --platform linux/amd64 \
    --network host --progress plain --target packages \
    --build-arg OPENRESTY_JOBS=2 \
    --file "$source_root/packaging/openresty/Dockerfile" \
    --output "type=local,dest=$work/packages" "$source_root" \
    > "$work/build.log" 2>&1
build_exit=$?
set -e
printf 'native packages build exit=%s\n' "$build_exit"
tail -80 "$work/build.log"
exit "$build_exit"
