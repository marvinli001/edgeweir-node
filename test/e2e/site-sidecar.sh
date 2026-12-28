#!/usr/bin/env bash
# Run on a disposable Linux test host as root with a delegated cgroup root.
# Arguments: candidate image and the static test/e2e/site-sidecar executable.
set -euo pipefail
image=${1:?image}
fixture=${2:?fixture}
parent=${SIDECAR_TEST_ROOT:?empty delegated cgroup}
[[ $parent == /sys/fs/cgroup/* && $(id -u) == 0 ]]
root=$(mktemp -d)
name=site-test-$$
origin=
observer=
cleanup(){
 if [[ -n $observer ]]; then kill "$observer" 2>/dev/null || true; wait "$observer" || true; fi
 if [[ $1 != 0 ]];then docker logs "$name" 2>&1 |tail -40 || true; fi
 if [[ -n $origin ]];then kill "$origin" || true; wait "$origin" || true; fi
 docker rm -fv "$name" >/dev/null || true
 umount "$root/keys" || true
 rm -rf "$root"
}
trap 'cleanup $?' EXIT
a=00000000-0000-4000-8000-000000000001
b=00000000-0000-4000-8000-000000000002
echo '+cpu +memory +pids' >"$parent/cgroup.subtree_control"
mkdir -m 0700 "$root/state" "$root/keys" "$root/origin"
echo -n plain >"$root/origin/index.html"
head -c32 /dev/urandom >"$root/state/sentinel"
"$fixture" "$root/state"
mount -t tmpfs -o mode=0711,size=1m,nodev,nosuid,noexec tmpfs "$root/keys"
for id in "$a" "$b"; do
 mkdir -m 0500 "$root/keys/$id"
 head -c32 /dev/urandom >"$root/keys/$id/sample"
 chmod 0400 "$root/keys/$id/sample"
 chown -R 10002:10002 "$root/keys/$id"
done
launch(){
docker run -d --name "$name" --network none --cgroupns host --user 0:0 --cpus 1.5 --memory 512m \
 --tmpfs /var/lib/edgeweir-node-sidecar:exec,size=128m,mode=0755 --tmpfs /run/edgeweir-node-ext:mode=0755 \
 -v "$root/state:/var/lib/edgeweir-node" -v "$root/keys:/run/edgeweir-bindings:ro" "$@" \
 "$image" --nginx-user edgeweir --sidecar-mode per-site --sidecar-cgroup-root "$parent" \
 --sidecar-user edgeweir-sidecar --sidecar-read-only site-test=/run/edgeweir-bindings \
 --image-workers 0 --markdown-workers 0 --kernel-bans off --geoip-ipinfo off --modsecurity-module off --worker-processes 1
}
launch
for _ in {1..40}; do
 if docker logs "$name" 2>&1 |grep 'needs delegated cgroup' >/dev/null; then break; fi
 sleep .25
done
docker logs "$name" 2>&1 |grep 'needs delegated cgroup' || exit 1
docker stop -t 12 "$name" >/dev/null
docker rm -v "$name"
echo 'PASS no delegated subtree, launch denied'
launch -v "$parent:$parent:rw"
pid=$(docker inspect -f '{{.State.Pid}}' "$name")
nsenter -t "$pid" -n python3 -u -m http.server 28081 --bind 127.0.0.1 --directory "$root/origin" >"$root/origin.log" 2>&1 &
origin=$!
request(){ nsenter -t "$pid" -n curl --noproxy '*' --max-time 3 -fsS -H "Host: $1.test" "http://127.0.0.1:28080/$2"; }
ready(){
 for _ in {1..100}; do
  if [[ $(request a '' 2>/dev/null) == "$a" && $(request b '' 2>/dev/null) == "$b" ]]; then return; fi
  sleep 0.2
 done
 return 1
}
ready
[[ $(request a probe) == "$a" && $(request b probe) == "$b" && $(request cdn '') == plain ]]
echo 'PASS own data/key, denied peer data/key, node credentials, proc, host, control socket and IPv4/IPv6'
group(){ printf '%s/.ewx-%.32s' "$parent" "$(printf 'site-test|%s' "$1"|sha256sum)"; }
ga=$(group "$a")
gb=$(group "$b")
pa=$(cat "$ga/cgroup.procs")
pb=$(cat "$gb/cgroup.procs")
[[ $pa && $pb && $pa != "$pb" ]]
for p in "$pa" "$pb"; do
 grep -E '^(Uid|Gid|CapEff|CapBnd|NoNewPrivs|Seccomp):' "/proc/$p/status"
done
for g in "$ga" "$gb"; do
 grep -H . "$g"/{cpu.max,memory.max,memory.swap.max,pids.max}
done
# Probe both unaffected sites continuously through saturation, OOM, crash
# and a live limit change. Capture the changed cgroup before it vanishes.
nsenter -t "$pid" -n python3 -u - "$root" "$b" <<'PROBE' &
import http.client, pathlib, sys, time
root = pathlib.Path(sys.argv[1])
start = time.monotonic()
samples = {"b": [], "cdn": []}
while len(samples["b"]) < 150 or not (root / "done").exists():
    assert time.monotonic() - start < 75
    for host, body in [("b", sys.argv[2]), ("cdn", "plain")]:
        t = time.monotonic()
        c = http.client.HTTPConnection("127.0.0.1", 28080, timeout=3)
        c.request("GET", "/", headers={"Host": host + ".test"})
        r = c.getresponse()
        assert r.status == 200 and r.read().decode() == body, (host, r.status)
        c.close()
        samples[host].append((time.monotonic() - t) * 1000)
    (root / "observing").touch()
    time.sleep(.04)
for host, times in samples.items():
    print(f"{host}: requests={len(times)} errors=0 p95_ms={sorted(times)[int(.95*len(times))]:.3f}")
PROBE
observer=$!
until [[ -f "$root/observing" ]]; do kill -0 "$observer"; sleep .05; done
for _ in {1..24}; do (request a busy >/dev/null 2>&1 || true)& done
sleep 1.5
grep -E 'nr_throttled|throttled_usec' "$ga/cpu.stat"
grep -Eq '^nr_throttled [1-9]' "$ga/cpu.stat"
before=$(awk '$1=="oom_kill"{print $2}' "$parent/memory.events")
request a memory >/dev/null 2>&1 || true
ready
after=$(awk '$1=="oom_kill"{print $2}' "$parent/memory.events")
((after>before))
[[ $(cat "$ga/cgroup.procs") != "$pa" ]]
echo "PASS site A OOM count $before -> $after"
echo 1 >"$ga/cgroup.kill"
ready
pa=$(cat "$ga/cgroup.procs")
echo '10000 100000' >"$ga/cpu.max"
for _ in {1..40}; do
 if [[ ! -e /proc/$pa/status ]]; then break; fi
 sleep 0.1
done
[[ ! -e /proc/$pa/status ]]
ready
[[ $(cat "$ga/cpu.max") == '25000 100000' && $(cat "$gb/cgroup.procs") == "$pb" ]]
touch "$root/done"
wait "$observer"
observer=
echo "PASS site A crash and limit revocation, site B PID $pb stable"
grep -c '"GET / HTTP/1' "$root/origin.log"
