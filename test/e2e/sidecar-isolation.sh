#!/usr/bin/env bash
# Run as root under systemd-run -p Delegate=yes -p DelegateSubgroup=agent.
set -euo pipefail
node=${NODE_BIN:-$(pwd)/bin/edgeweir-node}
group=$(cut -d: -f3 /proc/self/cgroup)
[[ $group = /*/agent && $(id -u) = 0 ]]
base=/sys/fs/cgroup/${group%/agent}
scope=$base/ewx-test-$$
dir=$(mktemp -d)
keys=$(mktemp -d /dev/shm/ewx-test.XXXXXXXX)
trap 'rm -rf "$dir" "$keys"; rmdir "$scope"' EXIT
echo '+memory +cpu +pids' > "$base/cgroup.subtree_control"
mkdir "$scope"
echo 67108864 > "$scope/memory.max"
echo 0 > "$scope/memory.swap.max"
echo 16 > "$scope/pids.max"
echo '25000 100000' > "$scope/cpu.max"

chmod 0711 "$dir"
mkdir -m 0700 "$dir/identity"
head -c32 /dev/urandom > "$dir/identity/node.key"
chmod 0600 "$dir/identity/node.key"
head -c32 /dev/urandom > "$keys/key"
chmod 0400 "$keys/key"
chown -R 61197:61197 "$keys"
chmod 0500 "$keys"
cat > "$dir/check.py" <<'PY'
import errno, os, pathlib, sys, threading
root, keys = map(pathlib.Path, sys.argv[1:])
status = dict(line.split(':', 1) for line in pathlib.Path('/proc/self/status').read_text().splitlines())
assert os.getuid() == os.getgid() == 61197
assert os.getgroups() == [61197]
for k in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'):
    assert not int(status[k],16)
assert int(status['NoNewPrivs']) == 1 and int(status['Seccomp']) == 2
assert 'AGENT_SENTINEL' not in os.environ and 'EDGEWEIR_SIDECAR_EXEC_SPEC' not in os.environ
try:
    (root / 'identity/node.key').read_bytes()
    raise AssertionError('node key is readable')
except PermissionError:
    pass
assert len((keys / 'key').read_bytes()) == 32
cgroup = pathlib.Path('/sys/fs/cgroup'+pathlib.Path('/proc/self/cgroup').read_text().strip().split(':')[-1])
for k,v in [('cpu.max','25000 100000'),('memory.max','67108864'),('memory.swap.max','0'),('pids.max','16')]:
    assert (cgroup/k).read_text().strip() == v
for f in (os.fork, os.setsid):
    try:
        if f() == 0: os._exit(1)
        raise AssertionError('process creation or session change allowed')
    except PermissionError as err:
        assert err.errno == errno.EPERM
thread = threading.Thread(target=lambda: None)
thread.start()
thread.join()
print('PASS uid=61197 caps=0 nnp=1 seccomp=2 fork/setsid=EPERM thread=ok node.key=denied tmpfs=readable env=clean cpu=25% memory=64MiB swap=0 pids=16')
PY
export AGENT_SENTINEL=must-not-reach-child
spec=$(printf '{"binary":"/usr/bin/python3","args":["%s/check.py","%s","%s"],"dir":"%s","uid":61197,"gid":61197,"identity_dir":"%s/identity","cgroup":"%s"}' "$dir" "$dir" "$keys" "$dir" "$dir" "$scope")
EDGEWEIR_SIDECAR_EXEC_SPEC=$spec "$node" sidecar-exec
test ! -s "$scope/cgroup.procs" && grep -qx 'populated 0' "$scope/cgroup.events"
chmod 0711 "$dir/identity"
if EDGEWEIR_SIDECAR_EXEC_SPEC=$spec "$node" sidecar-exec 2>"$dir/denied"; then exit 1; fi
grep -F 'cannot verify node state isolation' "$dir/denied"
echo "PASS unsafe state directory rejected"
