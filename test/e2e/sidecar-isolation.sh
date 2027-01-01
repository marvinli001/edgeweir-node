#!/usr/bin/env bash
# Run as root under systemd-run -p Delegate=yes -p DelegateSubgroup=agent -p PrivateMounts=yes.
set -euo pipefail
node=${NODE_BIN:-$(pwd)/bin/edgeweir-node}
group=$(cut -d: -f3 /proc/self/cgroup)
[[ $group = /*/agent && $(id -u) = 0 ]]
base=/sys/fs/cgroup/${group%/agent}
scope=$base/ewx-test-$$
dir=$(mktemp -d)
keys=$(mktemp -d /dev/shm/ewx-test.XXXXXXXX)
trap 'umount "$keys" || :; umount "$dir/state" || :; rm -rf "$dir" "$keys"; rmdir "$scope"' EXIT
echo '+memory +cpu +pids' > "$base/cgroup.subtree_control"
mkdir "$scope"
echo 67108864 > "$scope/memory.max"
echo 0 > "$scope/memory.swap.max"
echo 16 > "$scope/pids.max"
echo '25000 100000' > "$scope/cpu.max"

chmod 0711 "$dir"
mkdir "$dir/state" "$dir/data" "$dir/sockets"
mount -t tmpfs -o size=1m,nr_inodes=128,uid=61197,mode=0700,nodev,nosuid,noexec tmpfs "$dir/state"
mount -t tmpfs -o size=1m,nodev,nosuid,noexec tmpfs "$keys"
mkdir -m 0700 "$dir/identity"
head -c32 /dev/urandom > "$dir/identity/node.key"
chmod 0600 "$dir/identity/node.key"
head -c32 /dev/urandom > "$keys/key"
chmod 0400 "$keys/key"
chown -R 61197:61197 "$keys"
chmod 0500 "$keys"
cat > "$dir/data/check.py" <<'PY'
import errno, os, pathlib, socket, sys, threading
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
pathlib.Path("state").write_bytes(b"state")
for f in (lambda: pathlib.Path('/etc/passwd').read_bytes(), lambda: (keys/'key').write_bytes(b''),
          lambda: pathlib.Path('/tmp/forbidden').open('xb'), lambda: socket.socket(socket.AF_INET)):
    try:
        f()
        raise AssertionError('unexpected network or filesystem access')
    except OSError as err:
        assert err.errno in (errno.EACCES, errno.EPERM, errno.EROFS)
print('PASS state writable, projection read-only, other files and IP sockets denied')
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
spec=$(printf '{"binary":"/usr/bin/python3","args":["%s/data/check.py","%s","%s"],"dir":"%s/state","uid":61197,"gid":61197,"identity_dir":"%s/identity","cgroup":"%s","data_dir":"%s/data","socket_dir":"%s/sockets","read_only_dir":"%s"}' "$dir" "$dir" "$keys" "$dir" "$dir" "$scope" "$dir" "$dir" "$keys")
if EDGEWEIR_SIDECAR_EXEC_SPEC=$spec "$node" sidecar-exec 2>"$dir/denied"; then exit 1; fi
grep -F 'private read-only tmpfs' "$dir/denied"
mount -o remount,ro,nodev,nosuid,noexec "$keys"
EDGEWEIR_SIDECAR_EXEC_SPEC=$spec "$node" sidecar-exec
test ! -s "$scope/cgroup.procs" && grep -qx 'populated 0' "$scope/cgroup.events"
chmod 0711 "$dir/identity"
if EDGEWEIR_SIDECAR_EXEC_SPEC=$spec "$node" sidecar-exec 2>"$dir/denied"; then exit 1; fi
grep -F 'cannot verify node state isolation' "$dir/denied"
echo "PASS unsafe state directory rejected"
