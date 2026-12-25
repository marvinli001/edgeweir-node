#!/usr/bin/env python3
"""Bounded real supervisor + agent + native OpenResty admission test on InstaBox.

Build as the normal InstaBox user, then run as root. Both commands acquire locks.
  python3 test/lowmem/real_node.py --build
  sudo -n python3 test/lowmem/real_node.py
  sudo -n python3 test/lowmem/real_node.py --soak-smoke-seconds 30
  sudo -n python3 test/lowmem/real_node.py --soak-hours 12

Formal soak requires matching successful quick and schedule-smoke receipts.
It holds heavy.lock for its entire run. Coordinate the shared queue before use.

The 940 MiB parent cgroup contains the node, fake console, synthetic origin, DNS
and a sibling anonymous-memory pressure process. The agent is moved into its own
nested child. This controlled envelope does not emulate a whole 940 MiB host.
The observer remains outside. Host MemAvailable, THP and swap are never modified.
Only synthetic endpoints are contacted. No production, Docker or source changes.
"""

import argparse
from collections import deque
import ctypes
import fcntl
import hashlib
import http.client
import http.server
import json
import mmap
import math
import os
from pathlib import Path
import shutil
import signal
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
import traceback
import uuid
import zlib


MIB = 1 << 20
DEFAULT_WORK = "/var/tmp/edgeweir-node-lowmem-20261225-real"
DEFAULT_PACKAGE_ROOT = DEFAULT_WORK + "/native-alma-1/root"
DEFAULT_NATIVE = DEFAULT_PACKAGE_ROOT + "/usr/lib/edgeweir-openresty"
DEFAULT_CRS = DEFAULT_PACKAGE_ROOT + "/usr/share/edgeweir-openresty/crs"
DEFAULT_NATIVE_RECEIPT = DEFAULT_WORK + "/native-alma-1/source-receipt.json"
BUILD_TAGS = "nodynamic,wasm2go"
RECEIPT_SCHEMA = 2
LOCK_WAIT_SECONDS = 900


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_manifest(repo):
    paths = [repo / name for name in
             ("go.mod", "go.sum", "Makefile", ".goreleaser.yaml", "Dockerfile")]
    for name in ("cmd", "internal", "lua", "test/e2e/fakeconsole",
                 "examples/extensions/informational-links"):
        paths.extend(path for path in (repo / name).rglob("*") if path.is_file() and
                     path.suffix in (".go", ".lua", ".tmpl", ".html", ".json", ".conf"))
    return {str(path.relative_to(repo)): digest(path) for path in sorted(paths)}


def manifest_digest(files):
    value = hashlib.sha256()
    for name, sha256 in sorted(files.items()):
        value.update(name.encode() + b"\0" + sha256.encode() + b"\0")
    return value.hexdigest()


def source_digest(repo):
    return manifest_digest(source_manifest(repo))


def write_json(path, value):
    temporary = path.with_name(path.name + ".tmp-" + uuid.uuid4().hex[:8])
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


def test_inputs(args):
    native = {}
    for directory in (args.native / "lib", args.native / "luajit/lib"):
        for path in sorted(directory.glob("*.so*")):
            if path.is_file():
                native[str(path.relative_to(args.native))] = digest(path)
    crs = {str(path.relative_to(args.crs)): digest(path) for path in sorted(args.crs.rglob("*"))
           if path.is_file() and (path.suffix in (".conf", ".data") or
                                 path.name == "crs-setup.conf.example")}
    provenance = json.loads(args.native_receipt.read_text())
    assert Path(provenance["native"]).resolve() == args.native.resolve(), "package native prefix mismatch"
    assert Path(provenance["crs"]).resolve() == args.crs.resolve(), "package CRS prefix mismatch"
    package_files = {}
    for package in provenance["packages"]:
        actual = digest(Path(package["file"]))
        assert actual == package["sha256"], "native package archive changed"
        package_files[Path(package["file"]).name] = actual
    extracted_files = {name: digest(Path(provenance["root"]) / name)
                       for name in provenance["extracted_files"]}
    assert extracted_files == provenance["extracted_files"], "extracted package files changed"
    return dict(
        schema=RECEIPT_SCHEMA,
        source=source_digest(args.repo),
        fixture=digest(Path(__file__).resolve()),
        agent=digest(args.work / "bin/edgeweir-node"),
        fakeconsole=digest(args.work / "bin/fakeconsole"),
        nginx=digest(args.native / "nginx/sbin/nginx"),
        modsecurity_module=digest(args.native / "modules/ngx_http_modsecurity_module.so"),
        native_libraries=manifest_digest(native),
        native_library_files=native,
        crs=manifest_digest(crs),
        crs_files=crs,
        native_package_receipt=digest(args.native_receipt),
        native_packages=package_files,
        extracted_package_files=manifest_digest(extracted_files),
    )


def emit(kind, **values):
    print(json.dumps(dict(kind=kind, at=time.time(), **values), sort_keys=True), flush=True)


def command(*args, timeout=30, **kwargs):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT,
                                   timeout=timeout, **kwargs).strip()


def wait_for(fn, timeout=90, name="condition"):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(0.25)
    raise TimeoutError(name)


def pairs(path):
    return {k: int(v) for k, v in (line.split() for line in path.read_text().splitlines())}


def request(host, port, path, method="GET", headers=None, expected=200):
    conn = http.client.HTTPConnection(host, port, timeout=2)
    try:
        conn.request(method, path, headers=headers or {})
        res = conn.getresponse()
        body = res.read()
        if res.status != expected:
            raise RuntimeError(f"HTTP {res.status} on synthetic test endpoint")
        return body.decode()
    finally:
        conn.close()


def unix_json(path, target):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(1)
        sock.connect(str(path))
        conn = http.client.HTTPConnection("localhost", timeout=1)
        conn.sock = sock
        conn.request("GET", target)
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"diagnostics HTTP {response.status}")
        return json.loads(response.read())


def pressure(target):
    chunks = []
    try:
        while True:
            count = int(Path(target).read_text()) // (4 * MIB)
            while len(chunks) < count:
                chunk = mmap.mmap(-1, 4 * MIB, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS)
                for offset in range(0, 4 * MIB, 4096):
                    chunk[offset] = 1
                chunks.append(chunk)
            while len(chunks) > count:
                chunks.pop().close()
            time.sleep(0.1)
    finally:
        for chunk in chunks:
            chunk.close()


def dns(console_ip, node_ip):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 53))
        while True:
            data, peer = sock.recvfrom(4096)
            pos, labels = 12, []
            while data[pos]:
                size = data[pos]
                labels.append(data[pos + 1:pos + size + 1].decode())
                pos += size + 1
            pos += 1
            qtype = struct.unpack("!H", data[pos:pos + 2])[0]
            host = ".".join(labels)
            address = node_ip if host == "node" else console_ip
            question = data[12:pos + 4]
            answer = b""
            if qtype == 1:
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 1, 4) + socket.inet_aton(address)
            reply = data[:2] + struct.pack("!HHHHH", 0x8180, 1, int(bool(answer)), 0, 0)
            sock.sendto(reply + question + answer, peer)


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"synthetic low-memory origin\n"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def cgroup_data(path):
    out = {}
    for name in ("memory.current", "memory.peak", "memory.max", "memory.swap.current",
                 "memory.swap.max", "cpu.max", "memory.pressure"):
        file = path / name
        if file.exists():
            raw = file.read_text().strip()
            out[name] = int(raw) if raw.isdecimal() else raw
    out["events"] = pairs(path / "memory.events")
    stat = pairs(path / "memory.stat")
    out["stat"] = {k: stat.get(k, 0) for k in
                   ("anon", "file", "shmem", "inactive_file", "file_dirty", "file_writeback",
                    "kernel", "pagetables", "slab")}
    return out


class Test:
    def __init__(self, args):
        self.args = args
        self.artifacts = args.work.resolve()
        mode = "soak" if args.soak_hours else "soak-smoke" if args.soak_smoke_seconds else "quick"
        self.work = self.artifacts / "runs" / (mode + "-" + uuid.uuid4().hex[:8])
        self.tag = "ew-real-" + uuid.uuid4().hex[:8]
        self.cg = Path("/sys/fs/cgroup") / self.tag
        self.groups = {}
        self.namespaces, self.processes, self.logs = [], [], []
        self.stop = threading.Event()
        self.monitor_error = None
        self.phase = "setup"
        self.statuses, self.beats = deque(maxlen=4096), deque(maxlen=4096)
        self.business_errors = []
        self.heartbeat_count, self.max_heartbeat_gap = 0, 0
        self.business_interval, self.last_business = 1, 0
        self.sample_interval = 5 if args.soak_hours else 1
        self.hup_count, self.log_offset = 0, 0
        self.observed = set()
        self.business = False
        self.console_ip, self.node_ip = "192.0.2.1", "192.0.2.2"
        self.diag = self.work / "s/diag.sock"
        self.control = self.work / "s/control.sock"
        self.record = None
        self.lock = None

    def spawn(self, role, group, namespace, args, env=None):
        log = open(self.work / (role + ".log"), "w")
        self.logs.append(log)
        cmd = [sys.executable, str(Path(__file__).resolve()), "--exec", str(group),
               "--netns", namespace, *map(str, args)]
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT, env=env,
                                start_new_session=True)
        self.processes.append((role, proc))
        return proc

    def setup(self):
        self.work.mkdir(parents=True, exist_ok=True)
        os.chmod(self.work, 0o700)
        # Finite lock acquisition also bounds contention with the other sessions.
        self.lock = open("/data/locks/heavy.lock", "r")
        def lock_timeout(*_):
            raise BlockingIOError(f"heavy.lock was busy for {LOCK_WAIT_SECONDS} seconds")
        previous_alarm = signal.signal(signal.SIGALRM, lock_timeout)
        signal.setitimer(signal.ITIMER_REAL, LOCK_WAIT_SECONDS)
        try:
            fcntl.flock(self.lock, fcntl.LOCK_EX)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous_alarm)
        if command("docker", "ps", "-q"):
            raise BlockingIOError("another container is running")
        assert test_inputs(self.args) == self.args.inputs, "inputs changed while waiting for heavy.lock"
        self.cg.mkdir()
        (self.cg / "memory.max").write_text(str(940 * MIB))
        (self.cg / "memory.swap.max").write_text("0")
        (self.cg / "cpu.max").write_text("200000 100000")
        (self.cg / "cgroup.subtree_control").write_text("+cpu +memory")
        for name in ("fixture", "pressure", "service"):
            path = self.cg / name
            path.mkdir()
            self.groups[name] = path
        (self.groups["service"] / "cgroup.subtree_control").write_text("+cpu +memory")
        for name in ("supervisor", "agent"):
            path = self.groups["service"] / name
            path.mkdir()
            self.groups[name] = path
        for suffix in ("console", "node"):
            name = self.tag + "-" + suffix
            command("ip", "netns", "add", name)
            self.namespaces.append(name)
            command("ip", "-n", name, "link", "set", "lo", "up")
        console_ns, node_ns = self.namespaces
        left, right = "l" + self.tag[-8:], "r" + self.tag[-8:]
        command("ip", "link", "add", left, "type", "veth", "peer", "name", right)
        command("ip", "link", "set", left, "netns", console_ns)
        command("ip", "link", "set", right, "netns", node_ns)
        for ns, link, address in ((console_ns, left, self.console_ip), (node_ns, right, self.node_ip)):
            command("ip", "-n", ns, "addr", "add", address + "/30", "dev", link)
            command("ip", "-n", ns, "link", "set", link, "up")
        # Enter only our node namespace. Restore it before removing namespaces.
        self.original_net = os.open("/proc/self/ns/net", os.O_RDONLY)
        with open("/run/netns/" + node_ns, "rb") as file:
            if ctypes.CDLL(None, use_errno=True).setns(file.fileno(), 0x40000000) != 0:
                raise OSError(ctypes.get_errno(), "setns")
        self.record = open(self.work / "samples.jsonl", "w")
        env = dict(os.environ)
        env["LD_LIBRARY_PATH"] = str(self.args.native / "lib") + ":" + str(self.args.native / "luajit/lib")
        env["LUA_PATH"] = str(self.args.native / "lualib/?.lua") + ";" + str(
            self.args.native / "lualib/?/init.lua") + ";;"
        env["LUA_CPATH"] = str(self.args.native / "lualib/?.so") + ";;"
        emit("boundary", budget_bytes=940 * MIB, cpu_count=2, swap_max=0,
             includes=["supervisor", "agent", "OpenResty", "fakeconsole", "DNS", "origin", "pressure"],
             excludes=["observer", "host kernel outside cgroup", "unrelated host processes"],
             host_memavailable_unchanged=True, real_940_mib_host=False,
             host_swap_available=len(Path("/proc/swaps").read_text().splitlines()) > 1,
             swap_enabled_case="not tested; this fixture enforces memory.swap.max=0",
             source_revision=self.args.source_revision,
             inputs=self.args.inputs, native_scope="extracted_release_debs_functional",
             native_package_receipt=str(self.args.native_receipt),
             fixture_lua_path=env["LUA_PATH"], fixture_lua_cpath=env["LUA_CPATH"],
             host_glibc=os.confstr("CS_GNU_LIBC_VERSION"),
             worker_user="root in private test namespaces only",
             kernel=os.uname().release,
             nginx=command(str(self.args.native / "nginx/sbin/nginx"), "-V", env=env))
        crs = self.work / "crs"
        crs.mkdir(exist_ok=True)
        if not (crs / "rules").exists():
            (crs / "rules").symlink_to(self.args.crs / "rules", target_is_directory=True)
        shutil.copyfile(self.args.crs / "crs-setup.conf", crs / "crs-setup.conf")
        (self.work / "s").mkdir(exist_ok=True)
        target = self.work / "pressure.target"
        target.write_text("0")
        own = str(Path(__file__).resolve())
        self.spawn("dns", self.groups["fixture"], node_ns,
                   [sys.executable, own, "--dns", self.console_ip, self.node_ip])
        self.spawn("origin", self.groups["fixture"], console_ns,
                   [sys.executable, own, "--origin"])
        console_root = self.work / "console-root"
        (console_root / "bin").mkdir(parents=True, exist_ok=True)
        (console_root / "shared").mkdir(exist_ok=True)
        shutil.copyfile(self.artifacts / "bin/fakeconsole", console_root / "bin/fakeconsole")
        os.chmod(console_root / "bin/fakeconsole", 0o755)
        example = console_root / "examples/extensions/informational-links"
        shutil.copytree(self.args.repo / "examples/extensions/informational-links",
                        example, dirs_exist_ok=True)
        ca_path = console_root / "shared/origin-ca.pem"
        self.spawn("console", self.groups["fixture"], console_ns,
                   ["chroot", str(console_root), "/bin/fakeconsole", "--origin", self.console_ip,
                    "--origin-allowed-cidrs", "192.0.2.0/30",
                    "--origin-ca-out", "/shared/origin-ca.pem"])
        self.spawn("pressure", self.groups["pressure"], node_ns,
                   [sys.executable, own, "--pressure", str(target)])
        self.target = target
        self.helper = lambda path, method="GET": request(self.console_ip, 8081, path, method)
        def console_ready():
            for role, child in self.processes:
                if child.poll() is not None:
                    raise RuntimeError(f"{role} exited before fakeconsole became ready")
            return self.safe(lambda: self.helper("/pin"))
        wait_for(console_ready, name="fakeconsole ready")
        node = self.artifacts / "bin/edgeweir-node"
        args = [str(node), "supervise", "--manage-nginx", "--state-dir", str(self.work / "state"),
                "--nginx-bin", str(self.args.native / "nginx/sbin/nginx"),
                "--nginx-user", "root",
                "--nginx-prefix", str(self.work / "nginx"), "--lua-dir", str(self.args.repo / "lua"),
                "--cache-dir", str(self.work / "cache"), "--control-socket", str(self.control),
                "--origin-socket", str(self.work / "s/origin.sock"), "--diag-socket", str(self.diag),
                "--trusted-ca", str(ca_path), "--resolver", "127.0.0.1",
                "--modsecurity-module", str(self.args.native / "modules/ngx_http_modsecurity_module.so"),
                "--crs-dir", str(crs), "--geoip-ipinfo", "off", "--kernel-bans", "off",
                "--no-extensions", "--listen-ipv6", "off", "--resolver-ipv6", "off"]
        self.supervisor = self.spawn("supervisor", self.groups["supervisor"], node_ns, args, env)
        self.thread = threading.Thread(target=self.monitor, daemon=True)
        self.thread.start()
        # This is a deliberately synthetic token. Do not put real enrollment data here.
        enrolled = command(sys.executable, own, "--exec",
                           str(self.groups["fixture"]), "--netns", node_ns, str(node), "enroll",
                           "--state-dir", str(self.work / "state"), "--server",
                           "https://" + self.console_ip + ":8443", "--ca-sha256", self.helper("/pin"),
                           "--server-name", "localhost",
                           "--token", "e2e-token", env=env, timeout=45)
        assert "enrolled" in enrolled

    @staticmethod
    def safe(fn):
        try:
            return fn()
        except (OSError, ValueError, http.client.HTTPException, RuntimeError):
            return None

    def pids(self):
        out = set()
        for path in self.cg.rglob("cgroup.procs"):
            out.update(int(v) for v in path.read_text().split())
        return out

    def roles(self):
        rows = []
        for pid in self.pids():
            try:
                proc = Path("/proc") / str(pid)
                raw = (proc / "cmdline").read_bytes().replace(b"\0", b" ").decode(errors="replace")
                if "edgeweir-node" in raw and " run " in raw:
                    role = "agent"
                    (self.groups["agent"] / "cgroup.procs").write_text(str(pid))
                elif "nginx: worker" in raw:
                    role = "worker"
                elif "nginx: cache" in raw:
                    role = "cache_helper"
                elif "nginx: master" in raw:
                    role = "master"
                elif "/nginx" in raw and " -t" in raw:
                    role = "precheck"
                else:
                    role = "fixture"
                    for name, child in self.processes:
                        if child.pid == pid:
                            role = name
                self.observed.add(role)
                mem = {}
                for line in (proc / "smaps_rollup").read_text().splitlines():
                    if line.startswith(("Pss:", "Private_Dirty:")):
                        key, value, _ = line.split()
                        mem[key.rstrip(":")] = int(value) * 1024
                rows.append(dict(pid=pid, role=role, **mem))
            except (FileNotFoundError, ProcessLookupError):
                pass
        return rows

    def monitor(self):
        try:
            last_sample = 0
            while not self.stop.wait(1 if self.args.soak_hours else 0.25):
                status = self.safe(lambda: unix_json(self.diag, "/status"))
                if status:
                    config = status["config"]
                    self.statuses.append((time.monotonic(), dict(config)))
                    heartbeat = status["report"].get("last_ok")
                    if heartbeat and (not self.beats or self.beats[-1][1] != heartbeat):
                        now = time.monotonic()
                        if self.beats:
                            self.max_heartbeat_gap = max(self.max_heartbeat_gap, now - self.beats[-1][0])
                        self.beats.append((now, heartbeat))
                        self.heartbeat_count += 1
                if time.monotonic() - last_sample >= self.sample_interval:
                    last_sample = time.monotonic()
                    success = None
                    if self.business and last_sample - self.last_business >= self.business_interval:
                        self.last_business = last_sample
                        success = bool(self.safe(lambda: request(self.node_ip, 80, "/lowmem",
                                                                 headers={"Host": "demo.test"})))
                        if not success:
                            self.business_errors.append(time.time())
                    groups = {name: cgroup_data(path) for name, path in
                              dict(parent=self.cg, **self.groups).items()}
                    mem = Path("/proc/meminfo").read_text().splitlines()
                    host = {line.split()[0].rstrip(":"): int(line.split()[1]) * 1024
                            for line in mem if line.startswith(("MemTotal:", "MemAvailable:", "SwapTotal:"))}
                    sample = dict(at=time.time(), phase=self.phase, groups=groups, host=host,
                                  roles=self.roles(), business_ok=success,
                                  config=status["config"] if status else None,
                                  report=status["report"] if status else None)
                    self.record.write(json.dumps(sample, sort_keys=True) + "\n")
                    self.record.flush()
        except BaseException:
            self.monitor_error = traceback.format_exc()

    def status(self):
        if self.monitor_error:
            raise RuntimeError(self.monitor_error)
        if self.supervisor.poll() is not None:
            raise RuntimeError("supervisor exited unexpectedly")
        return unix_json(self.diag, "/status")["config"]

    def applied(self, revision):
        if self.monitor_error:
            raise RuntimeError(self.monitor_error)
        if self.supervisor.poll() is not None:
            raise RuntimeError("supervisor exited unexpectedly")
        status = self.safe(self.status)
        return status and int(status["applied_revision"]) == revision and status["data_plane_healthy"]

    def conf_id(self):
        return unix_json(self.control, "/v1/status")["conf_id"]

    def warmup(self):
        self.phase = "first_start"
        wait_for(lambda: self.applied(1), timeout=120, name="first configuration applied")
        self.business = True
        wait_for(lambda: self.safe(lambda: request(self.node_ip, 80, "/first",
                                                 headers={"Host": "demo.test"})))
        emit("first_start", config=self.status(), observed_roles=sorted(self.observed))
        self.phase = "waf"
        request(self.node_ip, 80, "/waf-clean", headers={"Host": "crs-block.test"})
        attack = "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
        request(self.node_ip, 80, attack, headers={"Host": "crs-block.test"}, expected=403)
        request(self.node_ip, 80, attack, headers={"Host": "crs-detect.test"})
        wait_for(lambda: any("site-crs-block 403 /search" in line and "949110" in line
                             for line in self.helper("/logs").splitlines()),
                 timeout=30, name="real WAF blocking rule ID reported")
        emit("waf", clean_status=200, blocked_status=403, detect_status=200, rule_id=949110)
        self.image_probe()
        time.sleep(1)

    def image_probe(self):
        root = self.work / "image-root"
        root.mkdir()
        shutil.copyfile(self.artifacts / "bin/edgeweir-node", root / "edgeweir-node")
        os.chmod(root / "edgeweir-node", 0o755)
        def chunk(kind, data):
            return struct.pack("!I", len(data)) + kind + data + struct.pack("!I", zlib.crc32(kind + data))
        png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack("!IIBBBBB", 32, 24, 8, 2, 0, 0, 0)) +
               chunk(b"IDAT", zlib.compress((b"\0" + b"\x20\x80\xc0" * 32) * 24)) +
               chunk(b"IEND", b""))
        for format in ("webp", "avif"):
            args = [sys.executable, str(Path(__file__).resolve()), "--exec",
                    str(self.groups["fixture"]), "--netns", self.namespaces[-1],
                    "chroot", str(root), "/edgeweir-node", "imgconv",
                    "--kind", "png", "--format", format, "--quality", "80",
                    "--width", "32", "--height", "24", "--memory", str(256 * MIB)]
            result = subprocess.run(args, input=png, capture_output=True, timeout=60,
                                    env=dict(os.environ, LD_LIBRARY_PATH="", LD_PRELOAD=""))
            valid = (result.stdout[:4] == b"RIFF" and result.stdout[8:12] == b"WEBP"
                     if format == "webp" else result.stdout[4:12] == b"ftypavif")
            assert result.returncode == 0 and valid, (
                format, result.returncode, result.stderr.decode(errors="replace")[-1000:])
            emit("image_capability", format=format, exit_code=result.returncode,
                 input_sha256=hashlib.sha256(png).hexdigest(),
                 output_bytes=len(result.stdout), output_sha256=hashlib.sha256(result.stdout).hexdigest(),
                 environment="empty private chroot with only the agent binary, no shared libraries")

    def run(self):
        self.warmup()
        baseline_conf = self.conf_id()
        workers = {row["pid"] for row in self.roles() if row["role"] == "worker"}
        self.phase = "pressure"
        current = int((self.cg / "memory.current").read_text())
        extra = max(0, 830 * MIB - current)
        self.target.write_text(str(extra))
        wait_for(lambda: int((self.cg / "memory.current").read_text()) >= 810 * MIB,
                 timeout=30, name="bounded sibling pressure reached target")
        emit("pressure", parent=cgroup_data(self.cg), pressure=cgroup_data(self.groups["pressure"]))
        # A base-table-only CC change must proceed under the same pressure.
        self.phase = "hot_update"
        hot = int(self.helper("/cc?site_qps=31", "POST"))
        wait_for(lambda: self.applied(hot), name="hot update applied under pressure")
        assert self.conf_id() == baseline_conf, "hot update unexpectedly reloaded"
        assert workers == {row["pid"] for row in self.roles() if row["role"] == "worker"}
        emit("hot_update", revision=hot, conf_id=baseline_conf)
        self.phase = "deferred_structure"
        blocked = int(self.helper("/g11", "POST"))
        wait_for(lambda: "RAM guard" in self.status().get("message", ""),
                 timeout=90, name="structural reload visibly deferred")
        assert self.applied(hot), "deferral replaced the LKG"
        assert self.conf_id() == baseline_conf
        latest = int(self.helper("/g11?rotate=1", "POST"))
        wait_for(lambda: int(self.status()["latest_revision"]) >= latest,
                 timeout=90, name="latest revision observed while deferred")
        # Observe several real 2-second heartbeats without releasing the pressure.
        time.sleep(8)
        assert self.applied(hot) and self.conf_id() == baseline_conf
        assert not list((self.work / "nginx").glob("*.next")), "temporary candidate survived deferral"
        emit("deferred", obsolete=blocked, latest=latest, config=self.status())
        self.phase = "recovery"
        self.target.write_text("0")
        wait_for(lambda: int((self.cg / "memory.current").read_text()) < 650 * MIB,
                 timeout=30, name="sibling pressure released")
        wait_for(lambda: self.applied(latest), timeout=240, name="latest revision converged")
        assert self.conf_id() != baseline_conf, "structural recovery did not reload"
        assert not any(int(config["applied_revision"]) == blocked for _, config in self.statuses)
        time.sleep(5)
        assert not self.business_errors, f"business probe failures: {len(self.business_errors)}"
        assert {"supervisor", "agent", "master", "worker"} <= self.observed, self.observed
        assert len(self.beats) >= 5, "too few successful heartbeat observations"
        beats = list(self.beats)
        gaps = [b[0] - a[0] for a, b in zip(beats, beats[1:])]
        assert max(gaps) < 10, f"heartbeat observation gap {max(gaps):.3f}s"
        events = pairs(self.cg / "memory.events")
        assert events.get("oom", 0) == 0 and events.get("oom_kill", 0) == 0, events
        assert int((self.cg / "memory.swap.current").read_text()) == 0
        self.calibrate()
        emit("result", exit_code=0, latest_revision=int(self.status()["applied_revision"]),
             recovered_revision=latest, obsolete_revision=blocked,
             heartbeat_count=len(self.beats), max_observed_heartbeat_gap=max(gaps),
             business_errors=len(self.business_errors), parent=cgroup_data(self.cg),
             observed_roles=sorted(self.observed), raw=str(self.work / "samples.jsonl"))

    def calibrate(self):
        """Observe actual agent prechecks and ticket reloads without adding load."""
        for trial in range(self.args.calibration_runs):
            self.phase = "calibration_" + str(trial + 1)
            rows, errors = [], []
            done = threading.Event()
            old_workers, old_hups = self.workers(), self.hups()
            def sample():
                try:
                    while not done.is_set():
                        started = time.monotonic()
                        checks, workers = [], []
                        for pid in self.pids():
                            try:
                                cmd = (Path("/proc") / str(pid) / "cmdline").read_bytes()
                                if b"nginx" in cmd and b"\0-t\0" in cmd:
                                    checks.append(pid)
                                if cmd.startswith(b"nginx: worker"):
                                    workers.append(pid)
                            except (FileNotFoundError, ProcessLookupError):
                                pass
                        row = dict(at=time.time(), monotonic=started,
                                   parent=int((self.cg / "memory.current").read_text()),
                                   service=int((self.groups["service"] / "memory.current").read_text()),
                                   pressure=int((self.groups["pressure"] / "memory.current").read_text()),
                                   prechecks=checks, workers=workers, hups=self.hups())
                        if not rows or started - rows[-1].get("pss_at", 0) >= 0.1:
                            row["roles"] = self.roles()
                            row["pss_at"] = started
                        else:
                            row["pss_at"] = rows[-1]["pss_at"]
                        rows.append(row)
                        done.wait(max(0, 0.01 - (time.monotonic() - started)))
                except BaseException:
                    errors.append(traceback.format_exc())
            observer = threading.Thread(target=sample, daemon=True)
            cpu_started = time.process_time()
            observer.start()
            try:
                self.stop.wait(1)
                revision = int(self.helper("/g11?rotate=1" if trial % 2 else "/g11", "POST"))
                wait_for(lambda: self.applied(revision), timeout=120,
                         name="calibration ticket configuration applied")
                wait_for(lambda: not (self.workers() & old_workers),
                         name="calibration previous workers drained")
                self.stop.wait(2)
            finally:
                done.set()
                observer.join(timeout=5)
                with open(self.work / f"calibration-{trial + 1}.jsonl", "w") as output:
                    for row in rows:
                        output.write(json.dumps(row, sort_keys=True) + "\n")
            assert not observer.is_alive() and not errors, errors
            assert self.hups() == old_hups + 1, "calibration must contain one real HUP"
            checks = [i for i, row in enumerate(rows) if row["prechecks"]]
            hup = next((i for i, row in enumerate(rows) if row["hups"] > old_hups), None)
            assert checks and hup is not None, "sampler missed an entire real precheck or HUP"
            before = rows[max(0, checks[0] - 100):checks[0]]
            after_check = rows[checks[-1] + 1:hup]
            baseline = {group: int(statistics.median(row[group] for row in before))
                        for group in ("parent", "service")}
            check_peak = {group: max(rows[i][group] for i in checks) for group in baseline}
            hup_peak = {group: max(row[group] for row in rows[hup:]) for group in baseline}
            # A missing inter-stage sample is reported, never replaced by a fabricated baseline.
            hup_baseline = ({group: after_check[-1][group] for group in baseline}
                            if after_check else None)
            emit("reload_calibration", trial=trial + 1, revision=revision,
                 baseline=baseline, precheck_peak=check_peak,
                 precheck_increment={group: check_peak[group] - baseline[group] for group in baseline},
                 post_precheck_baseline=hup_baseline, hup_peak=hup_peak,
                 hup_increment=({group: hup_peak[group] - hup_baseline[group] for group in baseline}
                                if hup_baseline else None),
                 hup_increment_from_stable={group: hup_peak[group] - baseline[group] for group in baseline},
                 returned={group: rows[-1][group] for group in baseline},
                 sample_count=len(rows),
                 max_sample_gap=max(b["monotonic"] - a["monotonic"] for a, b in zip(rows, rows[1:])),
                 observer_cpu_seconds=time.process_time() - cpu_started,
                 precheck_pids=sorted({pid for i in checks for pid in rows[i]["prechecks"]}),
                 pressure_range=[min(row["pressure"] for row in rows), max(row["pressure"] for row in rows)],
                 limits="sampled lower bounds, synthetic small configuration, no threshold replacement",
                 raw=str(self.work / f"calibration-{trial + 1}.jsonl"))
            assert not self.business_errors and self.max_heartbeat_gap < 10
            events = pairs(self.cg / "memory.events")
            assert events.get("oom", 0) == events.get("oom_kill", 0) == 0, events

    def hups(self):
        with open(self.work / "supervisor.log") as log:
            log.seek(self.log_offset)
            self.hup_count += log.read().count("signal 1 (SIGHUP)")
            self.log_offset = log.tell()
        return self.hup_count

    def workers(self):
        return {row["pid"] for row in self.roles() if row["role"] == "worker"}

    def soak(self):
        formal = self.args.soak_hours is not None
        duration = self.args.soak_hours * 3600 if formal else self.args.soak_smoke_seconds
        rotation_at = 10 * 3600 if formal else duration * 2 / 3
        hot_interval = 120 if formal else 5
        self.warmup()
        preceding_workers = self.workers()
        initial = int(self.helper("/g11", "POST"))
        wait_for(lambda: self.applied(initial), name="initial ticket configuration applied")
        wait_for(lambda: not (self.workers() & preceding_workers),
                 name="initial previous generation drained before stable interval")
        conf, workers, hups = self.conf_id(), self.workers(), self.hups()
        assert workers, "no serving worker"
        self.business_interval = 5
        self.phase = "soak_stable"
        started = time.monotonic()
        next_hot, next_report = started + hot_interval, started + 600
        rotated, updates = False, 0
        emit("soak_start", formal=formal, duration_seconds=duration,
             rotation_after_seconds=rotation_at, conf_id=conf, workers=sorted(workers),
             hot_interval_seconds=hot_interval, business_interval_seconds=5,
             hot_update="new console revision with identical g11 site contents, real table PUT",
             raw=str(self.work / "samples.jsonl"))
        while time.monotonic() - started < duration:
            if self.monitor_error:
                raise RuntimeError(self.monitor_error)
            assert self.status()["data_plane_healthy"], "data plane unhealthy"
            assert self.conf_id() == conf and self.workers() == workers, "unplanned structural reload"
            assert self.hups() == hups, "unexpected HUP during stable interval"
            assert not self.business_errors, "business request failed"
            assert self.max_heartbeat_gap < 10, "heartbeat discontinuity"
            assert self.beats and time.monotonic() - self.beats[-1][0] < 10, "heartbeats stopped"
            events = pairs(self.cg / "memory.events")
            assert events.get("oom", 0) == events.get("oom_kill", 0) == 0, events
            elapsed = time.monotonic() - started
            if not rotated and elapsed >= rotation_at:
                self.phase = "soak_ticket_rotation"
                revision = int(self.helper("/g11?rotate=1", "POST"))
                wait_for(lambda: self.applied(revision), name="scheduled ticket rotation applied")
                new_conf = self.conf_id()
                assert new_conf != conf, "ticket rotation did not activate a new configuration"
                wait_for(lambda: not (self.workers() & workers), name="old workers drained after rotation")
                assert self.hups() == hups + 1, "ticket rotation did not produce exactly one HUP"
                conf, workers, hups = new_conf, self.workers(), self.hups()
                rotated = True
                self.phase = "soak_after_rotation"
                emit("soak_ticket_rotation", formal=formal, stable_seconds=elapsed,
                     revision=revision, conf_id=conf, workers=sorted(workers), preceding_hot_updates=updates)
            if time.monotonic() >= next_hot:
                previous = unix_json(self.control, "/v1/status")["version"]
                revision = int(self.helper("/g11?rotate=1" if rotated else "/g11", "POST"))
                wait_for(lambda: self.applied(revision), timeout=30, name="periodic real hot update applied")
                assert unix_json(self.control, "/v1/status")["version"] > previous, "no site-table PUT"
                assert self.conf_id() == conf and self.workers() == workers and self.hups() == hups
                updates += 1
                next_hot += (math.floor((time.monotonic() - next_hot) / hot_interval) + 1) * hot_interval
                emit("soak_hot_update", formal=formal, revision=revision, count=updates,
                     elapsed_seconds=time.monotonic() - started, conf_id=conf)
            if time.monotonic() >= next_report:
                emit("soak_checkpoint", formal=formal, elapsed_seconds=time.monotonic() - started,
                     hot_updates=updates, rotated=rotated, parent=cgroup_data(self.cg),
                     heartbeat_count=self.heartbeat_count, max_observed_heartbeat_gap=self.max_heartbeat_gap)
                next_report += 600
            self.stop.wait(min(1, max(0, duration - (time.monotonic() - started))))
        assert rotated and updates > 0
        assert not self.business_errors and self.max_heartbeat_gap < 10
        events = pairs(self.cg / "memory.events")
        assert events.get("oom", 0) == events.get("oom_kill", 0) == 0
        assert int((self.cg / "memory.swap.current").read_text()) == 0
        emit("soak_result", exit_code=0, formal_soak_passed=formal, formal=formal,
             elapsed_seconds=time.monotonic() - started, hot_updates=updates,
             rotated=rotated, heartbeat_count=self.heartbeat_count,
             max_observed_heartbeat_gap=self.max_heartbeat_gap, business_errors=0,
             parent=cgroup_data(self.cg), raw=str(self.work / "samples.jsonl"))

    def cleanup(self):
        self.stop.set()
        if hasattr(self, "thread"):
            self.thread.join(timeout=5)
        if hasattr(self, "target"):
            self.target.write_text("0")
        # Stop the real supervisor first so it gracefully stops its managed nginx.
        for role, proc in reversed(self.processes):
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=40 if role == "supervisor" else 5)
                except subprocess.TimeoutExpired:
                    emit("cleanup_error", role=role, reason="process did not stop gracefully")
        if self.record:
            self.record.close()
        for log in self.logs:
            log.close()
        if hasattr(self, "original_net"):
            ctypes.CDLL(None).setns(self.original_net, 0x40000000)
            os.close(self.original_net)
        for ns in reversed(self.namespaces):
            command("ip", "netns", "del", ns)
        if self.cg.exists():
            emit("final_events", parent=cgroup_data(self.cg))
            for path in sorted(self.cg.rglob("*"), key=lambda p: len(p.parts), reverse=True):
                if path.is_dir():
                    path.rmdir()
            self.cg.rmdir()
        if self.lock:
            self.lock.close()


def main():
    # Helpers are executed only in newly created namespaces and fixture cgroups.
    if len(sys.argv) > 1 and sys.argv[1] == "--exec":
        Path(sys.argv[2], "cgroup.procs").write_text(str(os.getpid()))
        with open("/run/netns/" + sys.argv[4], "rb") as namespace:
            if ctypes.CDLL(None, use_errno=True).setns(namespace.fileno(), 0x40000000) != 0:
                raise OSError(ctypes.get_errno(), "setns child")
        os.execvpe(sys.argv[5], sys.argv[5:], os.environ)
    if len(sys.argv) > 1 and sys.argv[1] == "--pressure":
        pressure(sys.argv[2])
        return 0
    if len(sys.argv) > 1 and sys.argv[1] == "--dns":
        dns(*sys.argv[2:4])
        return 0
    if len(sys.argv) > 1 and sys.argv[1] == "--origin":
        http.server.ThreadingHTTPServer(("0.0.0.0", 80), Origin).serve_forever()
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--native", type=Path, default=Path(DEFAULT_NATIVE))
    parser.add_argument("--work", type=Path, default=Path(DEFAULT_WORK))
    parser.add_argument("--crs", type=Path, default=Path(DEFAULT_CRS))
    parser.add_argument("--native-receipt", type=Path, default=Path(DEFAULT_NATIVE_RECEIPT))
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--calibration-runs", type=int, choices=range(4), default=0,
                        help="optional short calibration trials, default 0; prior baselines are retained")
    parser.add_argument("--source-revision", default="unrecorded source copy")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--soak-hours", type=float, help="formal soak, at least 12 hours, rotate after 10 hours")
    mode.add_argument("--soak-smoke-seconds", type=float,
                      help="30-120 second schedule smoke test; never counts as formal soak")
    args = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.error("execute only on the existing InstaBox edgeweir machine")
    if args.soak_hours is not None and (not math.isfinite(args.soak_hours) or args.soak_hours < 12):
        parser.error("formal --soak-hours must be at least 12")
    if args.soak_smoke_seconds is not None and not 30 <= args.soak_smoke_seconds <= 120:
        parser.error("--soak-smoke-seconds must be 30-120 and is not formal acceptance")
    if args.build:
        output = args.work / "bin"
        output.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, CGO_ENABLED="0", GOMAXPROCS="2", GOGC="25", GOMEMLIMIT="2GiB",
                   GOCACHE=str(args.work / "go-cache"))
        sources = source_manifest(args.repo)
        source_fingerprint = manifest_digest(sources)
        elf = {}
        for name, build_package in (("edgeweir-node", "./cmd/edgeweir-node"),
                                    ("fakeconsole", "./test/e2e/fakeconsole")):
            try:
                command("flock", "-w", str(LOCK_WAIT_SECONDS), "-E", "75", "/data/locks/check.lock",
                        "go", "build", "-p", "2", "-trimpath", "-tags", BUILD_TAGS,
                        "-ldflags=-s -w", "-o", str(output / name), build_package,
                        cwd=args.repo, env=env, timeout=LOCK_WAIT_SECONDS + 480)
            except subprocess.CalledProcessError as exc:
                emit("build", binary=name, exit_code=exc.returncode, output=exc.output)
                return exc.returncode
            dynamic = command("readelf", "-d", str(output / name))
            program = command("readelf", "-l", str(output / name))
            elf[name] = dict(
                needed=[line.partition("[")[2].partition("]")[0] for line in dynamic.splitlines()
                        if "(NEEDED)" in line],
                interpreter=next((line.strip() for line in program.splitlines()
                                  if "Requesting program interpreter" in line), None),
                build_info=command("go", "version", "-m", str(output / name)),
            )
            assert not elf[name]["needed"] and elf[name]["interpreter"] is None, elf[name]
            emit("build", binary=name, exit_code=0, tags=BUILD_TAGS,
                 file=command("file", str(output / name)), elf=elf[name])
        dependencies = command("flock", "-w", str(LOCK_WAIT_SECONDS), "-E", "75", "/data/locks/check.lock",
                               "go", "list", "-tags", BUILD_TAGS, "-deps", "./cmd/edgeweir-node",
                               cwd=args.repo, env=env, timeout=LOCK_WAIT_SECONDS + 180).splitlines()
        assert "github.com/ebitengine/purego" not in dependencies, "release tags still include purego"
        assert source_digest(args.repo) == source_fingerprint, "source changed during build"
        write_json(args.work / "build.json",
                   dict(schema=RECEIPT_SCHEMA, source=source_fingerprint, source_files=sources,
                        agent=digest(output / "edgeweir-node"), fakeconsole=digest(output / "fakeconsole"),
                        tags=BUILD_TAGS, cgo_enabled="0", elf=elf,
                        go_version=command("go", "version"), dependencies=dependencies))
        return 0
    if os.geteuid() != 0:
        parser.error("run with sudo -n for the private network namespaces and cgroups")
    required = [args.native / "nginx/sbin/nginx",
                args.native / "modules/ngx_http_modsecurity_module.so",
                args.crs / "crs-setup.conf", args.crs / "rules",
                args.work / "bin/edgeweir-node", args.work / "bin/fakeconsole",
                args.native_receipt,
                args.repo / "lua/edgeweir/store.lua",
                args.repo / "examples/extensions/informational-links/manifest.json"]
    missing = [str(path) for path in required if not path.exists()]
    if missing:
        emit("blocked", exit_code=77, reason="required local build inputs are missing", paths=missing)
        return 77
    args.inputs = test_inputs(args)
    manifest = args.work / "build.json"
    build = json.loads(manifest.read_text()) if manifest.exists() else {}
    if build.get("tags") != BUILD_TAGS or any(args.inputs[key] != build.get(key)
                                             for key in ("schema", "source", "agent", "fakeconsole")):
        emit("blocked", exit_code=78, reason="current source and binaries need a matching --build receipt")
        return 78
    quick = args.work / "quick-passed.json"
    if args.soak_hours or args.soak_smoke_seconds:
        if not quick.exists() or json.loads(quick.read_text())["inputs"] != args.inputs:
            emit("blocked", exit_code=78, reason="matching quick real-node run must pass before soak")
            return 78
    if args.soak_hours:
        smoke = args.work / "soak-smoke-passed.json"
        if not smoke.exists() or json.loads(smoke.read_text())["inputs"] != args.inputs:
            emit("blocked", exit_code=78, reason="matching schedule-smoke receipt required for formal soak")
            return 78
    def stop_run(signum, _):
        raise KeyboardInterrupt("test cancelled by signal " + str(signum))
    signal.signal(signal.SIGTERM, stop_run)
    signal.signal(signal.SIGINT, stop_run)
    test = Test(args)
    result = 0
    error = None
    started = time.time()
    try:
        test.setup()
        if args.soak_hours or args.soak_smoke_seconds:
            test.soak()
        else:
            test.run()
    except BlockingIOError as exc:
        emit("blocked", exit_code=75, reason=str(exc))
        result = 75
        error = str(exc)
    except BaseException as exc:
        emit("failure", exit_code=1, error=str(exc))
        traceback.print_exc()
        result = 1
        error = str(exc)
    finally:
        try:
            test.cleanup()
        except BaseException as exc:
            result, error = 1, "cleanup failed: " + str(exc)
            traceback.print_exc()
    if result == 0 and test_inputs(args) != args.inputs:
        result, error = 78, "test inputs changed during run"
        emit("failure", exit_code=result, error=error)
    receipt = dict(schema=RECEIPT_SCHEMA, inputs=args.inputs, started_at=started, at=time.time(),
                   exit_code=result, error=error, mode="soak" if args.soak_hours else
                   "soak-smoke" if args.soak_smoke_seconds else "quick",
                   formal_soak=bool(args.soak_hours), requested_hours=args.soak_hours,
                   calibration_runs=args.calibration_runs,
                   source_revision=args.source_revision, raw=str(test.work / "samples.jsonl"),
                   cleanup_complete=not test.cg.exists() and
                   all(child.poll() is not None for _, child in test.processes))
    write_json(test.work / "receipt.json", receipt)
    if result == 0:
        target = (args.work / "soak-passed.json" if args.soak_hours else
                  args.work / "soak-smoke-passed.json" if args.soak_smoke_seconds else quick)
        write_json(target, receipt)
    emit("receipt", exit_code=result, path=str(test.work / "receipt.json"))
    return result


if __name__ == "__main__":
    raise SystemExit(main())
