#!/usr/bin/env python3
"""Real stream-Lua reload regression. Run on InstaBox under heavy.lock.

python3 test/lua/l4_exit.py --baseline-l4 baseline/l4.lua

Uses an existing image, a private internal Docker network and synthetic origins.
The only signals sent to nginx are HUP and graceful QUIT. JSON lines on stdout
include each reload, CPU time, sleep wakeups and exit latency distributions.
"""

import argparse
import contextlib
import json
import math
import os
from pathlib import Path
import socket
import socketserver
import subprocess
import tempfile
import threading
import time
import uuid


IMAGE = "openresty/openresty:1.31.1.1-bookworm-fat@sha256:59eaa54c12021e799adbea1bc3acdf4097f9cac105f889e417d017deb263a755"


def command(*args, timeout=30):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=timeout).strip()


def emit(kind, **values):
    print(json.dumps(dict(kind=kind, **values), sort_keys=True), flush=True)


def wait_for(fn, timeout=15):
    deadline = time.monotonic() + timeout
    while True:
        value = fn()
        if value:
            return value
        if time.monotonic() >= deadline:
            raise TimeoutError("condition did not become true")
        time.sleep(0.02)


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(4096)
            if not data:
                return
            self.request.sendall(data)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


class TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


class Fixture:
    def __init__(self, repo, runtime, image, l4, variant):
        self.repo, self.runtime, self.image = repo, runtime, image
        self.l4, self.variant = l4, variant
        self.name = "edgeweir-l4-exit-" + uuid.uuid4().hex[:10]
        self.generation = 0
        self.expected = {"tcp": [0, 0, 0], "udp": [0, 0, 0]}
        self.exit_limit = 1 if variant == "candidate" else 12
        self.container = False
        self.network = False
        self.servers = []

    def __enter__(self):
        try:
            command("docker", "network", "create", "--internal", self.name)
            self.network = True
            network = json.loads(command("docker", "network", "inspect", self.name))[0]
            gateway = network["IPAM"]["Config"][0]["Gateway"]
            for server_type, handler in ((TCPServer, TCP), (socketserver.ThreadingUDPServer, UDP)):
                server = server_type((gateway, 0), handler)
                self.servers.append(server)
                threading.Thread(target=server.serve_forever, daemon=True).start()
            self.apps = []
            for protocol, port, server in zip(("tcp", "udp"), (19080, 19081), self.servers):
                self.apps.append(dict(
                    id=protocol, protocol=protocol, port=port, max_fails=2, fail_timeout=30,
                    connect_timeout_ms=1000, idle_timeout=120 if protocol == "tcp" else 3,
                    origins=[dict(id="echo", address=gateway, port=server.server_address[1], weight=1)],
                ))
            self.doc = json.dumps(dict(revision="1", apps=self.apps, origin_allowed_cidrs=[gateway + "/32"]))
            self.write_config()
            command("docker", "run", "--pull=never", "-d", "--name", self.name,
                    "--network", self.name, "--cpus", "2", "--memory", "128m", "--memory-swap", "128m",
                    "-v", str(self.repo) + ":/repo:ro", "-v", str(self.runtime) + ":/run/l4-exit",
                    "-v", str(self.l4) + ":/repo/lua/edgeweir/l4.lua:ro",
                    self.image, "openresty", "-p", "/run/l4-exit/", "-c", "nginx.conf", "-g", "daemon off;")
            self.container = True
            info = json.loads(command("docker", "inspect", self.name))[0]
            self.master = info["State"]["Pid"]
            self.address = info["NetworkSettings"]["Networks"][self.name]["IPAddress"]
            self.ready()
            emit("environment", variant=self.variant, image=info["Image"],
                 nginx=command("docker", "exec", self.name, "openresty", "-V"),
                 kernel=os.uname().release, cpus=2, memory_bytes=134217728, swap_bytes=0)
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        if self.container:
            try:
                command("docker", "exec", self.name, "openresty", "-p", "/run/l4-exit/",
                        "-c", "nginx.conf", "-s", "quit")
                command("docker", "wait", self.name, timeout=45)
            finally:
                # A cleanup failure stays visible. Never force-kill a measured worker.
                command("docker", "rm", self.name)
        for server in self.servers:
            server.shutdown()
            server.server_close()
        if self.network:
            command("docker", "network", "rm", self.name)

    def write_config(self, shutdown=30):
        self.generation += 1
        config = """
user root;
worker_processes 1;
worker_shutdown_timeout SHUTDOWNs;
pid /run/l4-exit/nginx.pid;
error_log /run/l4-exit/error.log notice;
events { worker_connections 256; }
stream {
    lua_package_path '/repo/lua/?.lua;;';
    lua_shared_dict edgeweir_l4 1m;
    lua_shared_dict edgeweir_l4_state 1m;
    lua_shared_dict edgeweir_l4_stats 1m;
    lua_shared_dict l4_exit 1m;
    init_worker_by_lua_block {
        local l4 = require("edgeweir.l4")
        local d = ngx.shared.l4_exit
        local pid = ngx.worker.pid()
        d:set("started|" .. pid, ngx.now())
        assert(l4.replace([==[DOCUMENT]==]))
        local sleep = ngx.sleep
        ngx.sleep = function(delay)
            sleep(delay)
            d:incr("wakes|" .. pid, 1, 0)
        end
        local sample = l4.sample
        l4.sample = function(now)
            sample(now)
            d:incr("samples|" .. pid, 1, 0)
            if ngx.worker.exiting() then
                local ok, err = ngx.timer.at(0.01, function() end)
                assert(not ok and err == "process exiting", tostring(err))
                d:incr("timer_rejected", 1, 0)
            end
        end
        assert(ngx.timer.at(600, function(premature)
            if premature then d:incr("premature", 1, 0) end
        end))
        l4.init_worker()
    }
    upstream echo {
        server 127.0.0.1:1;
        balancer_by_lua_block { require("edgeweir.l4").balance() }
    }
    server {
        listen 19080;
        preread_by_lua_block { require("edgeweir.l4").preread() }
        proxy_pass echo;
        log_by_lua_block { require("edgeweir.l4").log() }
    }
    server {
        listen 19081 udp reuseport;
        preread_by_lua_block { require("edgeweir.l4").preread() }
        proxy_pass echo;
        log_by_lua_block { require("edgeweir.l4").log() }
    }
    server {
        listen unix:/run/l4-exit/control.sock;
        content_by_lua_block {
            local l4 = require("edgeweir.l4")
            local cjson = require("cjson.safe")
            local sock = assert(ngx.req.socket())
            local op = sock:receive()
            local d, values = ngx.shared.l4_exit, {}
            for _, k in ipairs(d:get_keys(0)) do values[k] = d:get(k) end
            local s, counts = ngx.shared.edgeweir_l4_state, {}
            for _, app in ipairs({"tcp", "udp"}) do counts[app] = s:get("c|" .. app) or 0 end
            ngx.say(cjson.encode({
                pid = ngx.worker.pid(), generation = GENERATION,
                values = values, counts = counts,
                stats = op == "drain" and l4.drain(ngx.now() + 120) or nil
            }))
        }
    }
}
"""
        config = config.replace("SHUTDOWN", str(shutdown)).replace("DOCUMENT", self.doc)
        config = config.replace("GENERATION", str(self.generation))
        (self.runtime / "nginx.conf").write_text(config)

    def control(self, op="status"):
        try:
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(1)
                sock.connect(str(self.runtime / "control.sock"))
                sock.sendall((op + "\n").encode())
                return json.loads(sock.makefile("rb").readline())
        except (OSError, ValueError):
            return None

    def ready(self):
        def check():
            status = self.control()
            return status if status and status["generation"] == self.generation else None
        return wait_for(check)

    def host_pid(self, pid):
        children = Path(f"/proc/{self.master}/task/{self.master}/children").read_text().split()
        for child in children:
            try:
                status = Path(f"/proc/{child}/status").read_text().splitlines()
                ns = next(line for line in status if line.startswith("NSpid:")).split()[-1]
                if int(ns) == pid:
                    return int(child)
            except FileNotFoundError:
                pass
        raise AssertionError(f"worker {pid} not found")

    def reload(self, shutdown=30):
        before = self.ready()
        host = self.host_pid(before["pid"])
        self.write_config(shutdown)
        command("docker", "exec", self.name, "openresty", "-p", "/run/l4-exit/", "-c", "nginx.conf", "-t")
        command("docker", "exec", self.name, "openresty", "-p", "/run/l4-exit/", "-c", "nginx.conf", "-s", "reload")
        after = self.ready()
        assert after["pid"] != before["pid"]
        return before, host, after, time.monotonic()

    def exited(self, host, since):
        wait_for(lambda: not Path(f"/proc/{host}").exists(), self.exit_limit + 2)
        elapsed = time.monotonic() - since
        assert elapsed < self.exit_limit, f"{self.variant} worker exit took {elapsed:.3f}s"
        return elapsed

    def metrics(self, host):
        stat = Path(f"/proc/{host}/stat").read_text()
        fields = stat[stat.rfind(")") + 2:].split()
        result = dict(cpu=(int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"))
        for line in Path(f"/proc/{host}/status").read_text().splitlines():
            if line.startswith(("voluntary_ctxt_switches:", "nonvoluntary_ctxt_switches:")):
                key, value = line.split(":")
                result[key] = int(value)
        return result

    def idle_cpu(self, seconds):
        before = self.ready()
        pid = before["pid"]
        host = self.host_pid(pid)
        first = self.metrics(host)
        started = time.monotonic()
        time.sleep(seconds)
        after = self.ready()
        elapsed = time.monotonic() - started
        last = self.metrics(host)
        wakes = after["values"].get(f"wakes|{pid}", 0) - before["values"].get(f"wakes|{pid}", 0)
        emit("idle_cpu", variant=self.variant, elapsed=elapsed,
             cpu_seconds=last["cpu"] - first["cpu"],
             cpu_tick_seconds=1 / os.sysconf("SC_CLK_TCK"),
             single_core_percent=100 * (last["cpu"] - first["cpu"]) / elapsed,
             wakes=wakes, wakes_per_second=wakes / elapsed,
             voluntary_switches=last["voluntary_ctxt_switches"] - first["voluntary_ctxt_switches"],
             involuntary_switches=last["nonvoluntary_ctxt_switches"] - first["nonvoluntary_ctxt_switches"])
        if self.variant == "candidate":
            assert wakes / elapsed <= 4.5, "sampler is spinning near a deadline"

    def idle_phases(self, phases, repeats):
        values = []
        # Measure phase against the worker's original ten-second sampling cadence.
        self.reload()
        for repeat in range(repeats):
            for phase in phases:
                status = self.ready()
                start = status["values"][f"started|{status['pid']}"]
                cycle = max(0, math.ceil((time.time() - start - phase) / 10))
                time.sleep(max(0, start + cycle * 10 + phase - time.time()))
                old, host, new, since = self.reload()
                elapsed = self.exited(host, since)
                values.append(elapsed)
                emit("idle_exit", variant=self.variant, repeat=repeat, phase=phase,
                     old_pid=old["pid"], new_pid=new["pid"], seconds=elapsed)
        ordered = sorted(values)
        emit("idle_summary", variant=self.variant, count=len(values), minimum=ordered[0],
             median=ordered[len(ordered) // 2], p95=ordered[math.ceil(len(ordered) * 0.95) - 1],
             maximum=ordered[-1])

    def connect(self, protocol):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM if protocol == "tcp" else socket.SOCK_DGRAM)
        sock.settimeout(3)
        sock.connect((self.address, 19080 if protocol == "tcp" else 19081))
        self.expected[protocol][0] += 1
        return sock

    def echo(self, sock, protocol, payload):
        sock.sendall(payload)
        received = b""
        while len(received) < len(payload):
            data = sock.recv(4096)
            if not data:
                raise ConnectionError("TCP session closed before its echo")
            received += data
        assert received == payload
        self.expected[protocol][1] += len(payload)
        self.expected[protocol][2] += len(payload)

    def active(self):
        with contextlib.ExitStack() as stack:
            tcp = [stack.enter_context(self.connect("tcp")) for _ in range(2)]
            udp = stack.enter_context(self.connect("udp"))
            for sock in tcp:
                self.echo(sock, "tcp", b"before")
            self.echo(udp, "udp", b"datagram")
            old, host, _, since = self.reload()
            assert Path(f"/proc/{host}").exists(), "active TCP worker exited"
            self.reload()
            # Keep the old worker alive past a full sample and the UDP idle timeout.
            for _ in range(12):
                for sock in tcp:
                    self.echo(sock, "tcp", b"live")
                time.sleep(1)
            assert Path(f"/proc/{host}").exists()
            status = self.ready()
            assert status["counts"] == dict(tcp=2, udp=0), status
            assert status["values"].get(f"samples|{old['pid']}", 0) >= 1
            assert status["values"].get("timer_rejected", 0) >= 1
            assert status["values"].get("premature", 0) >= 1
            tcp[0].close()
            self.echo(tcp[1], "tcp", b"last")
            assert Path(f"/proc/{host}").exists(), "second TCP session was lost"
            tcp[1].close()
            elapsed = self.exited(host, time.monotonic())
            wait_for(lambda: self.ready()["counts"]["tcp"] == 0)
            # The same UDP peer starts a new session in the new worker after HUP.
            self.expected["udp"][0] += 1
            self.echo(udp, "udp", b"new")
            wait_for(lambda: self.ready()["counts"]["udp"] == 0, 6)
            emit("active_exit", variant=self.variant, seconds=elapsed,
                 old_pid=old["pid"], continuous_hups=2, timer_rejected=status["values"]["timer_rejected"],
                 premature=status["values"]["premature"])

    def shutdown_timeout(self):
        # The limit belongs to the generation being drained.
        _, previous, _, ready = self.reload(shutdown=2)
        self.exited(previous, ready)
        with self.connect("tcp") as sock:
            self.echo(sock, "tcp", b"timeout")
            _, host, _, since = self.reload(shutdown=30)
            sock.settimeout(5)
            assert sock.recv(1) == b"", "shutdown timeout did not close the TCP session"
            closed = time.monotonic()
            elapsed = self.exited(host, closed)
            assert closed - since < 3.5
            wait_for(lambda: self.ready()["counts"]["tcp"] == 0)
            emit("shutdown_timeout", variant=self.variant, session_seconds=closed - since,
                 exit_after_close_seconds=elapsed)

    def accounting(self):
        rows = self.control("drain")["stats"]
        for protocol, expected in self.expected.items():
            own = [row for row in rows if row["app_id"] == protocol]
            actual = [sum(row[field] for row in own) for field in
                      ("connections", "bytes_received", "bytes_sent")]
            assert actual == expected, (protocol, actual, expected, rows)
            assert max(row["peak_concurrent"] for row in own) >= (2 if protocol == "tcp" else 1)
        assert self.control("drain")["stats"] == []
        error_log = (self.runtime / "error.log").read_text()
        assert "[alert]" not in error_log and "sampling failed" not in error_log, error_log[-4000:]
        emit("accounting", variant=self.variant, expected=self.expected, rows=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--baseline-l4", type=Path)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--phases", default="0.05,0.5,1.5,3,5,7,9,9.75")
    parser.add_argument("--cpu-seconds", type=float, default=30)
    args = parser.parse_args()
    running = command("docker", "ps", "--format", "{{.Names}}")
    if running:
        emit("blocked", reason="other containers are running", containers=running.splitlines(), exit_code=75)
        return 75
    variants = [("candidate", args.repo / "lua/edgeweir/l4.lua")]
    if args.baseline_l4:
        variants.insert(0, ("baseline", args.baseline_l4.resolve()))
    phases = [float(phase) for phase in args.phases.split(",")]
    for variant, source in variants:
        with tempfile.TemporaryDirectory(prefix="l4-exit-", dir=args.repo) as temp:
            with Fixture(args.repo.resolve(), Path(temp), args.image, source.resolve(), variant) as fixture:
                fixture.idle_cpu(args.cpu_seconds)
                fixture.idle_phases(phases, args.repeats)
                fixture.active()
                fixture.shutdown_timeout()
                fixture.accounting()
    emit("result", exit_code=0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
