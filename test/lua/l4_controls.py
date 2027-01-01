"""Two-worker stream acceptance with isolated echo origins, under heavy.lock."""
import json
import math
import socket
import statistics
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from l4_exit import Fixture, IMAGE, command, emit, wait_for


RATE, BURST = 262144, 32768


class Controls(Fixture):
    def write_config(self, shutdown=30):
        doc = json.loads(self.doc)
        tcp, udp = doc["apps"]
        tcp.update(port_end=19082, access={"max_connections": 2})
        udp.update(idle_timeout=1, access={"max_connections": 1})
        doc["apps"].append(dict(tcp, id="geo", port=19083, port_end=0,
                                access=dict(geo_mode="allow", countries=["DE"])))
        for port, name in [(19084, "native"), (19085, "shared"), (19086, "upload"), (19087, "download")]:
            a = dict(tcp, id=name, port=port, port_end=0)
            del a["access"]
            if name != "native":
                a["bandwidth"] = {}
                for direction in ("upload", "download"):
                    if name in ("shared", direction):
                        a["bandwidth"][direction + "_bytes_per_second"] = RATE
                        a["bandwidth"][direction + "_burst"] = BURST
            doc["apps"].append(a)
        self.doc = json.dumps(doc)
        super().write_config(shutdown)
        path = self.runtime / "nginx.conf"
        conf = path.read_text().replace("worker_processes 1;", "worker_processes 2;")
        # One writer installs the table before either worker serves traffic.
        start = conf.index("        assert(l4.replace(")
        end = conf.index("\n", start)
        conf = (conf[:start] + conf[end:]).replace("    init_worker_by_lua_block {",
            '    init_by_lua_block { local l4 = require("edgeweir.l4")\n' +
            conf[start:end] + "\n    }\n    init_worker_by_lua_block {")
        conf = conf.replace("listen 19080;", "listen 19080 reuseport; listen 19082 reuseport;")
        for port in range(19083, 19088):
            relay = port >= 19085
            conf = conf.rstrip()[:-1] + """
    server {
        listen %d reuseport;
        preread_by_lua_block { require("edgeweir.l4").preread(%s) }
        %s
        log_by_lua_block { require("edgeweir.l4").log() }
    }
}
""" % (port, str(relay).lower(), 'content_by_lua_block { require("edgeweir.l4").relay() }'
       if relay else "proxy_pass echo;")
        path.write_text(conf)

    def tcp(self, port):
        return socket.create_connection((self.address, port), timeout=6)

    def access(self):
        with self.tcp(19080) as first, self.tcp(19082) as second:
            self.echo(first, "tcp", b"first")
            self.echo(second, "tcp", b"second")
            with self.tcp(19080) as third:
                try:
                    third.sendall(b"reject")
                    assert not third.recv(32)
                except ConnectionResetError:
                    pass
            command("docker", "exec", self.name, "resty", "-e",
                    'local s=ngx.socket.tcp();assert(s:connect("127.0.0.1",19080));'
                    'assert(s:send("other"));assert(s:receive(5)=="other")')
            first.close()
            wait_for(lambda: self.ready()["counts"]["tcp"] == 1)
            with self.tcp(19082) as again:
                self.echo(again, "tcp", b"released")
        with self.tcp(19083) as unknown:
            try:
                unknown.sendall(b"deny")
                assert not unknown.recv(10)
            except ConnectionResetError:
                pass
        with self.connect("udp") as a, self.connect("udp") as b:
            self.echo(a, "udp", b"one")
            b.settimeout(0.3)
            b.send(b"refuse")
            try:
                b.recv(10)
                raise AssertionError("second UDP client was admitted")
            except TimeoutError:
                pass
            wait_for(lambda: self.ready()["counts"]["udp"] == 0)
            b.settimeout(3)
            self.echo(b, "udp", b"after expiry")
        status = self.control("drain")
        assert len([k for k in status["values"] if k.startswith("started|")]) == 2
        emit("admission", stats=status["stats"])

    def bench(self, port):
        pids = [self.host_pid(int(k.split("|")[1])) for k in self.ready()["values"] if k.startswith("started|")]
        def cpu():
            return sum(self.metrics(p)["cpu"] for p in pids)
        def transfer(i):
            with self.tcp(port) as stream:
                data = bytes([i]) * 131072
                self.echo(stream, "tcp", data)
                return len(data)
        samples = []
        for _ in range(3):
            time.sleep(0.2)
            before, start = cpu(), time.monotonic()
            with ThreadPoolExecutor(4) as pool:
                size = sum(pool.map(transfer, range(4)))
            elapsed = time.monotonic() - start
            if port >= 19085:
                assert size <= RATE * elapsed + BURST
            peak = sum(int(line.split()[1]) for pid in pids
                       for line in Path(f"/proc/{pid}/status").read_text().splitlines()
                       if line.startswith("VmHWM:"))
            samples.append(dict(seconds=elapsed, bytes_each_way=size, cpu=cpu()-before, peak_kib=peak))
        elapsed = sorted(s["seconds"] for s in samples)
        emit("echo4", port=port, samples=samples, median=statistics.median(elapsed),
             p95=elapsed[math.ceil(0.95*len(elapsed))-1])


if __name__ == "__main__":
    repo = Path(__file__).resolve().parents[2]
    with tempfile.TemporaryDirectory(dir=repo) as runtime:
        with Controls(repo, Path(runtime), IMAGE, repo / "lua/edgeweir/l4.lua", "candidate") as fixture:
            fixture.access()
            fixture.bench(19084)
            fixture.bench(19085)
            fixture.bench(19086)
            fixture.bench(19087)
            fixture.bench(19084)
