"""Isolated JA3 acceptance. Run with NGINX_BIN pointing to edgeweir-openresty."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import statistics
import subprocess
import tempfile
import time

LUA = Path(__file__).resolve().parents[2] / "lua"
HOST = "127.0.0.1"
MODES = ("none.test", "rule.test", "logs.test")
CONF = r"""
daemon off;
master_process off;
error_log stderr warn;
events {}
http {
  access_log off;
  lua_package_path "@LUA@/?.lua;;";
  lua_shared_dict edgeweir_logs 2m;
  lua_shared_dict rates 1m;
  init_by_lua_block {
    local ja3 = require "edgeweir.ja3"
    assert(ja3.supported())
    local store = require "edgeweir.store"
    store.lookup_host = function(host)
      return {id=host, certificate=true, _sid_ctx=host, _ja4=true,
        collect_ja3=host ~= "none.test", log_ja3=host == "logs.test", log_sample_rate=10000}
    end
    local original = ngx.md5
    ngx.md5 = function(value)
      ngx.ctx.hashes = (ngx.ctx.hashes or 0) + 1
      return original(value)
    end
  }
  server {
    listen 127.0.0.1:@TLS@ ssl;
    listen 127.0.0.1:@PLAIN@;
    http2 on;
    ssl_certificate cert.pem;
    ssl_certificate_key key.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:sessions:1m;
    ssl_client_hello_by_lua_block {
      require("edgeweir.tls").client_hello()
      local hello = require "ngx.ssl.clienthello"
      for _, id in ipairs(hello.get_client_hello_ext_present() or {}) do
        if id == 17513 or id == 2570 then ngx.ctx.stock_found = true end
      end
    }
    location / {
      set $edgeweir_request_id $request_id;
      content_by_lua_block {
        local site = require("edgeweir.store").lookup_host(ngx.var.host)
        ngx.ctx.edgeweir_site = site
        local ja3 = require "edgeweir.ja3"
        local fp, state = ja3.value(site)
        local values = require("edgeweir.policy").request(site, {})
        assert(values["tls.ja3"] == fp)
        local limited
        if ngx.var.uri == "/limit" then
          limited = require("edgeweir.ratelimit").check(ngx.shared.rates, site.id,
            "site", "r", {key="tls.ja3",window_seconds=3600,limit=1}, fp)
        end
        local logs = require "edgeweir.accesslogs"
        logs.log(nil, false, site.id)
        local row = assert(logs.drain()[1])
        assert(row.ja3 == (site.log_ja3 and fp or nil))
        assert(row.ja3_state == (site.log_ja3 and state or nil))
        ngx.say(require("cjson").encode({fp=fp,state=state,ja4=values["tls.ja4"],
          hashes=ngx.ctx.hashes or 0,limited=limited ~= nil, stock=ngx.ctx.stock_found or false}))
      }
    }
  }
}
"""


def port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def reference(msg):
    # Independent decoder of the client's outgoing handshake (no TLS record header).
    pos = 4

    def take(n):
        nonlocal pos
        chunk = msg[pos:pos+n]
        assert len(chunk) == n
        pos += n
        return chunk

    def number(n):
        return int.from_bytes(take(n), "big")

    def words(data):
        assert len(data) % 2 == 0
        return [int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2)]

    def join(values):
        return "-".join(str(x) for x in values if x not in range(2570, 65536, 4112))

    version = number(2)
    take(32)
    take(number(1))
    ciphers = words(take(number(2)))
    take(number(1))
    ids, groups, points = [], [], []
    if pos < len(msg):
        assert number(2) == len(msg) - pos
    while pos < len(msg):
        kind = number(2)
        ids.append(kind)
        data = take(number(2))
        if kind == 10:
            groups = words(data[2:])
        if kind == 11:
            points = data[1:]
    value = ",".join([str(version), join(ciphers), join(ids), join(groups), join(points)])
    return hashlib.md5(value.encode(), usedforsecurity=False).hexdigest(), ids


def h2_pair(sock, host):
    def frame(kind, flags, stream, data=b""):
        return len(data).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + data

    # HPACK static method GET, scheme https, path /, literal :authority.
    block = bytes([130, 135, 132, 1, len(host)]) + host.encode()
    sock.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0) +
                 frame(1, 5, 1, block) + frame(1, 5, 3, block))
    rows = {}
    with sock.makefile("rb") as f:
        while len(rows) < 2:
            header = f.read(9)
            assert len(header) == 9
            payload = f.read(int.from_bytes(header[:3], "big"))
            if header[3] == 0 and payload:
                rows[int.from_bytes(header[5:], "big")] = json.loads(payload)
    assert rows[1] == rows[3]
    return rows[1]


def client(tls, version, h2=False):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ctx.maximum_version = version
    ctx.set_alpn_protocols(["h2" if h2 else "http/1.1"])
    expected = []

    def inspect(conn, direction, proto, content, typ, data):
        if direction == "write" and content == 22 and typ == 1:
            expected.append(reference(data)[0])

    ctx._msg_callback = inspect

    def request(host, session=None, path="/"):
        expected.clear()
        with socket.create_connection((HOST, tls), 5) as raw:
            with ctx.wrap_socket(raw, server_hostname=host, session=session) as sock:
                assert sock.session_reused == (session is not None)
                if h2:
                    assert sock.selected_alpn_protocol() == "h2"
                    row = h2_pair(sock, host)
                else:
                    sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                    response = http.client.HTTPResponse(sock)
                    response.begin()
                    assert response.status == 200, response.status
                    row = json.loads(response.read())
                assert len(expected) == 1 and row["ja4"]
                if host == MODES[0]:
                    assert row["state"] == "disabled" and "fp" not in row and row["hashes"] == 0
                else:
                    assert row["state"] == "present" and row["fp"] == expected[0] and row["hashes"] == 1, row
                return row, sock.session
    return request


def verify(tls, plain):
    for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        req = client(tls, version)
        rows = [req(host)[0] for host in MODES]
        assert len({r["ja4"] for r in rows}) == 1
        _, session = req("logs.test")
        assert session.has_ticket or session.id
        resumed, _ = req("logs.test", session)
        h2, _ = client(tls, version, True)("logs.test")
        print(version.name, "JA3", rows[2]["fp"], "resumed", resumed["fp"], "h2 x2", h2["fp"], "JA4", rows[2]["ja4"])
    for _ in range(2):
        conn = http.client.HTTPConnection(HOST, plain, timeout=5)
        conn.request("GET", "/limit", headers={"Host": "logs.test"})
        row = json.loads(conn.getresponse().read())
        assert row["state"] == "notApplicable" and not row["limited"] and "fp" not in row
        conn.close()
    assert not req("logs.test", path="/limit")[0]["limited"]
    assert req("logs.test", path="/limit")[0]["limited"]
    cmd = ["openssl", "s_client", "-connect", f"{HOST}:{tls}", "-servername", "logs.test",
           "-serverinfo", "17513,2570", "-tls1_2", "-msg", "-ign_eof"]
    trace = subprocess.run(cmd, input=b"GET / HTTP/1.0\r\nHost: logs.test\r\n\r\n",
                           capture_output=True, timeout=8).stdout.decode()
    hello = re.search(r"ClientHello\n((?: +[0-9a-f ]+\n)+)", trace)
    assert hello
    digest, ids = reference(bytes.fromhex(hello[1]))
    row = json.loads(next(line for line in trace.splitlines() if line.startswith("{")))
    assert {17513, 2570} <= set(ids) and not row["stock"] and row["fp"] == digest
    print("plaintext x2, rate limit, unknown 17513 + GREASE 2570 passed", digest)
    return req


def run():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        (root / "logs").mkdir()
        tls, plain = port(), port()
        conf = CONF.replace("@LUA@", str(LUA)).replace("@TLS@", str(tls)).replace("@PLAIN@", str(plain))
        (root / "nginx.conf").write_text(conf)
        subprocess.run(["openssl", "req", "-new", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=logs.test",
                        "-keyout", "key.pem", "-out", "cert.pem"], check=True, cwd=root)
        proc = subprocess.Popen([os.environ["NGINX_BIN"], "-p", temp + "/", "-c", "nginx.conf", "-e", "stderr"])
        try:
            for _ in range(100):
                if proc.poll() is not None:
                    raise RuntimeError("nginx failed")
                try:
                    socket.create_connection((HOST, plain), 1).close()
                    break
                except OSError:
                    time.sleep(0.05)
            req = verify(tls, plain)
            for i in range(3):
                for host in MODES:
                    elapsed = []
                    for _ in range(100):
                        at = time.perf_counter_ns()
                        req(host)
                        elapsed.append((time.perf_counter_ns() - at) / 1e6)
                    peak = next(line for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines() if line.startswith("VmHWM"))
                    print(i+1, host, "100 OK median/p95 ms", round(statistics.median(elapsed), 3),
                          round(sorted(elapsed)[94], 3), peak)
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=5)


if __name__ == "__main__":
    run()
