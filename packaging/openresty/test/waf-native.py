#!/usr/bin/env python3
"""Exercise the installed connector with a real origin and synthetic traffic."""

import argparse
import gzip
import http.client
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("nginx", type=Path)
    parser.add_argument("module", type=Path)
    parser.add_argument("--reloads", type=int, default=0)
    parser.add_argument("--metrics", type=Path)
    parser.add_argument("--cgroup", type=Path)
    parser.add_argument("--crs-dir", type=Path)
    parser.add_argument("--unicode-map", type=Path)
    args = parser.parse_args()
    requests = []

    class Origin(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            requests.append(self.path)
            if self.path in ("/early-drop", "/early-pass"):
                self.send_response_only(103)
                self.send_header("Link", "</native.css>; rel=preload; as=style")
                self.end_headers()
            body = b"native_response_block" if self.path == "/response" else b"served\n"
            if self.path == "/encoded":
                body = gzip.compress(b"native_response_block")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            if self.path == "/encoded":
                self.send_header("Content-Encoding", "gzip")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", 0)))
            self.do_GET()

        def log_message(self, *_):
            pass

    origin = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    port = free_port()
    checked = 0
    process = None
    precheck = None
    stage = (0, "startup")
    stop_sampler = threading.Event()
    sample_lock = threading.Lock()
    metrics = args.metrics.open("w") if args.metrics else None

    def sample():
        processes = []
        pending = []
        if process is not None:
            pending.append((process.pid, "master"))
        if precheck is not None:
            pending.append((precheck.pid, "precheck"))
        for pid, role in pending:
            try:
                data = {"pid": pid, "role": role}
                if role == "child":
                    command = Path(f"/proc/{pid}/cmdline").read_bytes()
                    for name in ("worker", "cache manager", "cache loader"):
                        if command.startswith(f"nginx: {name} process".encode()):
                            data["role"] = name.replace(" ", "_")
                            break
                for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
                    key, _, value = line.partition(":")
                    if key in ("Pss", "Private_Dirty"):
                        data[key + "_KiB"] = int(value.split()[0])
                children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
                pending.extend((int(child), "child") for child in children)
                processes.append(data)
            except (FileNotFoundError, ProcessLookupError):
                pass
        data = {"time": time.monotonic(), "conf_id": stage[0], "stage": stage[1],
                "processes": processes, "isolated_cgroup": args.cgroup is not None}
        if args.cgroup is not None:
            data["cgroup"] = {}
            for name in ("memory.current", "memory.peak", "memory.stat",
                         "memory.events", "memory.pressure", "memory.swap.current"):
                data["cgroup"][name] = (args.cgroup / name).read_text()
        if metrics is not None:
            with sample_lock:
                metrics.write(json.dumps(data) + "\n")
                metrics.flush()

    def sampling():
        while not stop_sampler.wait(0.05):
            sample()

    sampler = threading.Thread(target=sampling, daemon=True)
    if metrics is not None:
        sampler.start()
    with tempfile.TemporaryDirectory(prefix="edgeweir-waf-native-") as directory:
        root = Path(directory)
        (root / "logs").mkdir()
        rules = root / "rules.conf"
        crs_locations = ""
        if args.crs_dir is not None:
            assert args.unicode_map is not None
            crs_rules = root / "crs.conf"
            crs_rules.write_text(
                f"SecUnicodeMapFile {args.unicode_map} 20127\n"
                f"Include {args.crs_dir}/crs-setup.conf\n"
                f"Include {args.crs_dir}/rules/*.conf\n")
            crs_locations = f"""
        location /crs {{
            modsecurity_rules_file {crs_rules};
            content_by_lua_block {{ ngx.say("served") }}
        }}
        location /crs-no-body {{
            modsecurity_rules_file {crs_rules};
            modsecurity_rules 'SecRequestBodyAccess Off';
            content_by_lua_block {{ ngx.say("served") }}
        }}
"""
        rules.write_text(f"""
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1024
SecRequestBodyNoFilesLimit 1024
SecRequestBodyLimitAction Reject
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecAuditEngine On
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLogParts ABFHKZ
SecAuditLog {root}/audit.log
SecRule REQUEST_HEADERS:Content-Type "@beginsWith application/json" "id:310000,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:X-Native-Block "@streq yes" "id:310001,phase:2,deny,status:403,log"
SecRule ARGS:payload|ARGS:json.payload "@contains native_block" "id:310002,phase:2,deny,status:403,log"
SecRule REQBODY_ERROR "!@eq 0" "id:310003,phase:2,deny,status:400,log"
SecRule RESPONSE_BODY "@contains native_response_block" "id:310004,phase:4,deny,status:403,log"
""")

        def configure(generation):
            nonlocal precheck, stage
            stage = (generation, "precheck")
            sample()
            (root / "nginx.conf").write_text(f"""
load_module {args.module.resolve()};
daemon off;
worker_processes 1;
worker_shutdown_timeout 3s;
error_log {root}/error.log notice;
pid {root}/nginx.pid;
events {{ worker_connections 64; }}
http {{
    log_format native '$status $modsecurity_intervention $modsecurity_triggered_rules';
    access_log {root}/access.log native;
    modsecurity_rules_file {rules};
    server {{
        listen 127.0.0.1:{port};
        modsecurity on;
        add_header X-Native-Generation {generation} always;
        location / {{
            proxy_pass http://127.0.0.1:{origin.server_port};
            proxy_set_header Range "";
            proxy_set_header If-Range "";
        }}
        location /no-body {{
            modsecurity_rules 'SecRequestBodyAccess Off';
            proxy_pass http://127.0.0.1:{origin.server_port};
        }}
        location /ctl-off {{
            modsecurity_rules 'SecAction "id:310006,phase:1,pass,nolog,ctl:requestBodyAccess=Off"';
            proxy_pass http://127.0.0.1:{origin.server_port};
        }}
        location /ctl-on {{
            modsecurity_rules 'SecRequestBodyAccess Off';
            modsecurity_rules 'SecAction "id:310007,phase:1,pass,nolog,ctl:requestBodyAccess=On"';
            proxy_pass http://127.0.0.1:{origin.server_port};
        }}
        location /nginx-limit {{
            client_max_body_size 1024;
            proxy_pass http://127.0.0.1:{origin.server_port};
        }}
        location /error-named {{
            error_page 403 = @fallback;
            proxy_pass http://127.0.0.1:{origin.server_port};
        }}
        location @fallback {{
            proxy_pass http://127.0.0.1:{origin.server_port};
        }}
        location /redirect {{
            rewrite ^ /destination last;
        }}
        location /destination {{
            proxy_pass http://127.0.0.1:{origin.server_port};
        }}
        location /early-drop {{
            early_hints 1;
            proxy_pass http://127.0.0.1:{origin.server_port};
        }}
        location /early-pass {{
            early_hints 1;
            modsecurity_early_hints pass;
            proxy_pass http://127.0.0.1:{origin.server_port};
        }}
        {crs_locations}
    }}
}}
""")
            precheck = subprocess.Popen([str(args.nginx), "-p", str(root),
                                         "-c", str(root / "nginx.conf"), "-t"])
            sample()
            code = precheck.wait()
            precheck = None
            assert code == 0, ("precheck failed", generation, code)
            stage = (generation, "precheck_complete")
            sample()

        def request(path="/", body=None, headers=None):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                connection.request("POST" if body is not None else "GET", path, body, headers or {})
                response = connection.getresponse()
                result = response.status, dict(response.getheaders()), response.read()
                return result
            finally:
                connection.close()

        def expect(status, path="/", body=None, headers=None, blocked=False):
            nonlocal checked
            before = len(requests)
            result = request(path, body, headers)
            assert result[0] == status, (path, result)
            if blocked:
                assert len(requests) == before, (path, "denied request reached origin")
            checked += 1
            return result

        def raw_request(path):
            with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
                connection.sendall(
                    f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
                response = b""
                while chunk := connection.recv(65536):
                    response += chunk
                return response

        def child_pids():
            return set(Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split())

        configure(0)
        process = subprocess.Popen([str(args.nginx), "-p", str(root), "-c", str(root / "nginx.conf")])
        try:
            deadline = time.monotonic() + 10
            while True:
                try:
                    expect(200)
                    break
                except OSError:
                    if process.poll() is not None or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
            expect(403, headers={"X-Native-Block": "yes"}, blocked=True)
            expect(403, "/?payload=native_block", blocked=True)
            expect(403, body="payload=native_block",
                   headers={"Content-Type": "application/x-www-form-urlencoded"}, blocked=True)
            expect(403, body='{"payload":"native_block"}',
                   headers={"Content-Type": "application/json"}, blocked=True)
            expect(200, body='{"payload":"safe"}', headers={"Content-Type": "application/json"})
            expect(400, body='{"payload":',
                   headers={"Content-Type": "application/json"}, blocked=True)
            expect(403, body="x" * 1536, blocked=True)
            expect(413, "/nginx-limit", body="x" * 1536, blocked=True)
            expect(403, "/no-body?payload=native_block", blocked=True)
            expect(200, "/no-body", body="payload=native_block",
                   headers={"Content-Type": "application/x-www-form-urlencoded"})
            expect(200, "/no-body", body='{"payload":',
                   headers={"Content-Type": "application/json"})
            expect(403, "/no-body", headers={"X-Native-Block": "yes"}, blocked=True)
            expect(200, "/ctl-off", body="payload=native_block",
                   headers={"Content-Type": "application/x-www-form-urlencoded"})
            expect(403, "/ctl-off?payload=native_block", blocked=True)
            expect(403, "/ctl-on", body="payload=native_block",
                   headers={"Content-Type": "application/x-www-form-urlencoded"}, blocked=True)
            expect(403, "/error-named", headers={"X-Native-Block": "yes"}, blocked=True)
            expect(403, "/redirect?payload=native_block", blocked=True)
            # A phase 4 intervention may close the connection before status
            # headers. The rejected body must never reach this client.
            denied_response = raw_request("/response")
            assert denied_response == b"" or denied_response.startswith(b"HTTP/1.1 403 "), denied_response
            assert b"native_response_block" not in denied_response, denied_response
            assert '[id "310004"]' in (root / "error.log").read_text()
            checked += 1
            encoded = expect(200, "/encoded")
            assert gzip.decompress(encoded[2]) == b"native_response_block"
            expect(200, headers={"Range": "bytes=0-1"})
            for path, has_early_hints in (("/early-drop", False), ("/early-pass", True)):
                response = raw_request(path)
                assert (b"HTTP/1.1 103" in response) == has_early_hints, response
                assert b"HTTP/1.1 200" in response, response
                checked += 1
            if args.crs_dir is not None:
                attack = "payload=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
                expect(403, "/crs?" + attack, blocked=True)
                expect(403, "/crs-no-body?" + attack, blocked=True)
                expect(403, "/crs", body=attack,
                       headers={"Content-Type": "application/x-www-form-urlencoded"}, blocked=True)
                expect(200, "/crs-no-body", body=attack,
                       headers={"Content-Type": "application/x-www-form-urlencoded"})
                assert '[id "949110"]' in (root / "error.log").read_text()
            for generation in range(1, args.reloads + 1):
                old_pids = child_pids()
                configure(generation)
                stage = (generation, "hup")
                sample()
                hup_at = time.monotonic()
                os.kill(process.pid, signal.SIGHUP)
                deadline = time.monotonic() + 10
                while request()[1].get("X-Native-Generation") != str(generation):
                    assert time.monotonic() < deadline, ("reload timed out", generation)
                    time.sleep(0.02)
                expect(403, "/?payload=native_block", blocked=True)
                stage = (generation, "new_conf_confirmed")
                sample()
                new_conf_at = time.monotonic()
                while old_pids & child_pids():
                    assert time.monotonic() < deadline, ("old process did not exit", generation)
                    time.sleep(0.02)
                stage = (generation, "settled")
                sample()
                print(json.dumps({"conf_id": generation, "hup_seconds": new_conf_at - hup_at,
                                  "old_exit_seconds": time.monotonic() - new_conf_at}), flush=True)
            stage = (args.reloads, "graceful_exit")
            process.send_signal(signal.SIGQUIT)
            process.wait(timeout=10)
            assert process.returncode == 0, process.returncode
            access = (root / "access.log").read_text()
            assert "403 1 310001" in access, access
            assert "403 1 310002" in access, access
            assert "ARGS:json.payload" in (root / "error.log").read_text()
            assert "310001" in (root / "audit.log").read_text()
            print(json.dumps({"checks": checked, "reloads": args.reloads, "status": "passed"}))
        finally:
            stop_sampler.set()
            if metrics is not None:
                sampler.join()
                metrics.close()
            if process.poll() is None:
                process.kill()
                process.wait()
            if process.returncode:
                print((root / "error.log").read_text())
            origin.shutdown()


if __name__ == "__main__":
    main()
