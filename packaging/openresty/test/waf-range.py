#!/usr/bin/env python3
"""Real WAF regression for the Node named-location, Range and slice path."""
import argparse
import gzip
import http.client
import json
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("nginx", type=Path)
    parser.add_argument("module", type=Path)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--late-response-probe", action="store_true")
    args = parser.parse_args()
    body = b"0123456789abcdef" * 196609
    secret = body[:1048700] + b"NATIVE_SECRET" + body[1048713:]
    requests = []
    checks = 0

    def check(value, detail):
        nonlocal checks
        assert value, detail
        checks += 1

    class Origin(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            requests.append((self.path, self.headers.get("Range"), self.headers.get("If-Range")))
            data = secret if "secret" in self.path else body
            if "tiny-secret" in self.path:
                data = b"NATIVE_SECRET"
            status, content_range = 200, None
            value = self.headers.get("Range")
            if value and self.headers.get("If-Range", '"native"') == '"native"':
                match = re.fullmatch(r"bytes=(\d*)-(\d*)", value)
                if match:
                    first, last = match.groups()
                    start = int(first) if first else max(0, len(data) - int(last))
                    end = min(int(last), len(data) - 1) if first and last else len(data) - 1
                    if start <= end and start < len(data):
                        content_range = f"bytes {start}-{end}/{len(data)}"
                        data, status = data[start:end + 1], 206
            self.send_response(status)
            for name, value in (("Content-Type", "text/plain"), ("Accept-Ranges", "bytes"),
                                ("ETag", '"native"'), ("X-Origin", "native"),
                                ("Content-Length", str(len(data)))):
                self.send_header(name, value)
            if content_range:
                self.send_header("Content-Range", content_range)
            self.end_headers()
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *unused):
            pass

    origin = ThreadingHTTPServer(("127.0.0.1", 0), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="edgeweir-waf-range-") as directory:
        root = Path(directory)
        root.chmod(0o755)
        (root / "cache").mkdir()
        (root / "logs").mkdir()
        (root / "off.rules").write_text(f"""
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess Off
SecResponseBodyMimeType text/plain
SecResponseBodyLimit 8388608
SecAuditEngine On
SecAuditLogType Serial
SecAuditLogFormat JSON
SecAuditLogParts ABFHKZ
SecAuditLog {root}/audit.log
SecRule REQUEST_HEADERS:X-Block "@streq yes" "id:320001,phase:2,deny,status:403,log"
SecRule ARGS:payload "@contains range_block" "id:320002,phase:2,deny,status:403,log"
SecRule RESPONSE_BODY "@contains NATIVE_SECRET" "id:320004,phase:4,deny,status:403,log"
SecRule REQUEST_HEADERS:X-Check-Range "@streq yes" "id:320005,phase:1,deny,status:403,log,chain"
SecRule REQUEST_HEADERS:Range "!@streq bytes=17-48" "t:none"
SecRule REQUEST_HEADERS:X-Header-Deny "@streq yes" "id:320006,phase:3,deny,status:403,log"
""")
        proxy = f"""
            proxy_pass http://127.0.0.1:{origin.server_port};
            proxy_set_header Accept-Encoding "";
            proxy_set_header Range $edgeweir_range;
            proxy_set_header If-Range $edgeweir_if_range;
"""
        # Upstream 1.0.6 also requires proxy configurations to request the full
        # body when inspecting it. Its C API header-pointer clearing does not
        # remove a Range explicitly forwarded through $http_range.
        inspected_proxy = proxy.replace(
            "Range $edgeweir_range", 'Range ""').replace(
            "If-Range $edgeweir_if_range", 'If-Range ""')
        (root / "nginx.conf").write_text(f"""
load_module {args.module.resolve()};
daemon off;
worker_processes 1;
error_log {root}/error.log notice;
pid {root}/nginx.pid;
events {{ worker_connections 128; }}
http {{
    log_format waf '$status $modsecurity_intervention $modsecurity_triggered_rules';
    access_log {root}/access.log waf;
    proxy_cache_path {root}/cache keys_zone=native:1m max_size=16m;
    map $edgeweir_range_mode $edgeweir_range {{
        volatile;
        default "";
        pass $http_range;
        slice $slice_range;
    }}
    map $edgeweir_range_mode $edgeweir_if_range {{
        volatile;
        default "";
        pass $http_if_range;
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name off.test;
        modsecurity on;
        modsecurity_rules_file {root}/off.rules;
        gzip on;
        gzip_min_length 1;
        gzip_types text/plain;
        set $edgeweir_range_mode pass;
        location / {{
            access_by_lua_block {{ return ngx.exec("@edgeweir_waf") }}
        }}
        location @edgeweir_waf {{
            modsecurity on;
            {proxy}
        }}
        location /slice/ {{
            set $edgeweir_range_mode slice;
            access_by_lua_block {{ return ngx.exec("@edgeweir_slice") }}
        }}
        location @edgeweir_slice {{
            modsecurity on;
            slice 1m;
            proxy_cache native;
            proxy_cache_key "$host$request_uri$slice_range";
            proxy_cache_valid 200 206 1h;
            add_header X-Cache $upstream_cache_status always;
            {proxy}
        }}
        location /on/ {{
            modsecurity_rules 'SecResponseBodyAccess On';
            {inspected_proxy}
        }}
        location /large-on/ {{
            modsecurity_rules 'SecResponseBodyAccess On';
            modsecurity_rules 'SecRuleRemoveById 320004';
            modsecurity_rules 'SecRule RESPONSE_BODY "@contains NATIVE_SECRET" "id:320007,phase:4,pass,log"';
            {inspected_proxy}
        }}
        location /jump-on/ {{
            access_by_lua_block {{ return ngx.exec("@on") }}
        }}
        location @on {{
            modsecurity on;
            modsecurity_rules 'SecResponseBodyAccess On';
            {inspected_proxy}
        }}
        location /jump-off/ {{
            modsecurity_rules 'SecResponseBodyAccess On';
            rewrite ^ /pass/secret last;
        }}
        location /error/ {{
            error_page 403 = @error_proxy;
            {proxy}
        }}
        location @error_proxy {{ {proxy} }}
    }}
    server {{
        listen 127.0.0.1:{port};
        server_name on.test;
        modsecurity on;
        modsecurity_rules_file {root}/off.rules;
        modsecurity_rules 'SecResponseBodyAccess On';
        set $edgeweir_range_mode pass;
        location / {{ {inspected_proxy} }}
    }}
}}
""")
        command = [str(args.nginx.resolve()), "-p", str(root), "-c", "nginx.conf"]
        subprocess.run(command + ["-t"], check=True)
        process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            def get(path, headers=None, host="off.test"):
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
                try:
                    connection.request("GET", path, headers={"Host": host, **(headers or {})})
                    response = connection.getresponse()
                    return response.status, dict(response.getheaders()), response.read()
                finally:
                    connection.close()

            for attempt in range(200):
                try:
                    get("/ready")
                    break
                except (ConnectionRefusedError, ConnectionResetError):
                    time.sleep(0.01)
            else:
                raise AssertionError("nginx did not become ready")
            if args.late_response_probe:
                try:
                    status, headers, data = get("/on/secret", {"Range": "bytes=0-31"})
                    result = {"status": status, "bytes": len(data),
                              "marker_delivered": b"NATIVE_SECRET" in data}
                except http.client.IncompleteRead as error:
                    result = {"incomplete": True, "bytes": len(error.partial),
                              "marker_delivered": b"NATIVE_SECRET" in error.partial}
                except http.client.RemoteDisconnected:
                    result = {"disconnected": True, "marker_delivered": False}
                deadline = time.monotonic() + 3
                while '320004' not in (root / "error.log").read_text() and time.monotonic() < deadline:
                    time.sleep(0.01)
                result["phase4_logged"] = '320004' in (root / "error.log").read_text()
                result["origin_range"] = requests[-1][1]
                print(json.dumps({"late_response_probe": result}))
                return
            for path in ("/pass/plain", "/pass/secret", "/jump-off/plain"):
                status, headers, data = get(path, {"Range": "bytes=17-48", "X-Check-Range": "yes"})
                expected = secret if "secret" in path or "jump-off" in path else body
                check(status == 206 and data == expected[17:49], (path, status, len(data)))
                check(headers.get("Content-Range") == f"bytes 17-48/{len(body)}", headers)
                check(requests[-1][1] == "bytes=17-48", requests[-1])
            status, headers, data = get("/pass/if-match", {
                "Range": "bytes=17-48", "If-Range": '"native"'})
            check(status == 206 and data == body[17:49], "matching If-Range")
            check(requests[-1][2] == '"native"', requests[-1])
            status, headers, data = get("/pass/if-miss", {
                "Range": "bytes=17-48", "If-Range": '"old"'})
            check(status == 200 and data == body, "stale If-Range must return complete body")
            status, headers, data = get("/pass/suffix", {"Range": "bytes=-31"})
            check(status == 206 and data == body[-31:], "suffix Range")
            for path in ("/pass/plain", "/slice/blocked", "/error/blocked"):
                before = len(requests)
                status, headers, data = get(path, {"Range": "bytes=17-48", "X-Block": "yes"})
                check(status == 403 and len(requests) == before, (path, status, "zero origin"))
            before = len(requests)
            status, headers, data = get("/pass/plain?payload=range_block", {"Range": "bytes=17-48"})
            check(status == 403 and len(requests) == before, "phase 2 arguments, zero origin")
            start, end = 1048601, 2097199
            before = len(requests)
            status, headers, data = get("/slice/plain", {"Range": f"bytes={start}-{end}"})
            check(status == 206 and data == body[start:end + 1], ("slice body", status, len(data)))
            check(headers.get("Content-Range") == f"bytes {start}-{end}/{len(body)}", headers)
            check([entry[1] for entry in requests[before:]] == [
                "bytes=1048576-2097151", "bytes=2097152-3145727"], requests[before:])
            before = len(requests)
            status, headers, data = get("/slice/plain", {"Range": f"bytes={start}-{end}"})
            check(status == 206 and data == body[start:end + 1], "cached slice body")
            check(headers.get("X-Cache") == "HIT" and len(requests) == before, "slice cache HIT")
            before = len(requests)
            status, headers, data = get("/slice/plain", {
                "Range": f"bytes={start}-{end}", "X-Block": "yes"})
            check(status == 403 and len(requests) == before, "cached slices still enforce phase 2")
            status, headers, data = get("/pass/gzip", {"Accept-Encoding": "gzip"})
            check(status == 200 and headers.get("Content-Encoding") == "gzip", headers)
            check(gzip.decompress(data) == body, "gzip body")
            status, headers, data = get("/large-on/secret", {"Range": "bytes=0-31"})
            check(status == 200 and data == secret, "inspection On receives entire object")
            check(requests[-1][1] is None, "inspection On removes client Range")
            for path, host in (("/on/tiny-secret", "off.test"), ("/jump-on/tiny-secret", "off.test"),
                               ("/tiny-secret", "on.test")):
                try:
                    status, headers, data = get(path, {"Range": "bytes=0-31"}, host)
                    check(status == 403 and b"NATIVE_SECRET" not in data, (path, status))
                except http.client.IncompleteRead as error:
                    check(b"NATIVE_SECRET" not in error.partial, (path, error.partial))
                except http.client.RemoteDisconnected:
                    checks += 1
                check(requests[-1][1] is None, (path, "inspected origin received Range", requests[-1]))
            status, headers, data = get("/pass/secret", {"Range": "bytes=17-48"})
            check(status == 206 and data == secret[17:49], "cross-host rules isolation")
            status, headers, data = get("/pass/plain", {"X-Header-Deny": "yes"})
            check(status == 403, "phase 3 remains enabled with response body access Off")
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                audit = (root / "audit.log").read_text()
                if all(str(rule) in audit for rule in (320001, 320002, 320004, 320006, 320007)):
                    break
                time.sleep(0.01)
            for filename in ("audit.log", "error.log", "access.log"):
                text = (root / filename).read_text()
                expected_rules = (320001, 320002, 320004, 320006)
                if filename != "error.log":
                    expected_rules += (320007,)
                for rule in expected_rules:
                    check(str(rule) in text, (filename, "missing rule", rule))
            check(process.poll() is None, "master exited")
            print(json.dumps({"checks": checks, "origin_requests": len(requests),
                              "worker_parent_pid": process.pid, "result": "passed"}))
        finally:
            process.send_signal(signal.SIGQUIT)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            if process.returncode != 0:
                print(process.stderr.read().decode())
            if args.evidence:
                shutil.copytree(root, args.evidence, dirs_exist_ok=True)
            origin.shutdown()


if __name__ == "__main__":
    main()
