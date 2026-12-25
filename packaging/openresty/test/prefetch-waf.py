#!/usr/bin/env python3
"""Run the rendered public/local edge paths against one synthetic WAF marker."""

import argparse
import http.client
import http.server
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import threading
import time


class UnixConnection(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.host)


def request(connection, path="/", headers=None, method="GET", body=None):
    try:
        connection.request(method, path, body, {"Host": "p1.invalid", **(headers or {})})
        response = connection.getresponse()
        return response.status, response.read(), dict(response.getheaders())
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("artifact", type=Path)
    args = parser.parse_args()
    work, artifact = args.work.resolve(), args.artifact.resolve()
    seen = []

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            body = self.path.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            self.do_GET()

        def log_message(self, *_):
            pass

    origin = http.server.HTTPServer(("127.0.0.1", 18081), Origin)
    threading.Thread(target=origin.serve_forever, daemon=True).start()
    command = [str(artifact / "nginx"), "-p", str(work / "nginx") + "/",
               "-c", str(work / "nginx.conf")]
    if "daemon off;" not in (work / "nginx.conf").read_text():
        command += ["-g", "daemon off;"]
    environment = os.environ.copy()
    environment["LD_LIBRARY_PATH"] = os.pathsep.join(
        filter(None, [str(artifact / "lib"), environment.get("LD_LIBRARY_PATH")]))
    (work / "access.log").write_text("")
    precheck = subprocess.run(command + ["-t"], env=environment)
    assert precheck.returncode == 0, ("precheck", precheck.returncode)
    with (work / "runtime.log").open("w") as output:
        master = subprocess.Popen(command, env=environment, stdout=output, stderr=output)
        try:
            deadline = time.monotonic() + 20
            while not (work / "control.sock").exists():
                assert master.poll() is None and time.monotonic() < deadline, "nginx did not start"
                time.sleep(.02)
            document = {
                "revision": "1", "content_hash": "synthetic-prefetch",
                "origin_allowed_cidrs": ["127.0.0.0/8"],
                "sites": [{
                    "id": "site", "domains": [{"name": "p1.invalid"}],
                    "cache_zone": "edgeweir_default",
                    "origins": [{"id": "origin", "scheme": "http", "address": "127.0.0.1",
                                 "port": 18081, "weight": 1}],
                    "waf": {"mode": "block", "paranoia_level": 1, "anomaly_threshold": 5,
                            "request_body_limit": 131072},
                }],
            }
            status, body, _ = request(UnixConnection(str(work / "control.sock"), timeout=5),
                                      "/v1/sites", {"Content-Type": "application/json"},
                                      "PUT", json.dumps(document))
            assert status in (200, 201), (status, body)
            for index in range(30):
                path = "/p1-prefetch-" + str(index)
                headers = {"Host": "p1.invalid", "X-P1-Block": "yes"}
                before = len(seen)
                public = request(http.client.HTTPConnection("127.0.0.1", 18080, timeout=5),
                                 path, headers)
                assert public[0] == 403 and len(seen) == before, public
                local = request(UnixConnection(str(work / "edge.sock"), timeout=5), path,
                                {**headers, "X-Edgeweir-Prefetch-Addr": "127.0.0.1"})
                assert local[:2] == (200, path.encode()) and len(seen) == before + 1, local
                allowed = request(http.client.HTTPConnection("127.0.0.1", 18080, timeout=5),
                                  path + "-safe", {"Host": "p1.invalid"})
                assert allowed[:2] == (200, (path + "-safe").encode()), allowed
                before = len(seen)
                invalid = request(http.client.HTTPConnection("127.0.0.1", 18080, timeout=5),
                                  path, {"Content-Type": "application/json"}, "POST", "{bad")
                assert invalid[0] == 400 and len(seen) == before, invalid
                assert b"<h1>Bad request</h1>" in invalid[1], invalid
                assert invalid[2].get("X-Edgeweir-Error") == "waf-blocked", invalid
                assert invalid[2].get("Content-Type") == "text/html; charset=utf-8", invalid
                assert invalid[2].get("Cache-Control") == "no-store", invalid
                valid = request(http.client.HTTPConnection("127.0.0.1", 18080, timeout=5),
                                path, {"Content-Type": "application/json"}, "POST", "{}")
                assert valid[:2] == (200, path.encode()) and len(seen) == before + 1, valid
            output.flush()
            error_log = (work / "runtime.log").read_text()
            if (work / "nginx/logs/error.log").exists():
                error_log += (work / "nginx/logs/error.log").read_text()
            assert '[id "390000"]' in error_log, "marker rule ID absent"
            master.send_signal(signal.SIGQUIT)
            code = master.wait(timeout=35)
            assert code == 0, ("shutdown", code)
            records = (work / "access.log").read_text().splitlines()
            assert sum(line.startswith("400 1 ") and "200002" in line.split()[2].split(",")
                       for line in records) == 30, records
            result = dict(exit_code=0, pairs=30, public_denied=30, local_allowed=30,
                          public_safe=30, rule_id=390000, origin_requests=len(seen),
                          malformed_json_denied=30, valid_json_allowed=30,
                          precheck_exit=precheck.returncode, shutdown_exit=code)
            (work / "result.json").write_text(json.dumps(result, indent=2) + "\n")
            print(json.dumps(result), flush=True)
        finally:
            if master.poll() is None:
                master.send_signal(signal.SIGQUIT)
                try:
                    master.wait(timeout=35)
                except subprocess.TimeoutExpired:
                    master.kill()
                    master.wait()
            origin.shutdown()
            origin.server_close()


if __name__ == "__main__":
    main()
