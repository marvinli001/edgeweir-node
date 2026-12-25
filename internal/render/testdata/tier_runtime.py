"""Run with Python on InstaBox under /data/locks/check.lock.

Uses an existing OpenResty image, synthetic certificates and an isolated
container. This tests the Lua data plane and release path activation.
The agent activation decisions are covered by tier_activation_test.go.
"""
import argparse
from contextlib import closing
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import uuid


def run(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True).stdout.strip()


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path, context=None):
        super().__init__("tier.example", timeout=5)
        self.path, self.context = str(path), context

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)
        if self.context:
            self.sock = self.context.wrap_socket(self.sock, server_hostname="tier.example")


def request(work, method="GET", path="/sample", body=None, context=None):
    with closing(UnixHTTP(work / ("tier.sock" if context else "control.sock"), context)) as conn:
        conn.request(method, path, json.dumps(body) if body else None,
                     {"Content-Type": "application/json"})
        response = conn.getresponse()
        raw = response.read()
        return response.status, raw


def certificates(work):
    def issue(name, ca, serial, server=False):
        run("openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-keyout", str(work / (name + ".key")), "-out", str(work / (name + ".csr")),
            "-subj", "/CN=" + name + "/O=Edgeweir Node")
        ext = work / (name + ".ext")
        ext.write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=" + ("serverAuth" if server else "clientAuth") +
                       ("\nsubjectAltName=DNS:tier.example" if server else "") + "\n")
        run("openssl", "x509", "-req", "-in", str(work / (name + ".csr")),
            "-CA", str(work / (ca + ".crt")), "-CAkey", str(work / (ca + ".key")),
            "-set_serial", str(serial), "-days", "2", "-extfile", str(ext),
            "-out", str(work / (name + ".crt")))
        (work / (name + ".key")).chmod(0o644)

    for ca in ("ca", "untrusted"):
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-nodes", "-days", "2", "-subj", "/CN=" + ca,
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout", str(work / (ca + ".key")), "-out", str(work / (ca + ".crt")))
    issue("tier.example", "ca", 1, server=True)
    for serial, name in enumerate(("l1", "l2", "stranger"), 2):
        issue(name, "ca", serial)
    issue("untrusted-client", "untrusted", 8)
    contexts = {}
    for name in ("l1", "l2", "stranger", "untrusted-client", "no-client"):
        context = ssl.create_default_context(cafile=str(work / "ca.crt"))
        if name != "no-client":
            context.load_cert_chain(str(work / (name + ".crt")), str(work / (name + ".key")))
        contexts[name] = context
    return contexts


def configuration(release):
    return """
user root;
worker_processes 1;
daemon off;
pid /fixture/nginx.pid;
error_log /fixture/error.log notice;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path /fixture/client;
    proxy_temp_path /fixture/proxy;
    fastcgi_temp_path /fixture/fastcgi;
    uwsgi_temp_path /fixture/uwsgi;
    scgi_temp_path /fixture/scgi;
    lua_package_path '/fixture/RELEASE/?.lua;/lua/?.lua;;';
    lua_shared_dict edgeweir_sites 8m;
    lua_shared_dict edgeweir_meta 1m;
    lua_shared_dict edgeweir_cc 2m;
    lua_shared_dict edgeweir_bans 1m;
    server {
        listen unix:/fixture/control.sock;
        location = /ready { return 200 'ready'; }
        location / { content_by_lua_block {
            local cjson, store = require("cjson.safe"), require("edgeweir.store")
            if ngx.req.get_method() == "PUT" then
                ngx.req.read_body()
                local status, err, code = store.replace(cjson.decode(ngx.req.get_body_data()))
                if not status then ngx.status = code or 500; ngx.say(err); return end
            end
            local cfg = store.config()
            local site = store.lookup_host("tier.example")
            ngx.say(cjson.encode({
                pid = ngx.worker.pid(), marker = require("runtime_marker"),
                revision = store.status().revision, clients = cfg.tier_clients,
                origin = site and site.origins[1].address,
                same_snapshot = site and site._config == cfg
            }))
        } }
    }
    server {
        listen unix:/fixture/tier.sock ssl;
        ssl_certificate /fixture/tier.example.crt;
        ssl_certificate_key /fixture/tier.example.key;
        ssl_client_certificate /fixture/ca.crt;
        ssl_verify_client on;
        location / {
            access_by_lua_block { require("edgeweir.tier").upper_access() }
            content_by_lua_block { ngx.say("unexpectedly passed"); }
        }
    }
}
""".replace("RELEASE", release)


def document(revision):
    return {
        "revision": str(revision), "content_hash": "synthetic-" + str(revision),
        "tier_clients": ["l1", "l2"] if revision % 2 else ["l2"],
        "sites": [{
            "id": "site", "cache_zone": "edgeweir_default", "domains": [{"name": "tier.example"}],
            "cache_generation": str(revision),
            "origins": [{"id": "origin", "scheme": "http",
                         "address": "origin-" + str(revision) + ".example",
                         "port": 80, "weight": 1}],
            "tier": [{"id": "u1", "address": "192.0.2." + str(1 + revision % 2),
                      "port": 8444, "cdn_id": "edgeweir-synthetic"}],
        }],
    }


def sample(work):
    status, raw = request(work)
    assert status == 200, (status, raw)
    return json.loads(raw)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--lua-dir", type=Path, default=Path("lua"))
    parser.add_argument("--image", default="openresty/openresty:1.31.1.1-bookworm")
    parser.add_argument("--rounds", type=int, default=300)
    args = parser.parse_args()
    name = "edgeweir-tier-" + uuid.uuid4().hex[:12]
    report = {"rounds": args.rounds, "image": run("docker", "image", "inspect", args.image,
                                               "--format", "{{.Id}}"), "driver_in_service_cgroup": False}
    with tempfile.TemporaryDirectory(prefix="edgeweir-tier-runtime-") as directory:
        work = Path(directory)
        work.chmod(0o755)
        (work / "logs").mkdir()
        contexts = certificates(work)
        for release in ("old", "new"):
            (work / release).mkdir()
            (work / release / "runtime_marker.lua").write_text('return "' + release + '"\n')
        (work / "nginx.conf").write_text(configuration("old"))
        try:
            run("docker", "run", "-d", "--pull=never", "--name", name, "--network", "none",
                "--cpus", "2", "--memory", "128m", "--memory-swap", "128m", "--read-only",
                "--cap-drop", "ALL", "--user", f"{os.getuid()}:{os.getgid()}",
                "-v", str(args.lua_dir.resolve()) + ":/lua:ro",
                "-v", str(work) + ":/fixture", args.image,
                "nginx", "-p", "/fixture/", "-c", "/fixture/nginx.conf")
            deadline = time.monotonic() + 15
            while not (work / "control.sock").exists():
                if time.monotonic() >= deadline:
                    errors = (work / "error.log").read_text() if (work / "error.log").exists() else "no error.log"
                    state = run("docker", "inspect", name, "--format", "{{json .State}}")
                    logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
                    raise RuntimeError(f"OpenResty startup failed\n{state}\n{errors}\n{logs.stdout}\n{logs.stderr}")
                time.sleep(0.05)
            identity = None
            for revision in range(1, args.rounds + 1):
                status, raw = request(work, "PUT", "/v1/sites", document(revision))
                assert status == 200, (status, raw)
                value = sample(work)
                identity = identity or value["pid"]
                assert value["pid"] == identity and value["marker"] == "old", value
                assert str(value["revision"]) == str(revision) and value["same_snapshot"], value
                assert value["origin"] == "origin-" + str(revision) + ".example", value
                for client, expected in (("l2", 404), ("l1", 404 if revision % 2 else 403)):
                    status, raw = request(work, context=contexts[client])
                    assert status == expected, (revision, client, status, raw)
            assert "reconfiguring" not in (work / "error.log").read_text()
            report.update({"zero_hup_updates": args.rounds, "worker_pid": identity,
                           "acl_checks": 2 * args.rounds, "release_sequence": ["old"]})
            for client in ("stranger", "untrusted-client", "no-client"):
                try:
                    status, _ = request(work, context=contexts[client])
                    assert status in (400, 403), (client, status)
                    report[client] = status
                except ssl.SSLError:
                    report[client] = "TLS rejected"
            for release in ("new", "old"):
                (work / "candidate.conf").write_text(configuration(release))
                run("docker", "exec", name, "nginx", "-p", "/fixture/", "-t", "-c", "/fixture/candidate.conf")
                (work / "candidate.conf").replace(work / "nginx.conf")
                run("docker", "kill", "--signal", "HUP", name)
                deadline = time.monotonic() + 10
                while True:
                    value = sample(work)
                    if value["pid"] != identity and value["marker"] == release:
                        identity = value["pid"]
                        break
                    assert time.monotonic() < deadline, value
                    time.sleep(0.05)
                report["release_sequence"].append(release)
            master = int(run("docker", "inspect", name, "--format", "{{.State.Pid}}"))
            group = next(line[3:] for line in Path(f"/proc/{master}/cgroup").read_text().splitlines()
                         if line.startswith("0::"))
            root = Path("/sys/fs/cgroup" + group)
            for field in ("memory.current", "memory.peak", "memory.events", "memory.swap.current"):
                report[field] = (root / field).read_text().strip()
            report["hup_count"] = sum(
                line.endswith(": reconfiguring")
                for line in (work / "error.log").read_text().splitlines()
            )
            assert report["hup_count"] == 2, report
        finally:
            result = subprocess.run(["docker", "rm", "-f", name], capture_output=True, text=True)
            if result.returncode:
                raise RuntimeError("could not remove own test container: " + result.stderr)
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
