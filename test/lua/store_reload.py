"""287 real hot updates, nginx -t, TLS ticket rotation and HUP with L4 enabled.

Run on InstaBox under heavy.lock, using existing images and synthetic material.
python3 test/lua/store_reload.py --baseline-lua-dir baseline/lua \
    --output /data/results/store-reload --repeats 3
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import uuid

from store_memory import IMAGE, catalogue, document, request


PROBE = r"""
use strict; use warnings; use JSON::PP; use Time::HiRes qw(time sleep);
$| = 1;
sub read_file {
  my ($path) = @_; open my $f, '<', $path or return '';
  local $/; return <$f>;
}
sub metrics {
  my ($path) = @_; my $text = read_file($path); my %out;
  while ($text =~ /^(\w+):?\s+(\d+)/mg) { $out{$1} = 0 + $2; }
  return \%out;
}
while (!-e '/work/stop-probe') {
  my @processes;
  for my $path (glob '/proc/[0-9]*') {
    my ($pid) = $path =~ /(\d+)$/;
    my $cmd = read_file("$path/cmdline");
    my $role;
    if ($cmd =~ /^nginx: (master|worker|cache manager|cache loader)/) { $role = $1; }
    elsif ($cmd =~ m{^(?:[^\0]*/)?nginx\0} && $cmd =~ /\0-t\0/) { $role = 'precheck'; }
    next unless $role;
    push @processes, { pid => 0 + $pid, role => $role,
      memory => metrics("$path/smaps_rollup") };
  }
  print encode_json({
    time => time(), processes => \@processes, sampler_pid => $$,
    memory_current => 0 + read_file('/sys/fs/cgroup/memory.current'),
    memory_peak => 0 + read_file('/sys/fs/cgroup/memory.peak'),
    memory_stat => metrics('/sys/fs/cgroup/memory.stat'),
    memory_events => metrics('/sys/fs/cgroup/memory.events'),
    memory_pressure => read_file('/sys/fs/cgroup/memory.pressure'),
    swap_current => 0 + read_file('/sys/fs/cgroup/memory.swap.current'),
    swap_max => read_file('/sys/fs/cgroup/memory.swap.max'),
  }), "\n";
  sleep(-e '/work/fast-probe' ? 0.001 : 0.025);
}
"""


def command(*args, timeout=40):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT, timeout=timeout).strip()


def wait_for(function, timeout=35):
    deadline = time.monotonic() + timeout
    while True:
        result = function()
        if result:
            return result
        assert time.monotonic() < deadline, "condition timed out"
        time.sleep(0.02)


def tls_request(path, context, session=None, generation=None):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(10)
    directory = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
    try:
        connection.connect("/proc/self/fd/" + str(directory) + "/" + path.name)
    finally:
        os.close(directory)
    with context.wrap_socket(connection, server_hostname="synthetic.test", session=session) as stream:
        stream.sendall(b"GET /generation HTTP/1.1\r\nHost: synthetic.test\r\nConnection: close\r\n\r\n")
        response = b""
        while True:
            data = stream.recv(4096)
            if not data:
                break
            response += data
        assert response.startswith(b"HTTP/1.1 200"), response
        if generation is not None:
            assert ("generation-" + str(generation)).encode() in response, response
        return stream.session, stream.session_reused


def configuration(generation):
    return """
user root;
worker_processes 1;
worker_shutdown_timeout 30s;
daemon off;
pid /work/nginx.pid;
error_log /work/error.log notice;
events { worker_connections 128; }
http {
  access_log off;
  client_body_buffer_size 256k;
  client_max_body_size 8m;
  client_body_temp_path /tmp/client-body;
  proxy_temp_path /tmp/proxy;
  fastcgi_temp_path /tmp/fastcgi;
  uwsgi_temp_path /tmp/uwsgi;
  scgi_temp_path /tmp/scgi;
  lua_package_path '/t/?.lua;/lua/?.lua;;';
  lua_shared_dict edgeweir_sites 8m;
  lua_shared_dict edgeweir_meta 1m;
  lua_shared_dict edgeweir_cc 2m;
  lua_shared_dict edgeweir_bans 1m;
  server {
    listen unix:/work/control.sock;
    location = /generation {
      content_by_lua_block { ngx.say(require("cjson").encode({
        conf_id = GENERATION, pid = ngx.worker.pid() })) }
    }
    location / { content_by_lua_block { require("store_memory").handle() } }
  }
  server {
    listen unix:/work/tls.sock ssl;
    ssl_certificate /work/cert.pem;
    ssl_certificate_key /work/key.pem;
    ssl_protocols TLSv1.2;
    ssl_session_cache none;
    ssl_session_tickets on;
    ssl_session_timeout 1h;
    ssl_session_ticket_key /work/ticket-GENERATION;
    ssl_session_ticket_key /work/ticket-PREVIOUS;
    location /generation { return 200 "generation-GENERATION"; }
  }
}
stream {
  lua_package_path '/lua/?.lua;;';
  lua_shared_dict edgeweir_l4 1m;
  lua_shared_dict edgeweir_l4_state 1m;
  lua_shared_dict edgeweir_l4_stats 1m;
  init_worker_by_lua_block { require("edgeweir.l4").init_worker() }
  server {
    listen 127.0.0.1:18080;
    content_by_lua_block { ngx.say("synthetic L4") }
  }
}
""".replace("GENERATION", str(generation)).replace("PREVIOUS", str(generation - 1))


def run_case(args, lua, folder):
    folder.mkdir()
    result = {
        "exit_code": 1, "rounds": 287, "hup_count": 0, "l4_enabled": True,
        "gc": "natural", "image": args.image, "kernel": os.uname().release,
        "cpus": 2, "memory_limit_mib": 2048, "driver_in_service_cgroup": False,
        "probe_interval_seconds": 0.025,
        "precheck_probe_interval_seconds": 0.001,
        "probe_in_service_cgroup": True,
        "lua_sources": {name: hashlib.sha256((lua / "edgeweir" / name).read_bytes()).hexdigest()
                        for name in ("store.lua", "cc.lua", "l4.lua")},
        "stages": [],
    }
    name = "lowmem-store-reload-" + uuid.uuid4().hex[:10]
    tests = Path(__file__).resolve().parent
    process, thread = None, None
    timeline = []
    with tempfile.TemporaryDirectory(prefix="run-", dir=folder) as temporary:
        runtime = Path(temporary).resolve()
        control = runtime / "control.sock"
        try:
            for generation in range(3):
                (runtime / ("ticket-" + str(generation))).write_bytes(os.urandom(80))
            (runtime / "nginx.conf").write_text(configuration(1))
            command("docker", "run", "-d", "--name", name, "--network", "none",
                    "--cpus", "2", "--memory", "2048m", "--memory-swap", "2048m",
                    "-v", str(lua.resolve()) + ":/lua:ro",
                    "-v", str(tests) + ":/t:ro", "-v", str(runtime) + ":/work",
                    args.image, "sh", "-c",
                    "openssl req -x509 -newkey rsa:2048 -nodes -keyout /work/key.pem "
                    "-out /work/cert.pem -days 1 -subj /CN=synthetic.test >/work/cert.log 2>&1 "
                    "&& exec nginx -p /work/ -c /work/nginx.conf")
            wait_for(control.exists)
            process = subprocess.Popen(["docker", "exec", name, "perl", "-e", PROBE],
                                       stdout=subprocess.PIPE, stderr=(folder / "probe.stderr").open("w"),
                                       text=True)

            def collect():
                with (folder / "process-memory.jsonl").open("w") as log:
                    for line in process.stdout:
                        log.write(line)
                        log.flush()
                        timeline.append(json.loads(line))

            thread = threading.Thread(target=collect, daemon=True)
            thread.start()
            wait_for(lambda: timeline)
            original = request(control, "GET", "/generation")
            old_pid = original["pid"]
            assert original["conf_id"] == 1
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.maximum_version = ssl.TLSVersion.TLSv1_2
            session, reused = tls_request(runtime / "tls.sock", context)
            assert not reused and session.has_ticket, "TLS fixture did not issue a ticket"
            _, reused = tls_request(runtime / "tls.sock", context, session)
            assert reused, "original TLS ticket did not resume"
            crawlers = catalogue()
            with (folder / "hot-update-samples.jsonl").open("w") as samples:
                for revision in range(1, 288):
                    pushed = request(control, "PUT", "/v1/sites", document(revision, "rotate", crawlers))
                    assert pushed["pid"] == old_pid
                    checked = request(control, "GET", "/read?mode=hosts&ids=rotate&revision=" + str(revision))
                    assert checked["pid"] == old_pid
                    if revision in (1, 10, 50, 100, 200, 287):
                        sample = request(control, "GET", "/sample?gc=natural")
                        sample["round"] = revision
                        samples.write(json.dumps(sample) + "\n")

            def stage(label):
                row = {"stage": label, "time": time.time(), "probe": timeline[-1],
                       "worker": request(control, "GET", "/sample?gc=natural")}
                result["stages"].append(row)

            stage("before-precheck")
            candidate = runtime / "nginx.next"
            candidate.write_text(configuration(2))
            (runtime / "fast-probe").touch()
            result["precheck_start"] = time.time()
            result["precheck_output"] = command("docker", "exec", name, "nginx", "-t",
                                               "-p", "/work/", "-c", "/work/nginx.next")
            result["precheck_seconds"] = time.time() - result["precheck_start"]
            result["precheck_exit_code"] = 0
            (runtime / "fast-probe").unlink()
            stage("after-precheck")
            os.replace(candidate, runtime / "nginx.conf")
            result["hup_time"] = time.time()
            command("docker", "kill", "--signal", "HUP", name)
            result["hup_count"] = 1

            def new_worker():
                value = request(control, "GET", "/generation")
                return value if value["conf_id"] == 2 and value["pid"] != old_pid else None

            new = wait_for(new_worker)
            result["new_worker_time"] = time.time()
            result["old_worker_pid"], result["new_worker_pid"] = old_pid, new["pid"]
            stage("new-worker-ready")
            request(control, "GET", "/read?mode=hosts&ids=rotate&revision=287")
            wait_for(lambda: timeline[-1]["time"] > result["new_worker_time"]
                     and all(p["pid"] != old_pid for p in timeline[-1]["processes"]))
            result["old_worker_exit_time"] = time.time()
            result["old_worker_exit_after_ready_seconds"] = (
                result["old_worker_exit_time"] - result["new_worker_time"])
            stage("old-worker-exited")
            _, reused = tls_request(runtime / "tls.sock", context, session, generation=2)
            assert reused, "previous TLS ticket failed after rotation"
            fresh_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            fresh_context.check_hostname = False
            fresh_context.verify_mode = ssl.CERT_NONE
            fresh_context.maximum_version = ssl.TLSVersion.TLSv1_2
            fresh, reused = tls_request(runtime / "tls.sock", fresh_context, generation=2)
            assert not reused and fresh.has_ticket, "new TLS ticket"
            _, reused = tls_request(runtime / "tls.sock", fresh_context, fresh, generation=2)
            assert reused, "new TLS ticket did not resume"
            result["tls_previous_resumed"] = result["tls_new_resumed"] = True
            time.sleep(0.25)
            stage("stable")
            assert not any(s["memory_events"].get("oom_kill", 0) or s["swap_current"] for s in timeline)
            log = (runtime / "error.log").read_text()
            assert log.count("SIGHUP") == 1 and log.count(": reconfiguring\n") == 1, log
            assert "[error]" not in log and "[alert]" not in log and "[emerg]" not in log, log
            assert "exited on signal" not in log and "exited with code" in log, log
            result["peak_bytes"] = max(s["memory_peak"] for s in timeline)
            result["stable_bytes"] = result["stages"][-1]["probe"]["memory_current"]
            result["precheck_observed"] = any(
                p["role"] == "precheck" for s in timeline for p in s["processes"])
            result["exit_code"] = 0
        except BaseException as exc:
            result["error"] = str(exc)
            raise
        finally:
            (runtime / "stop-probe").touch()
            if thread:
                thread.join(timeout=10)
            if process:
                process.wait(timeout=10)
            if (runtime / "error.log").exists():
                shutil.copyfile(runtime / "error.log", folder / "error.log")
            (folder / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
            try:
                command("docker", "exec", name, "nginx", "-p", "/work/", "-c", "/work/nginx.conf",
                        "-s", "quit")
                command("docker", "wait", name)
                command("docker", "rm", name)
            except subprocess.CalledProcessError:
                command("docker", "rm", "--force", name)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-lua-dir", type=Path, required=True)
    parser.add_argument("--lua-dir", type=Path, default=Path("lua"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--image", default=IMAGE)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    results = []
    for repeat in range(1, args.repeats + 1):
        for label, lua in (("baseline", args.baseline_lua_dir), ("candidate", args.lua_dir)):
            result = run_case(args, lua, args.output / (label + "-" + str(repeat)))
            results.append({"variant": label, "repeat": repeat, **result})
            (args.output / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
            print(json.dumps({"variant": label, "repeat": repeat, "exit_code": result["exit_code"],
                              "peak_mib": result["peak_bytes"] / 1048576,
                              "stable_mib": result["stable_bytes"] / 1048576,
                              "old_worker_exit_seconds": result["old_worker_exit_after_ready_seconds"],
                              "precheck_observed": result["precheck_observed"]}), flush=True)


if __name__ == "__main__":
    main()
