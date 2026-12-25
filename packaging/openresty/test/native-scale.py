#!/usr/bin/env python3
"""Synthetic native reload scale test. Run through native-scale.sh on InstaBox."""

import argparse
import hashlib
import http.client
import http.server
import json
import math
import os
from pathlib import Path
import platform
import re
import signal
import socket
import statistics
import subprocess
import threading
import time
import traceback


def read_numbers(path):
    return {parts[0].rstrip(":"): int(parts[1]) for line in path.read_text().splitlines()
            if len(parts := line.split()) >= 2 and parts[1].isdigit()}


def process_info(pid):
    root = Path("/proc") / str(pid)
    try:
        title = (root / "cmdline").read_bytes().split(b"\0", 1)[0]
        role = next((name for name in ("worker", "master", "cache manager", "cache loader")
                     if (name + " process").encode() in title), "precheck")
        rollup = read_numbers(root / "smaps_rollup")
        return dict(pid=int(pid), role=role, pss_kib=rollup.get("Pss"),
                    private_dirty_kib=rollup.get("Private_Dirty"),
                    pss_anon_kib=rollup.get("Pss_Anon"),
                    pss_file_kib=rollup.get("Pss_File"),
                    pss_shmem_kib=rollup.get("Pss_Shmem"))
    except (FileNotFoundError, ProcessLookupError):
        return None


def descendants(pid):
    result = []
    try:
        children = Path(f"/proc/{pid}/task/{pid}/children").read_text().split()
    except (FileNotFoundError, ProcessLookupError):
        return result
    for child in children:
        info = process_info(child)
        if info is not None:
            result.append(info)
        result.extend(descendants(child))
    return result


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * fraction) - 1)] if ordered else None


def summarize(work):
    results = []
    for case in sorted(work.glob("*/summary.json")):
        result = json.loads(case.read_text())
        samples = [json.loads(line) for line in (case.parent / "memory.jsonl").read_text().splitlines()]
        settled = [row for row in samples if row["phase"] == "settled"]
        tail = settled[len(settled) // 2:]

        def slope(key):
            values = [(row["generation"], row[key]) for row in tail]
            if len(values) < 2:
                return None
            xmean = statistics.mean(x for x, _ in values)
            ymean = statistics.mean(y for _, y in values)
            return sum((x - xmean) * (y - ymean) for x, y in values) / sum(
                (x - xmean) ** 2 for x, _ in values)

        result["observed_peak_bytes"] = max((row["current"] for row in samples), default=0)
        result["settled_last_bytes"] = settled[-1]["current"] if settled else None
        result["tail_slope_bytes_per_reload"] = slope("current")
        for key in ("anon", "file", "shmem", "kernel", "slab"):
            result[key + "_delta_bytes"] = (settled[-1]["stat"].get(key, 0)
                                           - settled[0]["stat"].get(key, 0)) if settled else None
        result["hup_p95_seconds"] = percentile([r["new_seconds"] for r in result["rounds"]], .95)
        result["old_exit_p95_seconds"] = percentile([r["old_exit_seconds"] for r in result["rounds"]], .95)
        probe_path = case.parent / "probe.jsonl"
        probe = [json.loads(line) for line in probe_path.read_text().splitlines()] if probe_path.exists() else []
        prechecks = {row["precheck_pid"] for row in result["rounds"]}
        parse = [row for row in probe if row["pid"] in prechecks]
        result["precheck_merges"] = sorted({row["merges"] for row in parse})
        result["precheck_merge_net_used_bytes_median"] = statistics.median(
            [row["merge_used_delta"] for row in parse]) if parse else None
        result["precheck_merge_seconds_median"] = statistics.median(
            [row["merge_ns"] / 1e9 for row in parse]) if parse else None
        results.append(result)
    output = dict(scope="synthetic native only, driver and origin included, not a whole-host budget",
                  allocation_scope="glibc net in-use delta around merge, not total allocated bytes",
                  cases=results)
    (work / "results.json").write_text(json.dumps(output, indent=2) + "\n")
    for row in results:
        print(json.dumps({key: value for key, value in row.items() if key != "rounds"}), flush=True)


def run(args):
    root = args.work.resolve()
    root.mkdir(mode=0o755, parents=True, exist_ok=False)
    os.chmod(root, 0o755)
    (root / "logs").mkdir()
    rules = root / "rules.conf"
    rule_lines = [
        "SecRuleEngine On", "SecRequestBodyAccess On", "SecResponseBodyAccess On",
        "SecResponseBodyMimeType text/plain", "SecResponseBodyLimit 1048576",
        "SecAuditEngine Off", "SecDebugLogLevel 0",
    ]
    if args.crs_dir:
        rule_lines.extend([
            f"SecUnicodeMapFile {args.unicode_map} 20127",
            f"Include {args.crs_dir}/crs-setup.conf",
            f"Include {args.crs_dir}/rules/*.conf",
        ])
        rule_lines.extend(
            f'SecRule ARGS:p1_noise "@rx ^p1_extra_{i:04d}$" '
            f'"id:{300000 + i},phase:2,pass,nolog"' for i in range(9))
    else:
        rule_lines.extend(
            f'SecRule ARGS:p1_noise "@rx ^p1_{i:04d}_(?:[A-Za-z0-9_-]{{1,24}})$" '
            f'"id:{300000 + i},phase:2,pass,nolog"' for i in range(849))
    rule_lines.append(
        'SecRule REQUEST_HEADERS:X-P1-Block "@streq yes" '
        '"id:390000,phase:1,deny,status:403,log,msg:\'synthetic native scale marker\'"')
    rules.write_text("\n".join(rule_lines) + "\n")
    origin_requests = [0]

    class Origin(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length", "0")))
            origin_requests[0] += 1
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", "7")
            self.end_headers()
            self.wfile.write(b"p1-safe")

        def log_message(self, *_):
            pass

    origin = http.server.HTTPServer(("127.0.0.1", 0), Origin)
    origin_thread = threading.Thread(target=origin.serve_forever, daemon=True)
    origin_thread.start()
    ports = []
    for _ in range(args.listeners):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
    environment = os.environ.copy()
    environment["LD_LIBRARY_PATH"] = str(args.artifact / "lib")
    if not args.no_probe:
        environment["LD_PRELOAD"] = str(args.probe)
        environment["P1_PROBE_LOG"] = str(root / "probe.jsonl")
    stage = [0, "startup"]
    stop = threading.Event()
    metrics_lock = threading.Lock()
    metrics = (root / "memory.jsonl").open("w")
    sampling_errors = []
    rounds = []
    master = None
    checks = 0

    def sample():
        row = dict(monotonic=time.monotonic(), generation=stage[0], phase=stage[1],
                   current=int((args.cgroup / "memory.current").read_text()),
                   peak=int((args.cgroup / "memory.peak").read_text()),
                   swap=int((args.cgroup / "memory.swap.current").read_text()),
                   stat=read_numbers(args.cgroup / "memory.stat"),
                   events=read_numbers(args.cgroup / "memory.events"),
                   psi=(args.cgroup / "memory.pressure").read_text(),
                   processes=descendants(os.getpid()))
        with metrics_lock:
            metrics.write(json.dumps(row, separators=(",", ":")) + "\n")
            metrics.flush()

    def sampler():
        while not stop.wait(.1):
            try:
                sample()
            except Exception as error:
                sampling_errors.append(repr(error))
                return

    thread = threading.Thread(target=sampler, daemon=True)
    thread.start()
    command = [str(args.artifact / "nginx"), "-p", str(root) + "/",
               "-c", str(root / "nginx.conf")]

    def configure(generation):
        stage[:] = [generation, "precheck"]
        servers = []
        for edge in range(args.servers):
            locations = "\n".join(
                f"location /l{index}/ {{ modsecurity_rules 'SecRequestBodyLimit {args.body_limit * (1 + index % args.body_tiers)}'; "
                f"proxy_pass http://127.0.0.1:{origin.server_port}; }}"
                for index in range(args.locations))
            names = " ".join(f"s{site}-{edge}.p1.invalid" for site in range(args.sites))
            servers.append(f"""
server {{
    {' '.join(f'listen 127.0.0.1:{port};' for port in ports)}
    server_name {names};
    add_header X-P1-Conf {generation} always;
    add_header X-P1-Rule $modsecurity_triggered_rules always;
    {locations}
}}""")
        (root / "nginx.conf").write_text(f"""
load_module {args.artifact / 'ngx_http_modsecurity_module.so'};
daemon off;
master_process on;
worker_processes 1;
worker_shutdown_timeout 30s;
pid {root}/nginx.pid;
error_log {root}/error.log notice;
events {{ worker_connections 128; }}
http {{
    access_log off;
    server_names_hash_max_size 4096;
    client_body_temp_path {root}/client;
    proxy_temp_path {root}/proxy;
    client_max_body_size 32m;
    modsecurity on;
    modsecurity_rules_file {rules};
    {''.join(servers)}
}}""")
        start = time.monotonic()
        with (root / f"precheck-{generation}.log").open("w") as log:
            child = subprocess.Popen(command + ["-t"], env=environment, stdout=log, stderr=log)
            code = child.wait(timeout=60)
        assert code == 0, ("precheck", generation, code)
        logs = (root / f"precheck-{generation}.log").read_text()
        for path in (root / "error.log", root / "logs/error.log"):
            if path.exists():
                logs += path.read_text()
        loaded = re.search(rf"{child.pid}#{child.pid}:.*rules loaded inline/local/remote: (\d+)/(\d+)/(\d+)",
                           logs)
        assert loaded is not None and tuple(map(int, loaded.groups())) == (0, 850, 0), (
            "expected 849 local rules plus marker", loaded.groups() if loaded else None)
        sample()
        return dict(precheck_pid=child.pid, precheck_exit=code,
                    precheck_seconds=time.monotonic() - start)

    def request(generation, site=0, edge=0, blocked=False, port=None, location=0):
        nonlocal checks
        connection = http.client.HTTPConnection("127.0.0.1", port or ports[0], timeout=5)
        before = origin_requests[0]
        try:
            connection.request("POST", f"/l{location}/", "p1=safe",
                               {"Host": f"s{site}-{edge}.p1.invalid",
                                "Content-Type": "application/x-www-form-urlencoded",
                                "X-P1-Block": "yes" if blocked else "no"})
            response = connection.getresponse()
            body = response.read()
            assert response.getheader("X-P1-Conf") == str(generation), (
                "generation", generation, response.status, dict(response.headers))
            assert response.status == (403 if blocked else 200), (generation, response.status, body)
            if blocked:
                assert "390000" in response.getheader("X-P1-Rule", ""), dict(response.headers)
                assert origin_requests[0] == before, "blocked request reached origin"
            else:
                assert body == b"p1-safe", body
            checks += 1
        finally:
            connection.close()

    def workers():
        return {row["pid"] for row in descendants(master.pid) if row["role"] == "worker"}

    def master_trim_calls():
        path = root / "probe.jsonl"
        if not path.exists():
            return 0
        rows = [json.loads(line) for line in path.read_text().splitlines() if line.endswith("}")]
        return max((row.get("trim_calls", 0) for row in rows if row["pid"] == master.pid), default=0)

    code = 1
    failure = None
    rollback = None
    try:
        initial = configure(0)
        output = (root / "nginx-stderr.log").open("w")
        master = subprocess.Popen(command, env=environment, stdout=output, stderr=output)
        deadline = time.monotonic() + 15
        while True:
            try:
                request(0)
                assert workers()
                break
            except (OSError, AssertionError):
                if master.poll() is not None or time.monotonic() >= deadline:
                    raise
                time.sleep(.02)
        for generation in range(1, args.reloads + 1):
            old = workers()
            assert old, "no live worker before HUP"
            result = configure(generation)
            stage[:] = [generation, "hup"]
            start = time.monotonic()
            master.send_signal(signal.SIGHUP)
            deadline = start + 35
            while True:
                try:
                    request(generation)
                    new = workers() - old
                    assert new
                    break
                except (OSError, AssertionError):
                    if master.poll() is not None or time.monotonic() >= deadline:
                        raise
                    time.sleep(.02)
            new_at = time.monotonic()
            while any(Path(f"/proc/{pid}").exists() for pid in old):
                assert time.monotonic() < deadline, ("old workers did not exit", sorted(old))
                time.sleep(.02)
            exited_at = time.monotonic()
            exit_log = (root / "error.log").read_text()
            exit_codes = {}
            for pid in old:
                match = re.search(rf"worker process {pid} exited with code (\d+)", exit_log)
                assert match is not None and int(match[1]) == 0, ("worker exit", pid)
                exit_codes[str(pid)] = int(match[1])
            for edge in range(args.servers):
                for site in range(args.sites):
                    for location in range(args.locations):
                        request(generation, site, edge, location=location)
                request(generation, 0, edge, blocked=True)
            for port in ports[1:]:
                request(generation, port=port)
            time.sleep(.2)
            # Diagnostic output is not a service cache. Return its clean file pages.
            for log_path in (root / "error.log", root / "memory.jsonl", root / "probe.jsonl"):
                if not log_path.exists():
                    continue
                with log_path.open("rb") as log:
                    os.fsync(log.fileno())
                    os.posix_fadvise(log.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
            result.update(generation=generation, master_pid=master.pid,
                          old_workers=sorted(old), new_workers=sorted(new),
                          old_exit_codes=exit_codes,
                          new_seconds=new_at - start, old_exit_seconds=exited_at - new_at)
            rounds.append(result)
            stage[:] = [generation, "settled"]
            sample()
            stage[1] = "between"
            print(json.dumps(result), flush=True)
        assert not sampling_errors, sampling_errors
        if args.check_rollback:
            good = (root / "nginx.conf").read_text()
            old = workers()
            (root / "nginx.conf").write_text(good + "\np1_intentional_invalid_directive on;\n")
            with (root / "rejected-precheck.log").open("w") as log:
                rejected = subprocess.run(command + ["-t"], env=environment,
                                          stdout=log, stderr=log, timeout=60)
            assert rejected.returncode != 0
            trim_before = master_trim_calls()
            offset = (root / "error.log").stat().st_size
            master.send_signal(signal.SIGHUP)
            deadline = time.monotonic() + 10
            while "p1_intentional_invalid_directive" not in (root / "error.log").read_text()[offset:]:
                assert master.poll() is None and time.monotonic() < deadline, "failed HUP not observed"
                time.sleep(.02)
            request(args.reloads)
            assert workers() == old, "failed HUP replaced healthy workers"
            assert master_trim_calls() == trim_before, "trim ran for a rejected candidate"
            (root / "nginx.conf").write_text(good)
            rollback = dict(rejected_precheck_exit=rejected.returncode,
                            retained_workers=sorted(old), master_trim_before=trim_before,
                            master_trim_after=master_trim_calls(), serving_generation=args.reloads)
        assert int((args.cgroup / "memory.swap.current").read_text()) == 0
        assert read_numbers(args.cgroup / "memory.events").get("oom_kill", 0) == 0
        code = 0
    except Exception:
        failure = traceback.format_exc()
        print(failure, flush=True)
    finally:
        stage[1] = "shutdown"
        shutdown = None
        if master is not None:
            if master.poll() is None:
                master.send_signal(signal.SIGQUIT)
            try:
                shutdown = master.wait(timeout=35)
            except subprocess.TimeoutExpired:
                master.kill()
                shutdown = master.wait()
            if shutdown != 0:
                code = 1
            output.close()
        sample()
        stop.set()
        thread.join()
        metrics.close()
        origin.shutdown()
        origin.server_close()
        observed_master_trims = master_trim_calls() if master is not None else 0
        if not args.no_probe:
            expected_trims = len(rounds) if args.expect_master_trim else 0
            if observed_master_trims != expected_trims:
                code = 1
                failure = (failure or "") + (
                    f"\nmaster trims {observed_master_trims}, expected {expected_trims}")
        digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
        result = dict(exit_code=code, failure=failure, completed=len(rounds),
                      rollback=rollback,
                      observed_master_trims=observed_master_trims,
                      expect_master_trim=args.expect_master_trim,
                      requested=args.reloads, checks=checks, shutdown_exit=shutdown,
                      sites=args.sites, edge_servers=args.servers,
                      listeners_per_server=args.listeners, locations_per_server=args.locations,
                      generated_locations=args.servers * args.locations,
                      local_rules=849, ruleset="CRS" if args.crs_dir else "synthetic",
                      crs_rules=840 if args.crs_dir else 0,
                      synthetic_rules=9 if args.crs_dir else 849,
                      body_tiers=args.body_tiers,
                      probe_enabled=not args.no_probe,
                      marker_rule=390000, body_limit=args.body_limit,
                      platform=platform.platform(), libc=platform.libc_ver(),
                      thp=Path("/sys/kernel/mm/transparent_hugepage/enabled").read_text().strip(),
                      hashes={name: digest(args.artifact / name) for name in (
                          "nginx", "ngx_http_modsecurity_module.so", "lib/libmodsecurity.so.3.0.19")},
                      cgroup_max=(args.cgroup / "memory.max").read_text().strip(),
                      cgroup_peak=int((args.cgroup / "memory.peak").read_text()),
                      cgroup_events=read_numbers(args.cgroup / "memory.events"),
                      sampling_errors=sampling_errors, initial_precheck=locals().get("initial"),
                      rounds=rounds)
        (root / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    return code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--artifact", type=Path)
    parser.add_argument("--probe", type=Path)
    parser.add_argument("--cgroup", type=Path)
    parser.add_argument("--reloads", type=int, default=42)
    parser.add_argument("--sites", type=int, default=12)
    parser.add_argument("--servers", type=int, default=24)
    parser.add_argument("--listeners", type=int, default=1)
    parser.add_argument("--locations", type=int, default=4)
    parser.add_argument("--body-limit", type=int, default=1048576)
    parser.add_argument("--body-tiers", type=int, default=1)
    parser.add_argument("--crs-dir", type=Path)
    parser.add_argument("--unicode-map", type=Path)
    parser.add_argument("--no-probe", action="store_true")
    parser.add_argument("--check-rollback", action="store_true")
    parser.add_argument("--expect-master-trim", action="store_true")
    parser.add_argument("--summarize", action="store_true")
    args = parser.parse_args()
    if args.summarize:
        summarize(args.work)
        return 0
    if any(value <= 0 for value in (args.reloads, args.sites, args.servers, args.listeners,
                                    args.locations, args.body_limit, args.body_tiers)):
        parser.error("scale values must be positive")
    if not all((args.artifact, args.probe, args.cgroup)):
        parser.error("--artifact, --probe and --cgroup are required for a run")
    return run(args)


if __name__ == "__main__":
    raise SystemExit(main())
