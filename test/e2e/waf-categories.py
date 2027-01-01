#!/usr/bin/env python3
"""Run TestWAFCategoryFixture on Linux in a loopback-only network namespace."""
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import re
import signal
import socket
import statistics
import subprocess
import time

root = Path(os.environ["EDGEWEIR_WAF_DIR"])
command = [os.environ["NG"], "-p", str(root / "nginx") + "/", "-g", "daemon off;"]
live = root / "live.conf"
xss = "a=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
sql = "b=1%27%20OR%20%271%27%3D%271"
mix = xss + "&" + sql
checks = 0


class Control(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(3)
        self.sock.connect(str(root / "control.sock"))


def control(method, path, body=None):
    c = Control("local")
    try:
        c.request(method, "/v1/" + path, body, {"Content-Type": "application/json"})
        r = c.getresponse()
        data = r.read()
        assert r.status == 200, (path, r.status, data[:200])
        return json.loads(data)
    finally:
        c.close()


def install(stage):
    conf = (root / (stage + ".conf")).read_text()
    conf = conf.replace("log_format fixture '$host ", "log_format fixture '$server_port $host ")
    candidate = root / "candidate.conf"
    candidate.write_text(conf)
    subprocess.run(command + ["-c", str(candidate), "-t"], check=True)
    candidate.replace(live)
    return re.search(r'conf_id = "(\w+)"', conf)[1]


def activate(stage, generation=None):
    start = time.monotonic()
    if generation is None:
        generation = install(stage)
        master.send_signal(signal.SIGHUP)
    while True:
        assert master.poll() is None and time.monotonic() - start < 15, stage
        try:
            if control("GET", "status")["conf_id"] == generation:
                break
        except OSError:
            pass
        time.sleep(.02)
    doc = json.loads((root / (stage + ".json")).read_bytes())
    # The fixture constructs the Plan directly, so supply the origin defaults.
    for site in doc["sites"]:
        site.update(tries=1, load_balance="weighted_random",
                    conn=dict(connect_timeout_ms=2000, read_timeout_ms=3000, send_timeout_ms=3000))
    control("PUT", "sites", json.dumps(doc))
    assert control("GET", "status")["content_hash"] == stage
    print(stage, generation, "activation_ms", round(1000*(time.monotonic()-start), 1), flush=True)
    time.sleep(.4)


def request(site, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", 18080, timeout=5)
    h = {"Host": site+".test", "User-Agent": "fixture", "Accept": "*/*"}
    if body is not None:
        h["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        c.request("GET" if body is None else "POST", path, body, {**h, **(headers or {})})
        r = c.getresponse()
        r.read()
        return r.status, r.getheader("X-Cache")
    finally:
        c.close()


def check(site, path, status=None, body=None, headers=None):
    global checks
    log = root / "access.log"
    offset = log.stat().st_size
    result = request(site, path, body, headers)
    if status is not None:
        assert result[0] == status, (site, path, result, status)
    # Public and origin-layer requests share the log. Wait for the public
    # request's log phase, which can run after the client reads the reply.
    deadline = time.monotonic()+2
    while True:
        rows = [s.split() for s in log.read_bytes()[offset:].decode().splitlines()]
        if rows and rows[-1][:3] == ["18080", site+".test", str(result[0])]:
            row = rows[-1][1:]
            break
        assert time.monotonic() < deadline, (site, path, rows)
        time.sleep(.005)
    ids = [] if row[3] == "-" else list(map(int, row[3].split(",")))
    checks += 1
    return result[0], row[2], ids, result[1]


def vectors():
    return [check(s, p)[:3] for s in ("a", "ab", "pl3", "pl4", "detect", "off")
            for p in ("/", "/?"+sql, "/?"+xss, "/?"+mix, "/except?"+sql,
                      "/target?"+sql, "/?q=!!!!!!!!", "/?q=!!!")]


def usage():
    children = Path(f"/proc/{master.pid}/task/{master.pid}/children").read_text().split()
    cpu, pss = 0, 0
    for pid in [master.pid, *children]:
        proc = Path(f"/proc/{pid}")
        cpu += sum(map(int, (proc/"stat").read_text().rsplit(")", 1)[1].split()[11:13]))
        pss += int(re.search(r"(?m)^Pss:\s+(\d+)", (proc/"smaps_rollup").read_text())[1])
    return 1000*cpu/os.sysconf("SC_CLK_TCK"), pss


def benchmark(stage):
    for _ in range(20):
        assert request("a", "/cache")[0] == 200
    before, _ = usage()
    samples = []
    for _ in range(400):
        start = time.perf_counter_ns()
        assert request("a", "/cache") == (200, "HIT")
        samples.append((time.perf_counter_ns()-start)/1e6)
    after, pss = usage()
    print(stage, "400 HIT cpu_ms", after-before, "pss_KiB", pss, "p50/p95_ms",
          round(statistics.median(samples), 3), round(sorted(samples)[379], 3), flush=True)


def exercise():
    initial = vectors()
    assert 942431 in initial[22][2] and 942432 in initial[31][2], initial[16:32]
    assert initial[4][0] == initial[5][0] == 200
    attr = "/?q=%7B%7Bname%7D%7D"
    assert 941380 in check("pl3", attr)[2]
    activate("empty")
    assert vectors() == initial
    benchmark("baseline")
    activate("categories")
    benchmark("categories")
    assert check("pl3", "/?q=!!!!!!!!")[:3] == initial[22]
    assert check("pl4", "/?q=!!!")[:3] == initial[31]
    assert 941380 not in check("pl3", attr)[2]
    assert 941380 not in check("strict", attr)[2]
    control("POST", "stats/drain", '{"all":true}')
    a = check("a", "/?"+xss, 200)
    b = check("a", "/?"+sql, 403)
    both = check("a", "/?"+mix, 403)
    print("A, B, A+B", a, b, both, flush=True)
    assert 941100 in a[2] and 942100 in b[2] and {941100, 942100, 949110} <= set(both[2])
    stats = control("POST", "stats/drain", '{"all":true}')["stats"]
    print("counters", [(r.get("waf_categories"), r.get("waf_blocked")) for r in stats], flush=True)
    assert sum(r.get("waf_blocked", 0) for r in stats) == 2
    for name, field in (("xss","observed"), ("sqli","scored")):
        assert sum(r["waf_categories"].get(name, {}).get(field, 0) for r in stats) == 2
    assert 942430 in check("strict", "/?q=!!!!!!!!!!!!", 403)[2]
    assert 942430 not in check("a", "/?q=!!!!!!!!!!!!", 200)[2]
    assert 942100 in check("threshold", "/?"+mix, 200)[2]
    for vector in (xss, sql, mix):
        status, blocked, ids, _ = check("detect", "/?"+vector, 200)
        assert ids and blocked == "0"
    assert not check("off", "/?"+mix, 200)[2]
    assert 942100 in check("all", "/?"+mix, 200)[2]
    assert 913100 in check("all", "/", 200, headers={"User-Agent":"Nikto"})[2]
    assert 942100 not in check("a", "/except?"+sql, 200)[2]
    check("a", "/except-more?"+sql, 403)
    assert 942100 not in check("a", "/target?"+sql, 200)[2]
    check("a", "/target?"+sql.replace("b=", "c="), 403)
    check("a", "/target?"+sql+"&"+sql.replace("b=", "c="), 403)
    check("body", "/body", 403, sql)
    check("body", "/body", 200, "v="+"a"*80+"&"+sql)
    check("nobody", "/body", 200, sql)
    check("nobody", "/?"+sql, 403, "q=ok")
    check("a", "/body", 400, "{bad", {"Content-Type":"application/json"})
    check("detect", "/body", 200, "{bad", {"Content-Type":"application/json"})
    check("a", "/?"+sql, 403, headers={"X-Edgeweir-Waf":"ab;detect;1;5"})
    ref = {"Referer": "https://fixture.test/?v=<script>alert(1)</script>"}
    assert check("a", "/cache", 200, headers=ref)[3] == "HIT"
    check("ab", "/cache", 200)
    check("ab", "/cache", 403, headers=ref)
    assert not check("grpc", "/service/Call?"+sql, 200, "", {"Content-Type":"application/grpc"})[2]
    check("grpc", "/service/Call?"+sql, 403)
    cases = [("a", xss, 200), ("a", sql, 403), ("ab", xss, 403), ("ab", sql, 200)] * 50
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda x: request(x[0], "/?"+x[1])[0], cases))
    assert results == [case[2] for case in cases]
    broken = root / "invalid.conf"
    broken.write_text(live.read_text() + "\ninvalid_directive;\n")
    assert subprocess.run(command + ["-c", str(broken), "-t"], capture_output=True).returncode != 0
    check("a", "/?"+mix, 403)
    check("a", "/?"+xss, 200)
    activate("rollback")
    assert vectors() == initial
    benchmark("rollback")
    print("PASS", checks, "checks +", len(cases), "concurrent, origin requests",
          len((root/"origin.log").read_text().splitlines()))


probe = subprocess.check_output(command + ["-c", str(root / "probe.conf")])
assert probe == b"edgeweir-ffi-ok\n"
first = install("baseline")
with (root / "runtime.log").open("w") as output:
    master = subprocess.Popen(command + ["-c", str(live)], stdout=output, stderr=output)
    try:
        activate("baseline", first)
        exercise()
    finally:
        if master.poll() is None:
            master.send_signal(signal.SIGQUIT)
        assert master.wait(timeout=30) == 0
