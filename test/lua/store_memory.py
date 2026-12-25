"""Real OpenResty PUT/read regression, run on InstaBox under heavy.lock.

python3 test/lua/store_memory.py --output /data/results/store --rounds 1000 \
    --mode hosts --ids rotate --gc diagnostic --check-bounds

Use --lua-dir for an unchanged baseline. The driver runs outside the service
cgroup. Each invocation creates and removes its own network-isolated container.
"""
import argparse
from contextlib import closing
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import random
import socket
import subprocess
import sys
import time
import uuid

IMAGE = ("openresty/openresty:1.31.1.1-bookworm-fat@sha256:"
         "59eaa54c12021e799adbea1bc3acdf4097f9cac105f889e417d017deb263a755")
CHECKPOINTS = {1, 10, 18, 50, 100, 200, 287, 300, 500, 750, 900, 1000, 2000, 3000, 4000, 5000}


def node_count(catalogue):
    total = 0
    for crawler in catalogue:
        nodes = set()
        for cidr in crawler["cidrs"]:
            network = ipaddress.ip_network(cidr)
            address = int(network.network_address)
            for depth in range(1, network.prefixlen + 1):
                nodes.add((network.version, depth, address >> (network.max_prefixlen - depth)))
        total += len(nodes)
    return total


def catalogue():
    rng = random.Random(20261225)
    out = []
    base = int(ipaddress.IPv4Address("198.18.0.0"))
    for i in range(22):
        addresses = rng.sample(range(131072), 40 if i < 20 else 39)
        out.append({"id": "crawler-" + str(i), "tokens": ["synthetic-" + str(i)],
                    "cidrs": [str(ipaddress.IPv4Address(base + n)) + "/32" for n in addresses]})
    # Keep the production-sized trie count using only synthetic address space.
    for i in range(22):
        if node_count(out) >= 11844:
            break
        out[i]["cidrs"][-1] = "2001:db8::" + format(i + 1, "x") + "/128"
    excess = node_count(out) - 11844
    for crawler in out:
        for i, cidr in enumerate(crawler["cidrs"]):
            if excess <= 0:
                break
            network = ipaddress.ip_network(cidr)
            if network.version == 6:
                trim = min(excess, network.prefixlen - 32)
                crawler["cidrs"][i] = str(network.supernet(new_prefix=network.prefixlen - trim))
                excess -= trim
    assert node_count(out) == 11844
    assert sum(len(c["cidrs"]) for c in out) == 878
    return out


def document(revision, ids, crawlers):
    sites = []
    for i in range(1, 12):
        site = {
            "id": "s" + str(i) + ("g" + str(revision) if ids == "rotate" else ""),
            "cache_zone": "edgeweir_default",
            "domains": [{"name": "s" + str(i) + ".test"}],
            "origins": [{"id": "o", "scheme": "http", "address": "origin-" + str(revision) + ".test",
                         "port": 80, "weight": 1}],
            "cache_generation": str(revision),
            "certificate": {"cert_file": "cert-" + str(revision), "key_file": "key-" + str(revision)},
        }
        if i <= 3:
            site["protection"] = {"cc": {"site_qps": 100}}
        sites.append(site)
    return {"revision": str(revision), "cdn_id": "generation-" + str(revision),
            "origin_allowed_cidrs": ["10.0.0.0/8" if revision % 2 == 0 else "192.168.0.0/16"],
            "ai_crawlers": crawlers, "sites": sites}


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("localhost", timeout=30)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        # Resolve through a short directory fd so long result paths fit sun_path.
        directory = os.open(str(Path(self.path).parent), os.O_RDONLY | os.O_DIRECTORY)
        try:
            self.sock.connect("/proc/self/fd/" + str(directory) + "/" + Path(self.path).name)
        finally:
            os.close(directory)


def request(path, method, url, body=None):
    with closing(UnixHTTP(path)) as connection:
        connection.request(method, url, json.dumps(body) if body is not None else None,
                           {"Content-Type": "application/json"})
        response = connection.getresponse()
        content = response.read()
        assert response.status == 200, (response.status, content[:1000])
        return json.loads(content)


def matrix(args):
    assert args.baseline_lua_dir, "--matrix requires --baseline-lua-dir"
    args.output.mkdir(parents=True, exist_ok=False)
    variants = [
        ("hosts", "rotate", "on", "natural", 1000, 3),
        ("hosts", "rotate", "on", "diagnostic", 1000, 3),
        ("timer", "rotate", "on", "natural", 20, 3),
        ("hosts", "fixed", "on", "natural", 1000, 1),
        ("hosts", "fixed", "on", "diagnostic", 1000, 1),
        ("hosts", "rotate", "off", "natural", 1000, 1),
        ("cc", "fixed", "on", "diagnostic", 300, 1),
        ("put", "fixed", "on", "natural", 300, 1),
    ]
    results = []
    for mode, ids, cat, gc, rounds, repeats in variants:
        for repeat in range(1, repeats + 1):
            for label, lua in [("baseline", args.baseline_lua_dir), ("candidate", args.lua_dir)]:
                name = f"{mode}-{ids}-{cat}-{gc}-{repeat}-{label}"
                destination = args.output / name
                command = [
                    sys.executable, str(Path(__file__).resolve()), "--output", str(destination),
                    "--lua-dir", str(lua), "--image", args.image, "--rounds", str(rounds),
                    "--mode", mode, "--ids", ids, "--catalogue", cat, "--gc", gc,
                    "--memory-mib", str(args.memory_mib),
                ]
                if label == "candidate":
                    command.append("--check-bounds")
                with (args.output / (name + ".log")).open("w") as log:
                    code = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT).returncode
                result = {"name": name, "exit_code": code}
                path = destination / "samples.jsonl"
                samples = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
                if samples:
                    first, last = samples[0], samples[-1]
                    middle = next((s for s in samples if s["round"] == 100), first)
                    tail = next((s for s in samples if s["round"] == rounds // 2), samples[-2])
                    result.update({
                        "last_round": last["round"], "lua_mib": last["lua_kib"] / 1024,
                        "pss_mib": last["worker"]["Pss"] / 1024,
                        "private_dirty_mib": last["worker"]["Private_Dirty"] / 1024,
                        "service_mib": last["memory_current"] / 1048576,
                        "peak_mib": last["memory_peak"] / 1048576,
                        "lua_growth_since_reference_mib": (last["lua_kib"] - middle["lua_kib"]) / 1024,
                        "reference_round": middle["round"],
                        "lua_tail_mib_per_round": (
                            (last["lua_kib"] - tail["lua_kib"]) / 1024
                            / (last["round"] - tail["round"])
                        ) if len(samples) > 1 else None,
                    })
                results.append(result)
                (args.output / "summary.json").write_text(json.dumps(results, indent=2) + "\n")
                print(json.dumps(result), flush=True)
    assert all(result["exit_code"] == 0 for result in results), "matrix contains failed runs"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--lua-dir", type=Path, default=Path("lua"))
    parser.add_argument("--image", default=IMAGE)
    parser.add_argument("--memory-mib", type=int, default=2048)
    parser.add_argument("--matrix", action="store_true")
    parser.add_argument("--baseline-lua-dir", type=Path)
    parser.add_argument("--rounds", type=int, default=300)
    parser.add_argument("--mode", choices=["put", "cc", "hosts", "timer"], default="hosts")
    parser.add_argument("--ids", choices=["fixed", "rotate"], default="fixed")
    parser.add_argument("--catalogue", choices=["on", "off"], default="on")
    parser.add_argument("--gc", choices=["natural", "diagnostic"], default="natural")
    parser.add_argument("--interval", type=float, default=1.05)
    parser.add_argument("--check-bounds", action="store_true")
    args = parser.parse_args()
    assert args.rounds > 0
    if args.matrix:
        matrix(args)
        return
    args.output.mkdir(parents=True, exist_ok=False)
    output = args.output.resolve()
    tests = Path(__file__).resolve().parent
    name = "lowmem-store-" + uuid.uuid4().hex[:12]
    crawlers = catalogue() if args.catalogue == "on" else []
    config = """
user root;
worker_processes 1;
daemon off;
pid /work/nginx.pid;
error_log /work/error.log notice;
env STORE_MEMORY_MODE;
events { worker_connections 64; }
http {
  access_log off;
  client_body_buffer_size 256k;
  client_max_body_size 8m;
  lua_package_path '/t/?.lua;/lua/?.lua;;';
  lua_shared_dict edgeweir_sites 8m;
  lua_shared_dict edgeweir_meta 1m;
  lua_shared_dict edgeweir_cc 2m;
  lua_shared_dict edgeweir_bans 1m;
  init_worker_by_lua_block { require("store_memory").init() }
  server {
    listen unix:/work/control.sock;
    location / { content_by_lua_block { require("store_memory").handle() } }
  }
}
"""
    metadata = {key: str(value) if isinstance(value, Path) else value for key, value in vars(args).items()}
    metadata.update({"kernel": os.uname().release, "machine": os.uname().machine,
                     "crawler_count": len(crawlers), "cidr_count": sum(len(c["cidrs"]) for c in crawlers),
                     "trie_nodes": node_count(crawlers),
                     "thp": Path("/sys/kernel/mm/transparent_hugepage/enabled").read_text().strip(),
                     "driver_in_service_cgroup": False, "hup_count": 0,
                     "lua_sources": {
                         name: hashlib.sha256((args.lua_dir / "edgeweir" / name).read_bytes()).hexdigest()
                         for name in ("store.lua", "cc.lua", "aicrawl.lua", "expressions.lua")
                     }})
    (output / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")
    (output / "nginx.conf").write_text(config)
    samples = {}
    started = time.monotonic()
    try:
        subprocess.run(["docker", "run", "-d", "--name", name, "--network", "none",
                        "--cpus", "2", "--memory", str(args.memory_mib) + "m",
                        "--memory-swap", str(args.memory_mib) + "m",
                        "-e", "STORE_MEMORY_MODE=" + args.mode,
                        "-v", str(args.lua_dir.resolve()) + ":/lua:ro",
                        "-v", str(tests) + ":/t:ro", "-v", str(output) + ":/work",
                        args.image, "nginx", "-p", "/work/", "-c", "/work/nginx.conf"],
                       check=True, stdout=subprocess.DEVNULL)
        sock = output / "control.sock"
        deadline = time.monotonic() + 30
        while not sock.exists():
            assert time.monotonic() < deadline, "OpenResty startup timed out"
            time.sleep(0.05)
        identity = None
        with (output / "samples.jsonl").open("w") as raw:
            for revision in range(1, args.rounds + 1):
                result = request(sock, "PUT", "/v1/sites", document(revision, args.ids, crawlers))
                identity = identity or result["pid"]
                assert result["pid"] == identity, "worker restarted"
                if args.mode in ("cc", "hosts"):
                    value = request(sock, "GET", "/read?mode=" + args.mode + "&ids=" + args.ids
                                    + "&revision=" + str(revision))
                    assert value["pid"] == identity
                elif args.mode == "timer":
                    time.sleep(args.interval)
                    progress = request(sock, "GET", "/progress")
                    assert progress["pid"] == identity
                    assert progress["cc_revision"] == revision, progress
                if revision in CHECKPOINTS or revision == args.rounds:
                    sample = request(sock, "GET", "/sample?gc=" + args.gc)
                    assert sample["pid"] == identity
                    assert sample["memory_events"].get("oom_kill", 0) == 0, sample
                    assert sample["swap_current"] == 0
                    sample.update({"round": revision, "elapsed_seconds": time.monotonic() - started})
                    samples[revision] = sample
                    raw.write(json.dumps(sample) + "\n")
                    raw.flush()
                    print(json.dumps(sample), flush=True)
        if args.gc == "natural":
            # This separate end sample never changes the natural-GC time series.
            diagnostic = request(sock, "GET", "/sample?gc=diagnostic")
            assert diagnostic["pid"] == identity
            (output / "final-diagnostic.json").write_text(json.dumps(diagnostic) + "\n")
        if args.check_bounds and args.gc == "diagnostic":
            if 300 in samples:
                assert samples[300]["lua_kib"] < 20 * 1024, "300-round Lua heap bound"
            if 1000 in samples and 100 in samples:
                assert samples[1000]["lua_kib"] - samples[100]["lua_kib"] <= 10 * 1024, "1000-round growth bound"
        log = (output / "error.log").read_text()
        assert "[error]" not in log and "[alert]" not in log and "[emerg]" not in log, log[-3000:]
        assert "reconfiguring" not in log, "unexpected HUP"
        metadata["exit_code"] = 0
    except BaseException:
        metadata["exit_code"] = 1
        raise
    finally:
        subprocess.run(["docker", "rm", "--force", name], check=False, stdout=subprocess.DEVNULL)
        metadata["elapsed_seconds"] = time.monotonic() - started
        (output / "metadata.json").write_text(json.dumps(metadata, indent=2) + "\n")


if __name__ == "__main__":
    main()
