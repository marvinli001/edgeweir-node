#!/usr/bin/env python3
"""Summarize the isolated native fixture without inferring Node performance."""

import json
from pathlib import Path
import statistics
import sys


def memory(record):
    return int(record["cgroup"]["memory.current"])


def main():
    root = Path(sys.argv[1])
    runs = []
    for path in sorted(root.glob("waf-*-*-isolated.jsonl")):
        samples = [json.loads(line) for line in path.read_text().splitlines()]
        settled = {s["conf_id"]: s for s in samples if s["stage"] == "settled"}
        if not settled:
            continue
        ordered = [settled[key] for key in sorted(settled)]
        latter = ordered[len(ordered) // 2:]
        mean_x = statistics.mean(s["conf_id"] for s in latter)
        mean_y = statistics.mean(memory(s) for s in latter)
        variance = sum((s["conf_id"] - mean_x) ** 2 for s in latter)
        slope = sum((s["conf_id"] - mean_x) * (memory(s) - mean_y) for s in latter) / variance
        final = ordered[-1]
        def components(record):
            return {key: int(value) for key, value in
                    (line.split() for line in record["cgroup"]["memory.stat"].splitlines())}
        first_stat, final_stat = components(ordered[0]), components(final)
        runs.append({
            "file": path.name,
            "rounds": len(ordered),
            "memory_peak_MiB": max(int(s["cgroup"]["memory.peak"]) for s in samples) / 2**20,
            "first_settled_MiB": memory(ordered[0]) / 2**20,
            "final_settled_MiB": memory(final) / 2**20,
            "latter_slope_KiB_per_reload": slope / 1024,
            "swap_max_bytes": max(int(s["cgroup"]["memory.swap.current"]) for s in samples),
            "final_memory_events": final["cgroup"]["memory.events"],
            "final_processes": final["processes"],
            "component_growth_MiB": {
                key: (final_stat[key] - first_stat[key]) / 2**20
                for key in ("anon", "file", "shmem", "kernel", "slab")
            },
            "sample_interval_ms": 50,
        })
    groups = []
    for rounds in sorted({r["rounds"] for r in runs}):
        group = [r for r in runs if r["rounds"] == rounds]
        groups.append({
            "rounds": rounds,
            "repetitions": len(group),
            "median_peak_MiB": statistics.median(r["memory_peak_MiB"] for r in group),
            "median_final_settled_MiB": statistics.median(r["final_settled_MiB"] for r in group),
        })
    timings = []
    for path in sorted(root.glob("repeat-*.log")):
        for line in path.read_text().splitlines():
            if line.startswith('{"conf_id":'):
                timings.append(json.loads(line))
    timing_summary = {}
    if timings:
        for field in ("hup_seconds", "old_exit_seconds"):
            values = sorted(record[field] for record in timings)
            timing_summary[field] = {
                "samples": len(values),
                "p95": values[(len(values) * 95 + 99) // 100 - 1],
                "max": values[-1],
            }
    print(json.dumps({
        "scope": "synthetic native fixture, excluding supervisor and agent",
        "toolchain": "Debian GCC 14.2.0, glibc 2.41, amd64",
        "service_memory_max_MiB": 940,
        "whole_host_940_MiB": False,
        "groups": groups,
        "timings": timing_summary,
        "runs": runs,
    }, indent=2))


if __name__ == "__main__":
    main()
