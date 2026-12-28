"""Check the complete panel and regenerate tables from the captured data."""

import json
import statistics
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parent


def read(name):
    return [json.loads(s) for s in (root / (name + ".jsonl")).read_text().splitlines()]


def median(rows, mode, key):
    return statistics.median(r[key] for r in rows if r["mode"] == mode)


def table(name, title):
    print("## " + title + "\n")
    print("Input in [" + name + ".jsonl](" + name + ".jsonl).\n")
    result = subprocess.check_output(
        [sys.executable, root.parent.parent / "report.py", root / (name + ".jsonl")],
        text=True,
    )
    print(result.rstrip() + "\n")


modes = ["socket", "prev", "native"]
names = ["Socket", "Shared v1", "Shared v2"]
ffi = read("ffi")
runs = [read(n) for n in ["ab", "ab1", "ab2"]]
ab = [row for run in runs for row in run]
assert all(
    sorted(r["run"] for r in rows if r["mode"] == mode) == list(range(6))
    for rows in (ffi, *runs)
    for mode in modes
)
assert (
    len(ab) == 54
    and len(ffi) == 18
    and all(not r["errors"] and r["count"] == 5000 for r in ab)
)
print("# Benchmark tables\n")
print("## Apache POST controls\n")
print(
    "The [policy test](ffi.jsonl) times only the matcher and its C interface. The [ApacheBench test](ab.jsonl) and [second](ab1.jsonl) and [third](ab2.jsonl) placement runs measure whole-server CPU and Apache request durations. Times are in microseconds.\n"
)
print("| Version | Policy CPU | Server CPU | Requests/s | Server p50 | Server p95 |")
print("|---|---:|---:|---:|---:|---:|")
for m, label in zip(modes, names):
    print(
        f"| {label} | {median(ffi, m, 'cpu_ns') / 1000:.3f} | {median(ab, m, 'cpu_us'):.1f} | {median(ab, m, 'rps'):,.0f} | {median(ab, m, 'server_p50_us'):.1f} | {median(ab, m, 'server_p95_us'):.1f} |"
    )
aa = read("aa")
assert len(aa) == 18 and all(not r["errors"] and r["count"] == 5000 for r in aa)
for m in ("replica-1", "replica-2", "replica-3"):
    assert sorted(r["run"] for r in aa if r["mode"] == m) == list(range(6))
    print(
        f"| {m} | — | {median(aa, m, 'cpu_us'):.1f} | {median(aa, m, 'rps'):,.0f} | {median(aa, m, 'server_p50_us'):.1f} | {median(aa, m, 'server_p95_us'):.1f} |"
    )
print(
    "\n[Identical-build control](aa.jsonl) uses three copies of shared v2 on separate ports. Compare replicas within this run.\n"
)
print(
    "Changes in each table use the first version for that server as the baseline. Shared refers to v2 except in the initial reproduction.\n"
)
table("before", "Initial fixed-core reproduction with Shared v1")
table("original", "One Python future per request")
table("loops", "Four Python dispatch loops")
table("session", "Session-only comparison")
table("long", "Ordinary and session requests")
table("short", "Archive uploads and shorter POST run")
