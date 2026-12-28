"""Summarize three balanced runs. Reject incomplete or mismatched results."""

import json
import statistics as st
import sys
from collections import defaultdict

rows = defaultdict(list)
with open(sys.argv[1]) as measurements:
    for line in measurements:
        r = json.loads(line)
        assert r["errors"] == 0
        rows[r["panel"], r["server"], r["mode"]].append(r)
assert len(rows) == 12
for panel in ["upload", "http"]:
    print(
        "### "
        + ("Multipart archive uploads" if panel == "upload" else "Ordinary HTTP POSTs")
    )
    print()
    print(
        "| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |"
    )
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for app in ["nginx", "apache"]:
        for mode in ["cold", "warm", "http"]:
            rs = rows[panel, app, mode]
            assert sorted(r["run"] for r in rs) == [0, 1, 2]
            assert all(
                r["denied"] == (r["count"] // 2 if panel == "upload" else 0) for r in rs
            )
            cpu, rps, peak, p50, p95, p99 = [
                st.median(r[k] for r in rs)
                for k in ("cpu_ms", "rps", "peak", "p50", "p95", "p99")
            ]
            if mode == "cold":
                base, rate = cpu, rps
            saved, change = (
                ("—", "—")
                if mode == "cold"
                else (f"{1 - cpu / base:+.1%}", f"{rps / rate - 1:+.1%}")
            )
            name = {"cold": "Original", "warm": "Workers", "http": "Workers + HTTP"}[
                mode
            ]
            print(
                f"| {app} | {name} | {cpu:.3f} | {saved} | {rps:,.0f} | {change} | {peak:.1f} | {p50:.2f} | {p95:.2f} | {p99:.2f} |"
            )
    print()
