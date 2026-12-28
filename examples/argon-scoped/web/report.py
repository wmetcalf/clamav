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
panels = list(dict.fromkeys(k[0] for k in rows))
native = any(k[2] == "native" for k in rows)
modes = ["http", "native", "warm"] if native else ["cold", "warm", "http"]
assert len(rows) == len(panels) * 2 * len(modes)
for panel in panels:
    print(
        "### "
        + {
            "upload": "Multipart archive uploads",
            "http": "Ordinary HTTP POSTs",
            "get": "Ordinary GETs",
            "session": "Session POSTs",
        }[panel]
    )
    print()
    print(
        "| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |"
    )
    print("|---|---|---:|---:|---:|---:|---:|---:|---:|---:|")
    for app in ["nginx", "apache"]:
        for mode in modes:
            rs = rows[panel, app, mode]
            assert sorted(r["run"] for r in rs) == [0, 1, 2]
            half_blocked = panel == "upload" or (panel == "session" and mode != "warm")
            assert len({r["count"] for r in rs + rows[panel, app, modes[0]]}) == 1
            assert all(
                r["denied"] == (r["count"] // 2 if half_blocked else 0) for r in rs
            )
            cpu, rps, peak, p50, p95, p99 = [
                st.median(r[k] for r in rs)
                for k in ("cpu_ms", "rps", "peak", "p50", "p95", "p99")
            ]
            if mode == modes[0]:
                base, rate = cpu, rps
            saved, change = (
                ("—", "—")
                if mode == modes[0] or (mode == "warm" and panel == "session")
                else (f"{1 - cpu / base:+.1%}", f"{rps / rate - 1:+.1%}")
            )
            name = {
                "cold": "Original",
                "http": "Rust proxy",
                "native": "Native",
                "warm": "Upload only",
            }[mode]
            print(
                f"| {app} | {name} | {cpu:.3f} | {saved} | {rps:,.0f} | {change} | {peak:.1f} | {p50:.2f} | {p95:.2f} | {p99:.2f} |"
            )
    print()
