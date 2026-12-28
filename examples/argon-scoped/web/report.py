"""Summarize balanced runs. Reject incomplete or mismatched results."""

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
versions = {k[2] for k in rows}
servers = ["nginx", "apache"]
rounds = 3
if versions == {"prev", "native"}:
    assert panels == ["session"]
    rounds = 4
    modes = ["prev", "native"]
elif versions == {"socket", "prev", "native"}:
    assert panels == ["http"]
    servers = ["apache"]
    modes = ["socket", "prev", "native"]
elif versions == {"socket", "native"}:
    modes = ["socket", "native"]
    rounds = 4
    if panels == ["http", "get"]:
        servers = ["apache"]
    elif panels == ["http", "get", "session"]:
        servers = ["nginx"]
    else:
        assert panels == ["session"]
elif "socket" in versions:
    modes = ["socket", "native", "http"]
elif "native" in versions:
    modes = ["http", "native", "warm"]
else:
    modes = ["cold", "warm", "http"]
assert len(rows) == len(panels) * len(servers) * len(modes)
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
    for app in servers:
        for mode in modes:
            rs = rows[panel, app, mode]
            assert sorted(r["run"] for r in rs) == list(range(rounds))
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
                "native": "Shared v2"
                if "prev" in modes
                else ("Shared" if "socket" in modes else "Native"),
                "prev": "Shared v1",
                "socket": "Socket",
                "warm": "Upload only",
            }[mode]
            print(
                f"| {app} | {name} | {cpu:.3f} | {saved} | {rps:,.0f} | {change} | {peak:.1f} | {p50:.2f} | {p95:.2f} | {p99:.2f} |"
            )
    print()
