"""Measure ordinary POSTs independently of the Python request dispatcher."""

import contextlib
import itertools
import json
import os
import pathlib
import re
import shutil
import statistics
import tempfile

import bench

same = os.environ.get("AB_SAME") == "1"
N = 5000
modes = ["socket", "prev", "native"]
roots = {
    "socket": os.environ["SOCKET_STAGE"],
    "prev": os.environ["PREV"],
    "native": bench.stage,
}


def load(client, port, n):
    text = bench.docker(
        "exec",
        client,
        "ab",
        "-q",
        "-n",
        n,
        "-c",
        4,
        "-T",
        "application/json",
        "-p",
        "/body",
        "-H",
        "X-Context: example",
        f"http://127.0.0.1:{port}/ordinary?item=pair",
    )
    assert int(re.search(r"Failed requests:\s+(\d+)", text)[1]) == 0
    return float(re.search(r"Requests per second:\s+([\d.]+)", text)[1])


with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
    client = stack.enter_context(bench.sandbox("none"))
    bench.docker("cp", bench.stage / "origin.py", client + ":/origin.py")
    bench.docker("exec", "-d", client, "python3", "/origin.py")
    bench.execute(client, """printf '%s' '{"message":"benign example"}' >/body""")
    servers = {}
    shift=int(os.getenv("AB_ROTATE","0"))
    for i, mode in enumerate(modes[shift:]+modes[:shift]):
        root = shutil.copytree(
            roots["native" if same else mode], pathlib.Path(tmp) / mode
        )
        port = 8200 + i
        cfg = root / "apache.conf"
        cfg.write_text(
            cfg.read_text().replace(":8182", ":" + str(port))
            + '\nCustomLog /run/argon/duration "%>s %D"\n'
        )
        if same or mode == "native":
            bench.stage = root
        else:
            os.environ[{"socket": "SOCKET_STAGE", "prev": "PREV"}[mode]] = str(root)
        d = stack.enter_context(bench.sandbox("container:" + client))
        bench.setup(d, "apache", "native" if same else mode)
        pid = bench.docker("inspect", "--format", "{{.State.Pid}}", d)
        cg = pathlib.Path(
            "/sys/fs/cgroup"
            + next(
                s.split("::")[1]
                for s in pathlib.Path("/proc", pid, "cgroup").read_text().splitlines()
                if s.startswith("0::")
            )
        )
        servers[mode] = d, port, cg
        load(client, port, 200)
    for i, order in enumerate(itertools.permutations(modes)):
        for mode in order:
            d, port, cg = servers[mode]
            bench.execute(d, ": >/run/argon/duration")
            start = bench.cpu(cg)
            rate = load(client, port, N)
            cpu = (bench.cpu(cg) - start) / N
            rows = [
                list(map(int, line.split()))
                for line in bench.execute(d, "cat /run/argon/duration").splitlines()
            ]
            assert len(rows) == N and all(s == 204 for s, t in rows), (
                mode,
                len(rows),
                rows[:5],
            )
            times = sorted(t for s, t in rows)
            print(
                json.dumps(
                    {
                        "mode": f"replica-{modes.index(mode) + 1}" if same else mode,
                        "run": i,
                        "count": N,
                        "rps": rate,
                        "cpu_us": cpu,
                        "server_p50_us": statistics.median(times),
                        "server_p95_us": times[int(0.95 * N) - 1],
                        "errors": 0,
                    }
                ),
                flush=True,
            )
