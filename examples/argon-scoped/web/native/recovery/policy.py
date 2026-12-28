"""Rotate the same FFI workload on a single CPU. Run with PYTHONPATH=web."""

import json
import os
import pathlib
import subprocess
import tempfile

from bench import docker, execute, sandbox, stage

with tempfile.TemporaryDirectory() as tmp:
    source = pathlib.Path(__file__).with_name("policy.c")
    binary = pathlib.Path(tmp) / "policy"
    subprocess.run(
        [
            "cc",
            "-O2",
            str(source),
            "-L" + str(stage),
            "-largon_http",
            "-ldl",
            "-Wl,-rpath,/opt/argon",
            "-o",
            str(binary),
        ],
        check=True,
    )
    modes = ["socket", "prev", "native"]
    roots = {
        "socket": os.environ["SOCKET_STAGE"],
        "prev": os.environ["PREV"],
        "native": stage,
    }
    with sandbox("none") as d:
        docker("cp", binary, d + ":/policy")
        for mode, root in roots.items():
            docker("cp", root, d + ":/opt/" + mode)
        for i in range(6):
            for m in modes[i % 3 :] + modes[: i % 3]:
                execute(
                    d,
                    f"ln -sfn /opt/{m} /opt/argon; rm -f /run/argon/sessions.v?; chmod 700 /run/argon",
                )
                if m != "socket":
                    execute(d, "/opt/argon/http-guard --init-sessions")
                print(
                    json.dumps(
                        {"run": i, "mode": m, "cpu_ns": float(execute(d, "/policy"))}
                    ),
                    flush=True,
                )
