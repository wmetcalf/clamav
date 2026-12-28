"""Compare all ordered findings over one-file sessions, never run the fixtures."""

import array
import json
import pathlib
import socket
import subprocess

files = sorted(pathlib.Path("/fixtures").glob("*.zip"))
assert len(files) == 20
for f in files + files[::-1]:
    p = subprocess.run(
        ["./argon-scoped-scan", "db", "rules.json", str(f)],
        capture_output=True,
        check=False,
    )
    old = json.loads(p.stdout)
    del old["file"]
    with socket.socket(socket.AF_UNIX) as s, open(f, "rb") as h:
        s.settimeout(6)
        s.connect("/run/argon/scan.sock")
        s.sendmsg(
            [b"D"],
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [h.fileno()]))],
        )
        new = json.loads(s.makefile("rb").read())
    assert old == new, (f, old, new)
print("40 full alert comparisons passed")
