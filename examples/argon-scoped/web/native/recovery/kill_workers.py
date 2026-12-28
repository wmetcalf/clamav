"""Use a separate test-only cdylib inside isolated containers."""

import os
from pathlib import Path
from shutil import copyfile, copytree
from tempfile import TemporaryDirectory

import bench


def request(path, code, token=""):
    return bench.docker(
        "exec",
        client,
        "python3",
        "-c",
        f"""
from http.client import HTTPConnection,RemoteDisconnected
c=HTTPConnection("127.0.0.1",{port},timeout=5)
c.request("POST","/{path}",b"",{{"Cookie":{token!r}}} if {bool(token)} else {{}})
try:
    r=c.getresponse()
    assert r.status=={code},r.status
    r.read()
    print(r.getheader("Set-Cookie","").split(";")[0])
except (RemoteDisconnected,ConnectionResetError):
    assert {code}==0
""",
    )


with TemporaryDirectory() as tmp, bench.sandbox("none") as client:
    bench.stage = copytree(bench.stage, Path(tmp) / "test")
    copyfile(os.environ["TEST_LIBRARY"], bench.stage / "libargon_http.so")
    bench.docker("cp", bench.stage / "origin.py", client + ":/origin.py")
    bench.docker("exec", "-d", client, "python3", "/origin.py")
    for app, port in [("nginx", 8181), ("apache", 8182)]:
        with bench.sandbox("container:" + client) as d:
            bench.setup(d, app, "native")
            other = request("begin", 204)
            for phase in ["partial", "published"]:
                token = request("begin", 204)
                assert token and other != token
                request("followup", 204, token)
                bench.execute(
                    d,
                    f"rm -f /run/argon/victim; printf %s {phase} >/run/argon/test-kill",
                )
                request("receipt", 0, token)
                bench.execute(
                    d,
                    """pid=$(cat /run/argon/victim)
                for i in {1..100}; do if test ! -d /proc/$pid; then sleep .5; exit 0; fi; sleep .05;done;exit 1""",
                )
                request("finish", 403, token)
                request("followup", 204 if phase == "partial" else 403, token)
                request("followup", 204, other)
                if phase == "partial":
                    request("receipt", 200, token)
                    request("followup", 403, token)
                request("finish", 403, other)
                print(app, phase, "worker death and recovery passed")
