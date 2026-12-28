"""Prove an issued session is recognized by a different OS process."""

import json
import os
import pathlib
import shutil
import tempfile

import bench

CHECK = """
import concurrent.futures, http.client
def call(path, expected, token=""):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    c.request("GET", path, headers={"Cookie":token} if token else {})
    r=c.getresponse()
    r.read()
    c.close()
    assert r.status == expected, (path,r.status,expected)
    return r.getheader("Set-Cookie","").split(";")[0]

if PORT == 8182:
    call("/rev%69ew",403)
token = call("/begin",204)
assert token.startswith("__Host-argon=")
def test(i):
    call("/finish",403,token)
    call("/finish",204)
with concurrent.futures.ThreadPoolExecutor(12) as pool:
    list(pool.map(test,range(80)))
    for _ in range(32):
        other = call("/begin",204)
        call("/combined",204,other)
        a=pool.submit(call,"/add-a",204,other)
        b=pool.submit(call,"/add-b",204,other)
        assert not a.result() and not b.result()
        call("/combined",403,other)
        call("/combined",204,token)
        call("/finish",403,other)
        assert not call("/receipt",200,other)
        call("/followup",403,other)
        call("/followup",204,token)
        call("/combined",403,other)
"""

with tempfile.TemporaryDirectory() as tmp, bench.sandbox("none") as client:
    mode = os.environ.get("CROSS_MODE", "native")
    assert mode in ("native", "socket")
    source = os.environ["SOCKET_STAGE"] if mode == "socket" else bench.stage
    bench.stage = shutil.copytree(source, pathlib.Path(tmp) / "stage")
    if mode == "socket":
        os.environ["SOCKET_STAGE"] = str(bench.stage)
    rules = bench.stage / "http.json"
    config = json.loads(rules.read_text())
    for letter in "ab":
        config["request"].append(
            {
                "id": "remember." + letter,
                "strings": {
                    "p": {"buffer": "request.path", "content": "/add-" + letter}
                },
                "condition": "p",
            }
        )
    config["request"].append(
        {
            "id": "deny.combined",
            "strings": {
                "p": {"buffer": "request.path", "content": "/combined"},
                "a": {"buffer": "session.hit", "content": "|remember.a|"},
                "b": {"buffer": "session.hit", "content": "|remember.b|"},
            },
            "condition": "p and a and b",
        }
    )
    rules.write_text(json.dumps(config))
    nginx = bench.stage / "nginx.conf"
    nginx.write_text(
        nginx.read_text()
        .replace("worker_processes 1", "worker_processes 2")
        .replace(
            "http {",
            """http {
    log_format check '$pid $uri $status';
    access_log /tmp/worker.log check;""",
        )
        .replace("8181;", "8181 reuseport;")
    )
    with (bench.stage / "apache.conf").open("a") as apache:
        apache.write('\nCustomLog /tmp/worker.log "%P %U %>s"\n')
    bench.docker("cp", bench.stage / "origin.py", client + ":/origin.py")
    bench.docker("exec", "-d", client, "python3", "/origin.py")
    for app, port in [("nginx", 8181), ("apache", 8182)]:
        with bench.sandbox("container:" + client) as d:
            bench.setup(d, app, mode)
            bench.docker("exec", client, "python3", "-c", f"PORT={port}\n" + CHECK)
            rows = [
                line.split()
                for line in bench.execute(d, "cat /tmp/worker.log").splitlines()
            ]
            issuers = [
                pid
                for pid, path, status in rows
                if path == "/begin" and status == "204"
            ]
            blocked = [
                pid
                for pid, path, status in rows
                if path == "/finish" and status == "403"
            ]
            assert len(issuers) == 33
            assert len(blocked) == 112 and set(blocked[:80]) - {issuers[0]}
            for path in ["/add-a", "/add-b", "/combined", "/receipt", "/followup"]:
                assert len({pid for pid, p, _ in rows if p == path}) > 1
            print(
                mode,
                app,
                len(set(blocked)),
                "workers enforced the same session, 80 denials, 80 controls and 32 concurrent marker pairs",
            )
