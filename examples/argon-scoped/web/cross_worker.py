"""Prove an issued session is recognized by a different OS process."""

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

token = call("/begin",204)
assert token.startswith("__Host-argon=")
def test(i):
    call("/finish",403,token)
    call("/finish",204)
with concurrent.futures.ThreadPoolExecutor(12) as pool:
    list(pool.map(test,range(80)))
"""

with tempfile.TemporaryDirectory() as tmp, bench.sandbox("none") as client:
    bench.stage = shutil.copytree(bench.stage, pathlib.Path(tmp) / "stage")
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
            bench.setup(d, app, "native")
            bench.docker("exec", client, "python3", "-c", f"PORT={port}\n" + CHECK)
            rows = [
                line.split()
                for line in bench.execute(d, "cat /tmp/worker.log").splitlines()
            ]
            (issuer,) = [
                pid
                for pid, path, status in rows
                if path == "/begin" and status == "204"
            ]
            blocked = [
                pid
                for pid, path, status in rows
                if path == "/finish" and status == "403"
            ]
            assert len(blocked) == 80 and set(blocked) - {issuer}
            print(
                app,
                len(set(blocked)),
                "workers enforced the same session, 80 denials and 80 controls",
            )
