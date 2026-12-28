"""Isolated ordered ID checks. Requires an instrumented test-only stage."""
from bench import sandbox, docker, setup
import json
from pathlib import Path

cases = json.loads(Path("web/exchanges.json").read_text())["log"]["entries"]
with sandbox("none") as client:
    docker("cp", "web/origin.py", client + ":/origin.py")
    docker("exec", "-d", client, "python3", "/origin.py")
    for app, port in [("nginx", 8181), ("apache", 8182)]:
        for mode in ["native", "http"]:
            with sandbox("container:" + client) as d:
                setup(d, app, mode)
                output = []
                for e in cases:
                    r = e["request"]
                    args = ["curl", "--max-time", "5", "-sS", "-o", "/dev/null", "-w", "%{http_code}"]
                    for h in r["headers"]:
                        args.extend(["-H", h["name"] + ": " + h["value"]])
                    args.extend(["--data-binary", r["postData"]["text"], r["url"].replace("https://example.test", f"http://127.0.0.1:{port}")])
                    code = docker("exec", client, *args)
                    trace = docker("exec", d, "sh", "-c", "cat /run/argon/ids && : >/run/argon/ids")
                    phases = list(map(json.loads, trace.splitlines()))
                    assert len(phases) in (1, 2), (app, e, phases)
                    assert int(code) == (403 if any(x.startswith("deny.") for phase in phases for x in phase) else e["response"]["status"])
                    output.append({"request": phases[0], "response": phases[1] if len(phases) == 2 else None})
                assert output == [e["_expected"] for e in cases], (app, mode, output)
                print(app, mode, len(output), "ordered HTTP cases passed")
