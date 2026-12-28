"""Run the same rule file as the native and proxy transaction suite."""
import base64
import json
import pathlib
import subprocess
import sys
import tempfile


def row(path, data=b"", headers=None):
    return {
        "request": {
            "method": "POST",
            "url": "https://example.invalid" + path,
            "headers": headers or [],
            "bodySize": 0,
        },
        "response": {
            "status": 200,
            "headers": [],
            "content": {
                "text": base64.b64encode(data).decode(),
                "encoding": "base64",
                "size": len(data),
            },
        },
    }


with tempfile.TemporaryDirectory() as tmp:
    har = pathlib.Path(tmp) / "input.har"
    rules = pathlib.Path(__file__).with_name("http.json")
    bad = row("/")
    bad["response"]["content"] = {"size": 10}
    entries = [
        row("/review"),
        row("/", b"CROSS_MARKER"),
        row("/review", b"\x00CROSS_MARKER\xff"),
        row("/?k=argon-query-marker"),
        row("/", headers=[{"name": "X-Inspect", "value": x}
                          for x in ("other", "argon-header-marker")]),
        row("/begin"),
        row("/finish"),
        bad,
    ]
    har.write_text(json.dumps({"log": {"entries": entries}}))
    cmd = [sys.argv[1], rules, "--har", har]
    replay = subprocess.run(cmd, capture_output=True, text=True)
    assert replay.returncode and "incomplete HAR replay" in replay.stderr, replay.stderr
    out = [json.loads(x)["result"] for x in replay.stdout.splitlines()]
    assert len(out) == len(entries)
    assert out[0] == {"request": ["observe.review"], "response": []}
    assert out[1]["response"] == []
    assert out[2]["response"] == ["deny.transaction"]
    assert out[3] == {"request": ["deny.query"], "response": None}
    assert out[4]["request"] == ["deny.header"]
    assert out[5]["request"] == ["remember.first"] and not out[6]["request"]
    assert "incomplete" in out[7]
    har.write_text(json.dumps({"log": {"entries": entries[:-1]}}))
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    print("HAR transaction isolation, markers, headers and incomplete capture passed")

    oversized = pathlib.Path(tmp) / "oversized.json"
    template = next(r for r in json.loads(rules.read_text())["request"] if r["id"] == "remember.first")
    oversized.write_text(json.dumps({"request": [dict(template, id=f"remember.{i}") for i in range(257)],
                                     "response": []}))
    failure = subprocess.run([sys.argv[1], oversized, "--har", har], capture_output=True, text=True)
    assert failure.returncode and "at most 256 session markers" in failure.stderr, failure.stderr
