"""Single-site test client, including explicit cookie replay on isolated loopback."""

import http.client
import sys

port = int(sys.argv[1])
n = 0


def post(path, want, h=None, b=b"", expected=b""):
    global n
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("POST", path, b, h or {})
    r = c.getresponse()
    status = r.status
    payload = r.read()
    c.close()
    assert status == want, (path, status, want, payload[:100])
    if want < 400:
        assert payload == expected, (path, payload)
    else:
        assert (
            b"ARGON_RESPONSE_MARKER" not in payload and b"CROSS_MARKER" not in payload
        )
        assert not r.getheader("X-Example") and not r.getheader("Set-Cookie")
    n += 1
    return r.getheader("set-cookie", "").split(";")[0]


post("/argon-path-marker", 403)
post("/encoding", 200, {"Accept-Encoding": "gzip"}, expected=b"absent")
post(
    "/",
    204,
    {"Content-Type": 'multipart/form-data; boundary="demo"'},
    b'--demo\r\nContent-Disposition: form-data; name="x"\r\n\r\nok\r\n--demo--\r\n',
)
post("/argon-path-mark%65r", 403)
post("/", 400, {"Range":"bytes=0-9"})
post("/?id=argon-query-marker", 403)
post("/", 403, {"X-Inspect": "argon-header-marker"})
post(
    "/", 403, {"Content-Type": "application/octet-stream"}, b"\x00ARGON_BODY_MARKER\x00"
)
post("/response", 403)
post("/response-header", 403)
post("/review", 403)
chunk = b"x" * 72000
post("/echo", 200, {"Content-Type": "application/octet-stream"}, iter([chunk]), chunk)
post("/unrelated", 200, expected=b"CROSS_MARKER")
post("/binary", 200, expected=b"\x00\x80hello")
post("/finish", 204)
cookie = post("/begin", 204)
assert cookie.startswith("__Host-argon=")
post("/finish", 403, {"Cookie": cookie})
post("/finish", 204)
post("/finish", 204, {"Cookie": "__Host-argon=" + "a" * 32})
issued = post("/receipt", 200, expected=b"ARGON_RECEIPT")
assert issued and issued != cookie
post("/followup", 403, {"Cookie": issued})
post("/followup", 204, {"Cookie": cookie})
post("/finish", 204, {"Cookie": issued})
post("/finish", 400, {"Cookie": cookie + "; " + cookie})
post("/", 204, {"X-Other": "argon-header-marker"})
post("/never", 403, {"X-Inspect": "argon-header-marker"})
post("/proof", 200, expected=b"untouched")
post(
    "/echo",
    200,
    {"Content-Type": "application/octet-stream"},
    b"bytes\x00" * 12000,
    b"bytes\x00" * 12000,
)
post("/long", 403)
post("/cookies", 200, {"Cookie": cookie + "; ordinary=abc"}, expected=b"ordinary=abc")
post("/cookies", 200, {"Cookie": cookie}, expected=b"absent")
post("/oversize", 502)
post("/", 415, {"Content-Encoding": "gzip"}, b"unencoded")
post(
    "/echo",
    403,
    {"Content-Type": "application/octet-stream"},
    b"x" * 65530 + b"ARGON_BODY_MARKER",
)
for _ in range(10):
    post("/finish", 403, {"Cookie": cookie})
    post("/finish", 204, {"Cookie": issued})
print(port, n, "transaction tests passed")
