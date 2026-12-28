import concurrent.futures
import http.client
import json
import math
import pathlib
import sys
import time

port, count, clients = map(int, sys.argv[1:4])
panel = sys.argv[4]
names = [
    "pair",
    "reverse",
    "nested",
    "duplicates",
    "otherdir",
    "cross",
    "parent",
    "longdir",
    "renamed",
    "exe",
    "dll",
    "fake",
    "invalid",
    "both",
    "marker",
    "wrongmachine",
    "ambiguous",
    "deep",
    "backslash",
    "notdll",
]
deny = {
    "pair",
    "reverse",
    "nested",
    "duplicates",
    "both",
    "backslash",
    "invalid",
    "marker",
    "deep",
    "ambiguous",
}
if panel == "session":
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request("POST", "/begin", b"")
    r = c.getresponse()
    r.read()
    cookie = r.getheader("set-cookie", "").split(";")[0]
    assert r.status == 204
    if sys.argv[5] == "warm":
        cookie = "__Host-argon=" + "0" * 32
    else:
        assert cookie.startswith("__Host-argon=")
    c.close()
data = []
for name in names:
    if panel == "upload":
        f = pathlib.Path("/fixtures/" + name + ".zip").read_bytes()
        b = (
            b'--argonboundary\r\nContent-Disposition: form-data; name="file"; filename="item.zip"\r\nContent-Type: application/zip\r\n\r\n'
            + f
            + b"\r\n--argonboundary--\r\n"
        )
        data.append(
            (
                "/",
                b,
                {"Content-Type": "multipart/form-data; boundary=argonboundary"},
                403 if name in deny else 204,
            )
        )
    elif panel == "session":
        blocked = len(data) % 2 == 0
        data.append(
            (
                "/finish" if blocked else "/followup",
                b"",
                {"Cookie": cookie},
                403 if blocked and sys.argv[5] != "warm" else 204,
            )
        )
    elif panel == "get":
        data.append(("/ordinary?item=" + name, None, {}, 204))
    else:
        data.append(
            (
                "/ordinary?item=" + name,
                b'{"message":"benign example"}',
                {"Content-Type": "application/json", "X-Context": "example"},
                204,
            )
        )


def run(i):
    path, b, h, want = data[i % len(data)]
    t = time.perf_counter_ns()
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=12)
    c.request("GET" if panel == "get" else "POST", path, b, h)
    r = c.getresponse()
    r.read()
    c.close()
    return (time.perf_counter_ns() - t) / 1e6, r.status, want


with concurrent.futures.ThreadPoolExecutor(clients) as pool:
    start = time.perf_counter()
    if len(sys.argv) > 6 and sys.argv[6] == "loops":
        # A persistent client thread owns each stream of new connections.
        # Avoid allocating one Python Future per request under measurement.
        def client_loop(index):
            return [run(i) for i in range(index, count, clients)]

        results = [
            item for batch in pool.map(client_loop, range(clients)) for item in batch
        ]
    else:
        results = list(pool.map(run, range(count)))
    elapsed = time.perf_counter() - start
times = sorted(x for x, _, _ in results)
print(
    json.dumps(
        {
            "rps": count / elapsed,
            "elapsed": elapsed,
            "p50": times[math.ceil(0.5 * count) - 1],
            "p95": times[math.ceil(0.95 * count) - 1],
            "p99": times[math.ceil(0.99 * count) - 1],
            "denied": sum(y == 403 for _, y, _ in results),
            "errors": sum(y != z for _, y, z in results),
        }
    )
)
