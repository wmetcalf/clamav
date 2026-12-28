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
    c.request("POST", path, b, h)
    r = c.getresponse()
    r.read()
    c.close()
    return (time.perf_counter_ns() - t) / 1e6, r.status, want


with concurrent.futures.ThreadPoolExecutor(clients) as pool:
    start = time.perf_counter()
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
