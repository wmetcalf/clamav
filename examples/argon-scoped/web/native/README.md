# In-process HTTP inspection

**Current implementation** — [Apache POST measurements and crash recovery](recovery/README.md).
The timing tables below describe the original socket build at 36aabdb7b.

These experimental modules use the same [Argon rules](../http.json) as the
[Rust reverse proxy](../../src/bin/http-guard.rs). Both keep ModSecurity's
phase 2 upload checks and the persistent ClamAV scanner. Loading a module
opts the **entire isolated test server** into inspection.

| Stage | Rust proxy | Native |
|---|---|---|
| After upload approval | Web server forwards to Hyper | NGINX access hook or Apache handler runs before mod_proxy |
| Request | Hyper buffers and evaluates | C passes headers and body to Rust. Apache replays the accepted body. NGINX reuses its buffered chain |
| Origin | Hyper opens another HTTP connection | Web server proxies directly |
| Response | Hyper checks the complete message | Output filters hold headers and data through the last buffer or EOS before releasing them |
| Session | In-process map | Worker-local reads of a shared table and atomic marker updates |

The [C ABI](argon.h) wraps a [Rust transaction](../../src/lib.rs) tied
to the server request pool. Native workers compile rules and map the
[session table](../../src/shared.rs) at startup. The Rust proxy retains
its own in-process table. Both paths share cookie parsing, header mapping
and diagnostic checks in [policy.rs](../../src/policy.rs).

## Historical results with a session socket

The longer run recovered most ordinary throughput. Compared with the proxy,
native inspection saved 55–57% CPU per ordinary request on NGINX and 25–27%
on Apache. Compared with upload-only, POST throughput was within 2% on both
servers. NGINX GET throughput was 4.4% lower and used about 15% more CPU
per request than upload-only. Apache GET throughput measured 5.5% higher
than upload-only despite slightly higher CPU cost. Treat this as workload
variation. Shorter POST runs had smaller throughput gains.

Session traffic had a cost. Apache saved 7.9% CPU but lost 3.9% throughput
and used 1.7 MiB more peak memory than the proxy. NGINX gained throughput
but its session p95 rose from 2.74 to 2.94 ms. The synchronous session
service is worth profiling next. Neither server saw a convincing upload
throughput improvement. All 241,200 timed statuses matched expectations.
See [validation and failure tests](validation.md).

## Scope and limits

* Tested on Ubuntu 24.04 with NGINX 1.24 and Apache 2.4 event MPM in a
  single-site HTTP/1 reverse proxy. Use the [harness configuration](../bench.py).
  NGINX requires ModSecurity to finish buffering first. Apache relies on
  its replay filter being installed. Internal redirects, subrequests, TLS,
  upgrades, streaming, trailers, protocol conversions and other filter
  orders are outside the tested contract. Server header normalization
  can differ from Hyper. An empty Cookie header may remain after stripping
  the private token.
* Buffer limit is 8 MiB per direction. Copies and full buffering can cost
  more than that per in-flight transaction. Set server concurrency and
  timeout limits separately. The modules have no proxy-wide semaphore.
  File reads and matching can stall an event loop. Session lookups no
  longer call a service. Upload scanning still uses its own worker socket.
* The web modules require a private tmpfs table scoped to one site and
  policy generation. See [lifecycle and limits](recovery/README.md).
  A client can drop its cookie. Sessions are advisory. Blocking a response
  cannot undo origin side effects.
* The code is a benchmark prototype. Native modules share the web server's
  crash boundary. Production use needs protocol and concurrency hardening,
  resource limits and review of the C and Rust interface.

## Reproduce the original comparison

Use socket-baseline.sh from the current checkout to rebuild 36aabdb7b with the public dependency. For the updated build use the [new comparison](recovery/README.md).

Start with the [web build prerequisites](../README.md#reproduce), including
the Docker test image and a COLD path to the original scanner. Run from
examples/argon-scoped with a disposable builder matching the runtime image.
These historical timings used ClamAV checkout d685aaba0 plus this patch and Argon
Matrix d10049c (local). For fresh builds follow the public revision in the parent example. Neither service is exposed on the host.

```bash
set -eu
export IMAGE=argon-waf-test:local
export STAGE=$(mktemp -d "$WORK/modules.XXXXXXXX")
export BUILDER=$(docker run -d "$IMAGE" sleep 3600)
trap 'docker rm -f "$BUILDER"' EXIT
docker exec "$BUILDER" bash -ec 'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx-dev apache2-dev build-essential'
bash build.sh --release --locked
bash web/stage.sh
bash web/native/build.sh
python3 web/har_parity.py "$WORK/scanner/target/release/http-guard"
python3 -B web/bench.py http native warm >"$WORK/short.jsonl"
PANELS=http,get,session H=5000 python3 -B web/bench.py http native warm >"$WORK/long.jsonl"
python3 web/report.py "$WORK/short.jsonl"
python3 web/report.py "$WORK/long.jsonl"
python3 -B web/failures.py
python3 -B web/cross_worker.py
```

## Method

Three rounds rotate the three configurations for each server. Each
measurement uses four Python clients, a new connection per request,
40 warmups and a separate loopback origin. CPU covers the whole measured
container including the web server, helpers, workers and any proxy or
session service. The load generator and origin are outside it. Peak MiB
is the highest cgroup memory sample taken every 5 ms after subtracting file
cache and adding back shared memory. Short peaks can be missed. Columns
show medians of three runs, with changes relative to the Rust proxy.
Client and origin capacity can limit throughput. Small differences are
inconclusive.

[Short run](short.jsonl) used 400 uploads and 1,000 ordinary POSTs per
configuration and round. [Long run](long.jsonl) used 5,000 JSON POSTs,
5,000 GETs and 2,000 session POSTs. The session workload replays one
issued cookie and alternates a denied and allowed path. Upload-only has no
HTTP policy and allows both, so its session timings are not comparable.
Neither ordinary workload includes an Argon cookie.

## Longer run

### Ordinary HTTP POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Rust proxy | 0.536 | — | 1,829 | — | 14.0 | 2.04 | 3.38 | 4.15 |
| nginx | Native | 0.239 | +55.4% | 2,421 | +32.4% | 14.0 | 1.48 | 2.94 | 3.72 |
| nginx | Upload only | 0.228 | +57.4% | 2,384 | +30.4% | 12.3 | 1.53 | 2.89 | 3.64 |
| apache | Rust proxy | 0.759 | — | 2,202 | — | 27.9 | 1.69 | 2.76 | 3.44 |
| apache | Native | 0.553 | +27.1% | 2,446 | +11.1% | 28.3 | 1.50 | 2.51 | 3.06 |
| apache | Upload only | 0.505 | +33.5% | 2,488 | +13.0% | 26.6 | 1.46 | 2.48 | 3.11 |

### Ordinary GETs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Rust proxy | 0.506 | — | 2,026 | — | 14.2 | 1.85 | 3.03 | 3.63 |
| nginx | Native | 0.220 | +56.5% | 2,635 | +30.1% | 13.7 | 1.37 | 2.78 | 3.50 |
| nginx | Upload only | 0.192 | +62.1% | 2,757 | +36.1% | 12.6 | 1.28 | 2.63 | 3.34 |
| apache | Rust proxy | 0.669 | — | 2,528 | — | 28.2 | 1.45 | 2.43 | 3.06 |
| apache | Native | 0.498 | +25.5% | 2,887 | +14.2% | 29.3 | 1.26 | 2.14 | 2.68 |
| apache | Upload only | 0.485 | +27.5% | 2,737 | +8.3% | 26.8 | 1.32 | 2.26 | 2.81 |

### Session POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Rust proxy | 0.455 | — | 2,322 | — | 14.4 | 1.60 | 2.74 | 3.40 |
| nginx | Native | 0.286 | +37.3% | 2,616 | +12.7% | 13.6 | 1.32 | 2.94 | 3.83 |
| nginx | Upload only | 0.204 | — | 2,632 | — | 13.1 | 1.37 | 2.75 | 3.50 |
| apache | Rust proxy | 0.655 | — | 2,694 | — | 27.9 | 1.37 | 2.31 | 2.94 |
| apache | Native | 0.604 | +7.9% | 2,588 | -3.9% | 29.6 | 1.43 | 2.39 | 3.05 |
| apache | Upload only | 0.508 | — | 2,517 | — | 26.7 | 1.45 | 2.44 | 3.07 |

## Shorter run

### Multipart archive uploads

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Rust proxy | 5.944 | — | 168 | — | 16.2 | 21.85 | 40.77 | 44.03 |
| nginx | Native | 5.665 | +4.7% | 166 | -1.2% | 16.4 | 21.76 | 41.86 | 45.82 |
| nginx | Upload only | 5.563 | +6.4% | 170 | +1.2% | 14.8 | 21.82 | 41.16 | 45.11 |
| apache | Rust proxy | 7.849 | — | 444 | — | 32.9 | 8.44 | 14.05 | 16.78 |
| apache | Native | 7.965 | -1.5% | 444 | +0.1% | 36.5 | 8.49 | 14.01 | 16.48 |
| apache | Upload only | 7.565 | +3.6% | 462 | +4.2% | 31.2 | 8.06 | 13.96 | 16.77 |

### Ordinary HTTP POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Rust proxy | 0.515 | — | 1,911 | — | 15.7 | 1.94 | 3.29 | 4.08 |
| nginx | Native | 0.272 | +47.3% | 1,985 | +3.9% | 15.3 | 1.84 | 3.45 | 4.26 |
| nginx | Upload only | 0.220 | +57.4% | 2,328 | +21.8% | 14.1 | 1.54 | 2.93 | 4.03 |
| apache | Rust proxy | 0.727 | — | 2,237 | — | 30.4 | 1.64 | 2.71 | 3.31 |
| apache | Native | 0.556 | +23.5% | 2,382 | +6.5% | 33.1 | 1.54 | 2.54 | 3.05 |
| apache | Upload only | 0.551 | +24.2% | 2,214 | -1.1% | 28.6 | 1.66 | 2.70 | 3.38 |
