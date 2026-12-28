# Shared sessions for native NGINX and Apache (v1)

Historical measurements for ea0d106b2. See [v2](../recovery/README.md) for the current layout and recovery tests.

The native modules now read and update a shared memory table. There is no
session service, JSON exchange, network round trip or mutex on a lookup.
Workers read a local snapshot inline. Only the separate file scanner uses
the upload socket. The Rust proxy retains its original in-process map.

## Results against the socket build

Four alternating rounds of 10,000 session requests per version and server
gave the clearest read on the change. Session CPU per request fell 28.9%
on NGINX and 21.4% on Apache. Throughput rose 4.5% and 7.0% respectively.
NGINX had one slower throughput pair. The gain in CPU was consistent
across all eight pairs. Peak memory changed by less than half a MiB.

In a separate NGINX control on fixed performance cores, session CPU fell
33.9% and throughput rose 9.0%. Ordinary POST and GET throughput fell 0.2%
and 2.2% respectively. These smaller differences are inconclusive.
Fixed-core and unrestricted absolute rates are not directly comparable.

The three-way comparison also included the Rust HTTP proxy. Relative to
that proxy, the new modules saved 60.1% session CPU on NGINX and 27.2%
on Apache. Session throughput rose 38.3% and 3.1% respectively. Those
figures include savings from moving HTTP inspection into the server.
The tables below isolate the additional change from socket to shared
memory.

On ordinary traffic the modules skip session access. Apache POST
throughput was 7.1% lower in the longer run despite a CPU difference
below 1%. These tests do not establish a general speedup for traffic
without session markers.

In the shorter run, ordinary POST throughput fell 4.3% on NGINX and
5.8% on Apache. Archive upload throughput changed by +2.2% and −1.7%
respectively. Keep the Apache ordinary POST difference under observation.

## Correctness checks

All 497,200 timed responses matched expected statuses across the four
panels, including 109,600 expected denials. The report uses only runs
from the revised writer build.

* [HTTP assertions](../../transactions.py) verify 49 request, response,
  cookie and transaction outcomes per inspected stack. The separate
  archive panel verifies 22 upload cases per server and version.
  These are externally visible decisions, not internal rule ordering.
* [Worker checks](../../cross_worker.py) log process IDs and use an isolated
  policy extension. Both socket and shared builds passed on two NGINX
  workers and three Apache processes. Each server had 80 expected denials
  and 80 cookie-free controls. In 32 more sessions, two parallel requests
  set distinct markers. A third request was blocked only after both were
  present. A response marker was added to the same session without
  losing prior markers. An unrelated session stayed unaffected.
* [Failure checks](../../failures.py) verify no session socket, refusal to
  reinitialize a live file, and continued enforcement of an existing token.
  The old upload and proxy outage tests also pass.
* [Storage tests](../../../src/shared_test.rs) cover collisions, interrupted
  writes, full capacity, reuse, expiry, policy mismatches, duplicate
  initialization, and eight independent mappings updating the same token.
  An initial prototype failed under concurrent writers. The revised merge
  updates only changed words and retries contention for up to 1 ms.
  The eight-writer case passed 500 consecutive runs with all 256 markers.

## Lifecycle and limits

1. Mount a fresh private tmpfs directory at /run/argon with mode 0700 for
   one site's trusted worker account. Before starting either server run
   `/opt/argon/http-guard --init-sessions` as that account. This command
   creates sessions.v1 exclusively with mode 0600 and exits. It refuses
   to overwrite an existing file.
2. Each child loads /opt/argon/http.json, verifies its exact bytes against
   the table suffix, compiles the rules and maps the 256 KiB table at
   initialization. Incompatible state fails worker startup. Preserve the
   file when restarting workers with unchanged policy on the same host.
   A full restart with new state forgets all sessions.
3. Never truncate or replace a live mapping. For policy changes, drain the
   old instance and start a fresh table or use separate instances with
   separate mount namespaces. Never share the directory across tenants.
   There is no persistence across host restarts or synchronization across
   replicas.

[Storage code](../../../src/shared.rs) uses 4,096 cache-line-sized slots
and up to 256 distinct remember.* IDs from both phases combined. Unknown
tokens never select a new identity. A random 128-bit token determines the
initial slot. Linear probing checks the complete token and stops at an
unused slot. Misses can visit all 4,096 slots after saturation. The
five-minute monotonic lifetime stays fixed when markers are added.
Exhaustion with no expired slot returns 503.

Each versioned slot contains atomic fields. A writer claims an even version
by compare-and-swap and publishes the next even version after updating the
bitmap. Readers retry if a write intervenes. A preempted writer can cause
a lookup failure (503) after 64 attempts. A contended update to an existing
session has a separate 1 ms retry budget. A process killed mid-write can leave a slot busy
until the table is recreated. This fails closed for affected probes.
Treat session state as advisory because the client can discard the cookie.
Issuing a new token reads the OS random source. This Linux prototype still needs crash recovery and heavy-churn tests
before production use.

## Reproduction

Use the [original prerequisites](../README.md#reproduce-the-original-comparison)
and matching Ubuntu builder. From examples/argon-scoped with BUILDER, WORK,
COLD, ARGON_SRC, CLAM_SRC and CLAM_BUILD set, run the following commands.
Use a clean builder for each version or force recompilation of the C objects.

```bash
set -eu
export SOCKET_STAGE=$(mktemp -d "$WORK/socket-stage.XXXXXXXX")
export STAGE=$(mktemp -d "$WORK/shared-stage.XXXXXXXX")
bash web/native/socket-baseline.sh
bash build.sh --release --locked
bash web/stage.sh
bash web/native/build.sh
(cd "$WORK/scanner" && cargo test --release --locked)
PANELS=http,get,session H=5000 python3 -B web/bench.py socket native http >"$WORK/long.jsonl"
python3 -B web/bench.py socket native http >"$WORK/short.jsonl"
RUNS=4 PANELS=session S=10000 python3 -B web/bench.py socket native >"$WORK/session.jsonl"
# Adjust the disjoint CPU lists for the topology of the test system.
CLIENT_CPUS=0-3 SERVER_CPUS=4,5,7 SERVERS=nginx RUNS=4 PANELS=http,get,session H=5000 python3 -B web/bench.py socket native >"$WORK/pinned.jsonl"
for name in long short session pinned; do python3 web/report.py "$WORK/$name.jsonl"; done
CROSS_MODE=socket python3 -B web/cross_worker.py
python3 -B web/cross_worker.py
python3 -B web/failures.py
```

## Measurement

Socket is the archived native build from f6103494a. Shared is the new native
build. Rust proxy is the HTTP reference. The [long](long.jsonl) and
[short](short.jsonl) runs repeat the [original workloads](../README.md#method)
with these three versions in rotating order. The [session-only](session.jsonl)
follow-up uses four alternating rounds of 10,000 requests per server and
version. One session cookie per load is reused on fresh connections.
Half the session requests should be denied and half allowed. This measures
repeated lookups, not large numbers of active sessions or constant writes.

The [fixed-core control](pinned.jsonl) repeats NGINX on a hybrid CPU
with the load generator and origin on four performance cores and the
server on three different performance cores. It alternates order over
four rounds with 5,000 POSTs, 5,000 GETs and 2,000 session requests per
version per round. CPU affinity restricts scheduling but does not reserve
cores. This checks sensitivity to placement and run order.

All tables show medians. Changes use the socket build as the baseline.
Whole-container CPU and sampled peak memory include the server, upload
worker and any session service or proxy. Client and origin are separate.
The load generator uses four clients, 40 warmups and new connections.
Memory excludes file cache and counts tmpfs shared memory. Sampling every
5 ms can miss short peaks. Small changes in this loopback test are noisy.

## Session comparison

### Session POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 0.230 | — | 3,195 | — | 13.6 | 1.03 | 2.58 | 3.40 |
| nginx | Shared | 0.163 | +28.9% | 3,339 | +4.5% | 13.2 | 1.00 | 2.41 | 3.25 |
| apache | Socket | 0.577 | — | 2,850 | — | 28.9 | 1.29 | 2.21 | 2.78 |
| apache | Shared | 0.453 | +21.4% | 3,050 | +7.0% | 28.8 | 1.19 | 2.15 | 2.74 |

## Pinned comparison

### Ordinary HTTP POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 0.108 | — | 5,618 | — | 10.6 | 0.65 | 0.96 | 1.14 |
| nginx | Shared | 0.109 | -1.4% | 5,609 | -0.2% | 10.3 | 0.65 | 0.97 | 1.19 |

### Ordinary GETs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 0.096 | — | 6,297 | — | 10.9 | 0.58 | 0.85 | 1.04 |
| nginx | Shared | 0.097 | -1.7% | 6,160 | -2.2% | 10.4 | 0.59 | 0.90 | 1.09 |

### Session POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 0.136 | — | 5,605 | — | 10.9 | 0.63 | 1.08 | 1.53 |
| nginx | Shared | 0.090 | +33.9% | 6,109 | +9.0% | 10.3 | 0.59 | 0.95 | 1.19 |

## Long comparison

### Ordinary HTTP POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 0.196 | — | 2,844 | — | 13.2 | 1.17 | 2.74 | 3.60 |
| nginx | Shared | 0.195 | +0.5% | 2,963 | +4.2% | 13.1 | 1.14 | 2.56 | 3.30 |
| nginx | Rust proxy | 0.471 | -140.2% | 1,984 | -30.2% | 14.0 | 1.89 | 3.10 | 3.71 |
| apache | Socket | 0.472 | — | 2,920 | — | 29.0 | 1.24 | 2.07 | 2.67 |
| apache | Shared | 0.474 | -0.4% | 2,712 | -7.1% | 28.8 | 1.35 | 2.32 | 3.02 |
| apache | Rust proxy | 0.658 | -39.2% | 2,462 | -15.7% | 27.8 | 1.51 | 2.51 | 3.17 |

### Ordinary GETs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 0.175 | — | 3,245 | — | 14.0 | 1.01 | 2.42 | 3.17 |
| nginx | Shared | 0.166 | +5.6% | 3,423 | +5.5% | 13.2 | 0.93 | 2.37 | 3.07 |
| nginx | Rust proxy | 0.439 | -150.5% | 2,159 | -33.4% | 13.9 | 1.74 | 2.91 | 3.52 |
| apache | Socket | 0.447 | — | 3,239 | — | 29.7 | 1.10 | 1.93 | 2.50 |
| apache | Shared | 0.442 | +1.1% | 3,166 | -2.2% | 29.4 | 1.14 | 1.96 | 2.43 |
| apache | Rust proxy | 0.595 | -33.1% | 2,804 | -13.4% | 28.0 | 1.31 | 2.19 | 2.78 |

### Session POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 0.237 | — | 3,094 | — | 13.7 | 1.05 | 2.62 | 3.47 |
| nginx | Shared | 0.162 | +31.8% | 3,424 | +10.7% | 13.2 | 0.96 | 2.34 | 3.20 |
| nginx | Rust proxy | 0.405 | -71.0% | 2,476 | -20.0% | 13.8 | 1.50 | 2.64 | 3.33 |
| apache | Socket | 0.515 | — | 3,085 | — | 29.4 | 1.19 | 2.06 | 2.58 |
| apache | Shared | 0.420 | +18.5% | 3,148 | +2.0% | 29.8 | 1.15 | 2.10 | 2.80 |
| apache | Rust proxy | 0.577 | -12.0% | 3,054 | -1.0% | 28.0 | 1.19 | 2.04 | 2.64 |

## Short comparison

### Multipart archive uploads

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 5.293 | — | 177 | — | 16.8 | 20.74 | 39.30 | 41.44 |
| nginx | Shared | 5.254 | +0.7% | 181 | +2.2% | 15.8 | 20.57 | 37.91 | 40.14 |
| nginx | Rust proxy | 5.617 | -6.1% | 176 | -0.9% | 17.0 | 20.74 | 38.24 | 41.44 |
| apache | Socket | 7.588 | — | 457 | — | 36.2 | 8.19 | 13.70 | 15.63 |
| apache | Shared | 7.857 | -3.6% | 450 | -1.7% | 36.8 | 8.37 | 13.34 | 16.11 |
| apache | Rust proxy | 7.834 | -3.2% | 441 | -3.5% | 32.7 | 8.51 | 14.26 | 16.76 |

### Ordinary HTTP POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 0.197 | — | 2,676 | — | 15.1 | 1.28 | 2.72 | 3.81 |
| nginx | Shared | 0.210 | -6.3% | 2,562 | -4.3% | 14.8 | 1.30 | 3.02 | 3.98 |
| nginx | Rust proxy | 0.542 | -174.5% | 1,718 | -35.8% | 15.7 | 2.20 | 3.65 | 4.41 |
| apache | Socket | 0.519 | — | 2,539 | — | 33.1 | 1.43 | 2.45 | 3.26 |
| apache | Shared | 0.537 | -3.5% | 2,391 | -5.8% | 33.1 | 1.51 | 2.64 | 3.22 |
| apache | Rust proxy | 0.807 | -55.4% | 1,924 | -24.2% | 30.2 | 1.93 | 3.08 | 3.86 |
