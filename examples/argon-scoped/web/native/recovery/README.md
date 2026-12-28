# Native HTTP inspection, session recovery and Apache POST timing

The socket reference is f6103494a. Shared v1 is ea0d106b2. Shared v2
is the crash-recoverable build in this checkout. The Rust HTTP proxy
continues to use its own process-local session map.

## Findings

The original 7.1% Apache POST regression did not reproduce consistently.
Ordinary requests have no Argon token or marker and skip both table access
and the old socket. Six policy-only runs placed all three versions within
0.06 µs per request. Removing the input clone saved about 0.03 µs against
v1. It cannot account for a multi-percent throughput change.

The result depended on scheduling and placement. Changing only Python
dispatch reversed the order of v1 and the socket reference. Three copies
of identical v2 code on different ports measured 6,664 to 7,868 POSTs/s.
The ApacheBench control rotated each build through all three ports and
startup positions. Median throughput was 7,140 for the socket reference,
7,146 for v1 and 7,054 for v2. CPU per request was 173.3, 171.8 and
173.4 µs respectively. V2 lost 1.2% throughput relative to the socket
reference and 1.3% relative to v1. The variation among identical instances
was larger. This is evidence of benchmark variability. It does not isolate
a specific kernel or scheduler cause or rule out a small regression.

Against the socket build the unrestricted Python replay showed Apache
POST throughput up 3.1% over 5,000 requests and down 12.8% over 1,000.
Upload throughput was down 4.4% on Apache and up 3.2% on NGINX.
For session traffic relative to shared v1, NGINX throughput rose 2.4%
and Apache fell 2.7%. Median peak memory increased 0.9 MiB and 0.5 MiB
respectively. Prefer v2 for recovery, with no general speedup claim.

All 1,021,200 timed requests across these experiments returned the
expected status, including 101,600 expected denials. This count excludes
warmups, policy-only invocations and intentionally interrupted connections.

## What changed

* The Rust request document takes ownership of the input bytes. This
  removes one full-body clone. Apache keeps its independent replay copy
  for mod_proxy and NGINX keeps the original chain. The response filter
  still owns response bytes through delivery.
* [Shared storage](../../../src/shared.rs) now holds two images per slot.
  Each image includes the full token, expiry and all 256 marker bits.
  Readers load the published image and recheck the version. They make
  no session RPCs and never acquire the writer mutex.
* A writer tries the slot's process-shared robust mutex, rechecks the
  version and fills the inactive image before publishing it with one
  atomic store. A worker dying before the store leaves the old record
  active. A worker dying after it leaves the new record active. The next
  writer handles owner death and overwrites the inactive image in full.
  See the [Linux robust mutex documentation](https://man7.org/linux/man-pages/man3/pthread_mutexattr_setrobust.3.html).
* The tradeoff is 768 KiB of slots on this x86-64 Linux build, up from
  256 KiB. Both also store the exact policy bytes. Capacity remains
  4,096 sessions with five-minute fixed expiry. A reader retries up to
  64 inconsistent snapshots. Contended updates retain a 1 ms budget.
  Exhaustion and unavailable state return 503.

## Lifecycle

Use one private tmpfs mount per site and generation at /run/argon,
owned by the worker account with mode 0700. Run
`/opt/argon/http-guard --init-sessions` once as that account before
starting the server. The exclusive 0600 file is now **sessions.v2**.
Use a fresh generation when upgrading from v1. Existing v1 sessions
do not migrate. Drain old workers first or use separate mounts.
Never resize or overwrite a live mapping. Workers must share the same
policy bytes, OS, libc ABI and machine. They can reconnect to the same
file after a worker restart. Restart with fresh state after reboot.
This is single-host advisory correlation, not authentication, replicated
storage or crash recovery for the request itself. A killed worker may
drop the in-flight connection.

## Recovery and correctness

The [test-only harness](kill_workers.py) interrupted actual workers with
SIGKILL both midway through the inactive image and immediately after the
version switch. In each case the client lost that connection. After a
partial write, the old marker remained effective and retrying the update
succeeded. After publication both markers survived. An unrelated session
was unaffected. The test hooks are excluded from release builds.

[Cross-worker checks](../../cross_worker.py) exercised two NGINX workers
and three Apache processes with 80 expected denials, 80 controls and 32
pairs of concurrent updates per server. The 49 transaction and 22 upload
assertions also passed on both servers. Parity here means observed HTTP
outcomes, not the ordering of internal match records.

The Rust tests include a second writer death during recovery. The
eight-writer stress check passed 1,000 repetitions after gating test-only
file checks outside the normal write path. Earlier instrumentation had
performed a process-path lookup inside the critical section and one run
hit the 1 ms budget. The release code section was byte-identical before
and after the instrumentation change.

## How to interpret the measurements

[Tables and raw data](results.md) include the initial reproduction, the
Python client controls, ApacheBench, and the full NGINX and Apache panels.
Regenerate the tables with `python3 web/native/recovery/results.py`.

* Timing includes the full server container and excludes the origin and
  client. Four clients create new connections. Memory is sampled every
  5 ms, excluding file cache and counting tmpfs once. Peaks can be missed.
  Full runs rotate order over three rounds. The direct v1 versus v2
  comparison alternates order over four rounds with 10,000 session POSTs
  per version and server. Half the session requests should be denied.
* Apache CPU-affinity controls use disjoint sets of performance cores for
  the server and client/origin. The original driver schedules one Python
  future per request. The second schedules four loops and preserves new
  connections. ApacheBench uses four concurrent connections without
  keepalive, one fixed path and body, and all six request orderings. We rotated ports and container startup order
  across three placements, with a separate identical-build control. It verifies
  5,000 completed requests per turn against Apache's status and duration
  log. Its HTTP dialect, logging and workload differ from the Python
  driver's. Compare versions within each experiment.
* The policy-only control invokes the Rust C interface 100,000 times per
  turn, for six turns per version. It measures thread CPU for a synthetic
  28-byte POST and 204 response. It excludes ModSecurity, replay filters,
  the backend, connection setup and scheduling delays.

## Reproduce

From examples/argon-scoped, follow the [native build prerequisites](../README.md#reproduce-the-original-comparison)
through builder setup. Adjust core IDs for the test machine. Use disposable
containers with a private loopback network. The old builds have their own
lockfiles. All timings use release builds.

```bash
set -eu
export SOCKET_STAGE=$(mktemp -d "$WORK/socket.XXXXXXXX")
export PREV=$(mktemp -d "$WORK/previous.XXXXXXXX")
export STAGE=$(mktemp -d "$WORK/current.XXXXXXXX")
bash web/native/socket-baseline.sh
BASE_REV=ea0d106b2 SOCKET_STAGE="$PREV" bash web/native/socket-baseline.sh
bash build.sh --release --locked
bash web/stage.sh
bash web/native/build.sh
(cd "$WORK/scanner" && cargo test --release --locked)
export PYTHONPATH=web
CLIENT_CPUS=5 python3 -B web/native/recovery/policy.py >"$WORK/ffi.jsonl"
(
  export CLIENT_CPUS=0-3 SERVER_CPUS=4,5,7 SERVERS=apache
  STAGE="$PREV" RUNS=4 PANELS=http,get H=5000 python3 -B web/bench.py socket native >"$WORK/before.jsonl"
  for load in original loops; do
    LOAD_MODE=$load PANELS=http H=10000 python3 -B web/bench.py socket prev native >"$WORK/$load.jsonl"
  done
  python3 -B web/native/recovery/apache_post.py >"$WORK/ab.jsonl"
  for i in 1 2; do AB_ROTATE=$i python3 -B web/native/recovery/apache_post.py >"$WORK/ab$i.jsonl"; done
  AB_SAME=1 python3 -B web/native/recovery/apache_post.py >"$WORK/aa.jsonl"
)
python3 -B web/cross_worker.py
python3 -B web/failures.py
PANELS=http,get,session H=5000 python3 -B web/bench.py socket native http >"$WORK/long.jsonl"
python3 -B web/bench.py socket native http >"$WORK/short.jsonl"
RUNS=4 PANELS=session S=10000 python3 -B web/bench.py prev native >"$WORK/session.jsonl"
for name in before original loops long short session; do python3 web/report.py "$WORK/$name.jsonl"; done
```

To exercise actual worker deaths, use a separate test library. Never
install it into a live server. The harness uses temporary copies and
arms one writer at a time in an isolated container.

```bash
export TEST_LIBRARY="$WORK/kill-test.so"
(
  cd "$WORK/scanner"
  cargo rustc --lib --release --locked -- --cfg test
  cp target/release/libargon_http.so "$TEST_LIBRARY"
  cargo build --lib --release --locked
)
python3 -B web/native/recovery/kill_workers.py
```
