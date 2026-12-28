# Upload workers and HTTP inspection benchmark

The upload workload benefits from keeping ClamAV resident. Across these
fixtures the combined stack used 72.6% less CPU per upload on NGINX and
64.3% less on Apache. Ordinary POSTs took more CPU through the extra
proxy hop. Prefer workers on upload routes and enable the HTTP guard
only where the additional checks are useful.

### Multipart archive uploads

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Original | 20.126 | — | 48 | — | 14.0 | 80.79 | 137.76 | 152.02 |
| nginx | Workers | 5.453 | +72.9% | 164 | +241.9% | 15.4 | 22.15 | 42.91 | 47.05 |
| nginx | Workers + HTTP | 5.511 | +72.6% | 172 | +258.5% | 16.2 | 21.10 | 41.08 | 44.61 |
| apache | Original | 20.788 | — | 179 | — | 40.5 | 21.98 | 27.08 | 30.24 |
| apache | Workers | 7.219 | +65.3% | 477 | +166.9% | 31.6 | 7.87 | 12.93 | 15.92 |
| apache | Workers + HTTP | 7.414 | +64.3% | 452 | +153.0% | 32.5 | 8.24 | 14.01 | 16.94 |

### Ordinary HTTP POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Original | 0.208 | — | 2,512 | — | 9.7 | 1.42 | 3.21 | 4.25 |
| nginx | Workers | 0.224 | -7.8% | 2,308 | -8.1% | 14.1 | 1.54 | 2.95 | 3.84 |
| nginx | Workers + HTTP | 0.524 | -152.3% | 1,790 | -28.8% | 15.7 | 2.04 | 3.68 | 4.74 |
| apache | Original | 0.468 | — | 2,624 | — | 23.3 | 1.38 | 2.33 | 2.83 |
| apache | Workers | 0.457 | +2.3% | 2,719 | +3.6% | 28.5 | 1.33 | 2.35 | 2.88 |
| apache | Workers + HTTP | 0.711 | -51.9% | 2,227 | -15.1% | 29.5 | 1.63 | 2.80 | 3.54 |


## Method

Each cell is the median of three runs at four concurrent clients. Each run
starts a new server container and rotates the order of the three versions.
Each panel first sends 40 unmeasured warmup requests. Upload tests send
400 timed multipart requests per run over the same 20 synthetic benign
archives (144 to 21,284 bytes). Ordinary tests send 1,000 short JSON POSTs
per run with no file. They follow the upload test, so resident memory
includes any allocations retained from that panel. Clients open a new
connection per request. Latencies include reading the response body.
This is a local loopback HTTP test, without TLS, using a one-signature
marker database and one scoped join. It is not production capacity testing.

The baseline is 27f31b2d8 built in release mode. The worker reuses the same
patched libclamav and Argon d10049c (historical local snapshot), substituting a C descriptor client for
the shell wrapper. The combined version adds the Rust HTTP/1 guard with
eight request rules and four response rules. All stacks use Ubuntu 24.04.
NGINX uses one worker and ModSecurity v3, Apache uses the event MPM and
ModSecurity v2. Compare within each server. The synchronous upload helper
can occupy the entire single NGINX worker, even with two scanner threads.
Small differences between the worker variants overlap across runs.

Server CPU is the cgroup v2 CPU delta for all processes in that container
divided by timed requests. Peak memory is the highest sampled cgroup
memory.current minus file cache plus shared memory during each run, sampled
every 5 ms. The table shows the median of those peaks. This includes
the web server, ModSecurity, helper and workers, plus the HTTP process
when enabled. It excludes the client and origin, which share a separate
container. Short-lived peaks between samples can be missed.

## Correctness

All 7,200 uploads and 18,000 ordinary POSTs returned the expected status,
including 3,600 expected upload rejections. Direct tests for each server
compared the original and persistent scanner's ordered join records,
completion flag and native alert boolean for 20 archives in both orders.
This does not compare the full list of native ClamAV signature names.
The combined stacks separately passed 20 transaction tests per server.
Session expiry also passed a deterministic clock test. The ordinary POST
benchmark does not measure a high-cardinality active session workload.

With the scanner stopped, a previously allowed upload returned 403 on
both servers. Stopping the guard produced 502 on NGINX and 503 on Apache.
No production instances were changed.

[Raw measurements](measurements.jsonl) · [Reproduction and limitations](../README.md)
