# Benchmark tables

## Apache POST controls

The [policy test](ffi.jsonl) times only the matcher and its C interface. The [ApacheBench test](ab.jsonl) and [second](ab1.jsonl) and [third](ab2.jsonl) placement runs measure whole-server CPU and Apache request durations. Times are in microseconds.

| Version | Policy CPU | Server CPU | Requests/s | Server p50 | Server p95 |
|---|---:|---:|---:|---:|---:|
| Socket | 3.071 | 173.3 | 7,140 | 357.0 | 629.0 |
| Shared v1 | 3.051 | 171.8 | 7,146 | 355.0 | 613.0 |
| Shared v2 | 3.018 | 173.4 | 7,054 | 344.8 | 656.5 |
| replica-1 | — | 170.6 | 7,868 | 340.0 | 559.0 |
| replica-2 | — | 173.5 | 6,664 | 362.0 | 685.0 |
| replica-3 | — | 165.2 | 6,804 | 357.5 | 681.5 |

[Identical-build control](aa.jsonl) uses three copies of shared v2 on separate ports. Compare replicas within this run.

Changes in each table use the first version for that server as the baseline. Shared refers to v2 except in the initial reproduction.

## Initial fixed-core reproduction with Shared v1

Input in [before.jsonl](before.jsonl).

### Ordinary HTTP POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| apache | Socket | 0.177 | — | 5,158 | — | 22.9 | 0.70 | 1.10 | 1.55 |
| apache | Shared | 0.171 | +3.3% | 5,058 | -1.9% | 24.7 | 0.70 | 1.19 | 1.65 |

### Ordinary GETs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| apache | Socket | 0.160 | — | 5,354 | — | 25.1 | 0.66 | 1.10 | 1.47 |
| apache | Shared | 0.162 | -1.3% | 5,776 | +7.9% | 25.4 | 0.61 | 1.05 | 1.44 |

## One Python future per request

Input in [original.jsonl](original.jsonl).

### Ordinary HTTP POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| apache | Socket | 0.179 | — | 5,275 | — | 25.3 | 0.67 | 1.09 | 1.39 |
| apache | Shared v1 | 0.185 | -3.1% | 5,255 | -0.4% | 26.1 | 0.68 | 1.08 | 1.49 |
| apache | Shared v2 | 0.183 | -2.0% | 5,132 | -2.7% | 25.6 | 0.68 | 1.21 | 1.80 |

## Four Python dispatch loops

Input in [loops.jsonl](loops.jsonl).

### Ordinary HTTP POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| apache | Socket | 0.175 | — | 6,328 | — | 25.5 | 0.58 | 0.95 | 1.33 |
| apache | Shared v1 | 0.181 | -3.0% | 6,485 | +2.5% | 25.6 | 0.57 | 0.95 | 1.25 |
| apache | Shared v2 | 0.174 | +0.8% | 6,030 | -4.7% | 25.8 | 0.60 | 1.04 | 1.48 |

## Session-only comparison

Input in [session.jsonl](session.jsonl).

### Session POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Shared v1 | 0.236 | — | 2,707 | — | 13.3 | 1.31 | 2.59 | 3.60 |
| nginx | Shared v2 | 0.236 | -0.1% | 2,772 | +2.4% | 14.2 | 1.30 | 2.52 | 3.48 |
| apache | Shared v1 | 0.415 | — | 3,248 | — | 28.0 | 1.15 | 1.83 | 2.21 |
| apache | Shared v2 | 0.424 | -2.3% | 3,162 | -2.7% | 28.5 | 1.18 | 1.80 | 2.19 |

## Ordinary and session requests

Input in [long.jsonl](long.jsonl).

### Ordinary HTTP POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 0.275 | — | 2,178 | — | 13.7 | 1.66 | 3.13 | 4.05 |
| nginx | Shared | 0.267 | +3.0% | 2,268 | +4.1% | 13.8 | 1.62 | 3.07 | 4.03 |
| nginx | Rust proxy | 0.512 | -86.4% | 2,079 | -4.5% | 13.6 | 1.76 | 2.96 | 3.81 |
| apache | Socket | 0.502 | — | 2,797 | — | 28.3 | 1.30 | 2.23 | 2.76 |
| apache | Shared | 0.480 | +4.5% | 2,885 | +3.1% | 28.8 | 1.28 | 2.13 | 2.59 |
| apache | Rust proxy | 0.662 | -31.7% | 2,575 | -7.9% | 27.2 | 1.42 | 2.33 | 2.87 |

### Ordinary GETs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 0.248 | — | 2,501 | — | 13.7 | 1.46 | 2.77 | 3.59 |
| nginx | Shared | 0.249 | -0.7% | 2,428 | -2.9% | 13.7 | 1.48 | 3.05 | 4.05 |
| nginx | Rust proxy | 0.479 | -93.5% | 2,235 | -10.7% | 14.3 | 1.60 | 3.11 | 4.09 |
| apache | Socket | 0.446 | — | 3,313 | — | 28.7 | 1.10 | 1.81 | 2.21 |
| apache | Shared | 0.453 | -1.6% | 3,193 | -3.6% | 29.2 | 1.14 | 1.90 | 2.30 |
| apache | Rust proxy | 0.599 | -34.2% | 2,933 | -11.5% | 27.8 | 1.23 | 2.06 | 2.64 |

### Session POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 0.306 | — | 2,515 | — | 13.4 | 1.40 | 3.03 | 4.33 |
| nginx | Shared | 0.228 | +25.4% | 2,837 | +12.8% | 13.6 | 1.24 | 2.58 | 3.61 |
| nginx | Rust proxy | 0.440 | -43.7% | 2,417 | -3.9% | 14.1 | 1.48 | 2.97 | 3.96 |
| apache | Socket | 0.522 | — | 3,153 | — | 28.9 | 1.18 | 1.97 | 2.40 |
| apache | Shared | 0.427 | +18.1% | 3,182 | +0.9% | 29.6 | 1.15 | 2.03 | 2.67 |
| apache | Rust proxy | 0.580 | -11.1% | 3,222 | +2.2% | 27.6 | 1.17 | 1.82 | 2.20 |

## Archive uploads and shorter POST run

Input in [short.jsonl](short.jsonl).

### Multipart archive uploads

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 5.503 | — | 166 | — | 16.0 | 22.25 | 44.09 | 48.68 |
| nginx | Shared | 5.255 | +4.5% | 171 | +3.2% | 16.2 | 21.71 | 40.41 | 45.97 |
| nginx | Rust proxy | 5.627 | -2.3% | 170 | +2.4% | 16.4 | 21.39 | 41.50 | 47.77 |
| apache | Socket | 7.090 | — | 479 | — | 35.5 | 7.69 | 13.17 | 15.83 |
| apache | Shared | 7.364 | -3.9% | 458 | -4.4% | 36.3 | 8.14 | 13.26 | 16.16 |
| apache | Rust proxy | 7.516 | -6.0% | 452 | -5.7% | 32.5 | 8.28 | 14.19 | 17.57 |

### Ordinary HTTP POSTs

| Server | Version | CPU ms/request | CPU saved | Requests/s | Rate change | Peak MiB | p50 ms | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| nginx | Socket | 0.257 | — | 2,338 | — | 15.6 | 1.55 | 2.90 | 4.51 |
| nginx | Shared | 0.265 | -3.0% | 2,101 | -10.1% | 15.3 | 1.72 | 3.33 | 4.09 |
| nginx | Rust proxy | 0.515 | -100.0% | 1,914 | -18.1% | 16.0 | 1.88 | 3.51 | 4.39 |
| apache | Socket | 0.474 | — | 2,941 | — | 32.8 | 1.24 | 1.88 | 2.44 |
| apache | Shared | 0.519 | -9.5% | 2,564 | -12.8% | 33.2 | 1.41 | 2.41 | 3.07 |
| apache | Rust proxy | 0.748 | -57.7% | 2,065 | -29.8% | 29.9 | 1.78 | 2.84 | 3.50 |
