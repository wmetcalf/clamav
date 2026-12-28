# Persistent uploads and HTTP correlation

See also the [native NGINX and Apache comparison](native/README.md).

This Linux prototype uses the same two ModSecurity connectors as the original
upload experiment. It has two independent components.

1. **Upload scanning.** The phase-2 FILES_TMPNAMES hook invokes a small C
   client. It checks the temporary file and passes its open descriptor
   over a private Unix socket. Two threads share a compiled libclamav
   engine and an Argon plan. Each file gets a new correlation session,
   including files from the same POST. The client treats unavailable
   workers, incomplete scans and timeouts as a rejection. There is still
   a helper process and a synchronous wait per file.
2. **HTTP inspection.** For requests accepted by ModSecurity, point the
   reverse proxy at the Rust HTTP/1 guard on loopback 8184. The guard sends
   allowed requests to a fixed origin on 8183. It evaluates Argon rules on
   native byte buffers, without serializing messages to JSON. This is a
   shared upstream proxy process, not a module linked into either server.
   It sees the web server's forwarded URI and headers, not the original
   wire representation. Responses are inspected before delivery. A blocked
   response cannot undo work the origin has already performed.

The test configuration is for one isolated site. TLS should terminate at
the web server. No production server configuration is changed by the harness.

## Policy

[http.json](http.json) supplies two ordinary Argon rule arrays. The adapter
interprets rule IDs beginning with `deny.` as HTTP 403, `remember.` as markers
to retain after successful responses, and other IDs as transaction-only.
These are conventions of the adapter. Rules can match these buffers.

| Stage | Available buffers |
|---|---|
| Request | `request.method`, `request.path`, `request.query`, `request.header.<lowercase-name>`, `request.body`, `session.hit` |
| Response | `response.status`, `response.header.<lowercase-name>`, `response.body`, `request.hit`, `session.hit` |

Hit buffers contain individual IDs between vertical bars, such as
`|remember.first|`. Request hits are visible only to that request's response.
Prior session state is read once before scanning a request. The example
relates a first request to a later request and a response to a later request.
It does not retain the raw bodies, file contents or header values in the session map.

The server issues a random 128-bit `__Host-argon` cookie with Secure, HttpOnly,
SameSite=Strict, Path=/ and a five-minute absolute lifetime. Unknown tokens
cannot choose the storage key. The cookie is stripped before origin forwarding.
The in-memory map holds up to 4,096 entries. Expired state is ignored at
lookup and reclaimed on access or capacity pressure. A full live table
returns 503 when a new entry is needed. State does not survive a restart
or span replicas. A client can discard a cookie, so this is advisory
correlation, never authentication. The loopback test explicitly replays
the cookie without a browser. It does not validate TLS.

## Limits and deployment considerations

The example limits multipart uploads to eight extracted files per request
and rejects file extraction limit errors. Keep the underlying extraction limit
above eight. The native NGINX proxy requires the empty Accept-Encoding
proxy_set_header directive shown in bench.py to request identity bodies.

The example buffers up to 8 MiB per request and response and bounds concurrent
connections to 16. It rejects encoded bodies, trailers and upgraded protocols.
It is not intended for streaming, tunnels or arbitrary forward proxy traffic.
Use a supervised service, a freshly created private socket directory at
startup, and an isolated site per session table. The worker locks its private runtime directory via scan.lock and reclaims a stale scan.sock after termination. The ClamAV
time limit is 4.5 seconds and the client alarm is six seconds. The HTTP
inspection timeout is eight seconds. These are not hard CPU limits on
synchronous native code. A missing ModSecurity rule or helper invocation
is outside the worker's failure handling.

The archive pair rule also matches legitimate application bundles. The test
intentionally rejects those examples to verify routing. Start with monitoring
and add independent trust signals before using a blocking policy.

## Reproduce

Follow the parent [build instructions](../README.md) through the libclamav
build and create the Docker test image. Set CLAM_SRC, CLAM_BUILD, ARGON_SRC
and WORK as described there. Use a local Docker daemon with systemd cgroup v2
and a readable host cgroup filesystem. Run from this directory.

```bash
bash benchmark.sh
```

This rebuilds the original release-mode executable from 27f31b2d8. To use
an existing baseline, export COLD with its absolute path. The benchmark
rotates three configurations across three rounds. To rerun the failure
checks, point STAGE to the new WORK/waf.* directory and run
`python3 failures.py`. The failure tests stop only disposable test processes.

## Shared HTTP rules

The [HTTP buffer contract](http-contract.md) applies to the native modules,
the Rust proxy and offline HAR replay. Use a full checkout for historical
benchmarks. The scripts pin each example revision in this branch and overlay
the local archive helper to build with the public Argon Matrix dependency.
