# One policy for HTTP transactions

Use [http.json](http.json) unchanged in the native NGINX and Apache adapters,
the Rust proxy and HAR replay. The two arrays contain ordinary Argon Matrix
JSON rules. The host decides what to do with matching IDs. A catalog can map
source fields into these buffers once it identifies a single exchange.

| Buffer | Meaning |
| --- | --- |
| request.method | HTTP method bytes |
| request.path | Adapter-visible path with unreserved ASCII percent escapes decoded once |
| request.path_raw, request.query | Adapter-visible path before this decoding and query without the question mark |
| request.header.NAME, response.header.NAME | One buffer per observed value with a lowercase field name |
| request.body, response.body | Complete identity body, up to 8 MiB each |
| response.status | Decimal status |
| request.hit | One pipe-delimited request ID per hit in this exchange |
| session.hit | One pipe-delimited prior marker per hit in the live session |

Scope each exchange separately. A catalog of field paths cannot establish
that independently flattened request and response arrays belong together.
The adapters exclude framing headers and the private request cookie.
Range requests and partial responses are unsupported. Use the same path representation as the application. Apache normalizes paths
before proxying, while HAR records the captured URL. Servers may also combine
repeated headers or rewrite fields. Compare buffers before assuming parity.

A request deny ends the exchange. The response can match request hits.
Live hosts commit remember IDs only after an allowed 2xx response. Session
IDs are site-local, with a fixed five-minute lifetime and 256 marker slots.
Use simple marker IDs without a pipe. The native store belongs to a single
policy generation. The proxy uses a process-local map.

## Replay a complete capture

Run from the example directory after a release build.

```sh
guard="$WORK/scanner/target/release/http-guard"
"$guard" web/http.json --har capture.har
python3 web/har_parity.py "$guard"
```

Replay reads a bounded 32 MiB HAR and prints one JSON result per entry,
including the zero-based index and matched IDs. A request denial skips the
response. Replay never blocks traffic or infers a session from URL, cookies,
or adjacent entries. Session history is unavailable and session-dependent
rules cannot be validated offline. Use the live cross-worker suite for those.

Supply absolute HTTP(S) URLs, header arrays, request bodySize and response
content.size. Supply nonempty bodies in postData.text and content.text as
UTF-8 or explicitly tagged base64. Unknown sizes, missing required bytes,
unsupported content codings and capped scans report incomplete and cause a
nonzero exit. A capture may already be redacted or transcoded. Matching byte
counts alone cannot establish that it preserves the original traffic.

## Source and ordered checks

Argon Matrix now owns buffer names, normalization, policy loading and HAR
replay through its optional http-contract feature. Server lifecycle, cookie
issuance, blocking and session state stay here. Use the companion revision
listed in the example README. The previous public revision lacks this feature.

After building the native modules and exporting the benchmark environment,
run from examples/argon-scoped with a disposable stage.

```sh
cmp web/http.json "$ARGON_SRC/examples/http.json"
cmp web/exchanges.json "$ARGON_SRC/integrations/exchanges.json"
MODULE_STAGE="$STAGE" bash web/trace-test.sh
```

This builds a disposable instrumented copy for serial loopback checks. It
records ordered IDs per phase and checks origin status on both servers,
with and without the proxy. Never deploy the instrumented copy.
