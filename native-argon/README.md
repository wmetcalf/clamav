# Native Argon Matrix rules in libclamav

This experimental Linux shared build loads standalone UTF-8 Argon Matrix databases from a file or database directory. The scanner calls the Rust matcher and libcurl in process. Python, a socket broker and the separate pattern accelerator are unnecessary. The existing [.ldb external hook](../tools/clam_hook/README.md) still uses its own broker when configured.

## Build and verify

Install the usual ClamAV build dependencies, a current stable Rust toolchain, Cargo, and libcurl development files with MIME and TLS support. The first Cargo build needs access to the pinned Argon Matrix Git revision and crates.io or a prepopulated cache. This optional crate is outside ClamAV's vendored workspace. CMake uses the checked-in Cargo.lock with --locked.

```sh
cmake -S . -B build -DENABLE_SHARED_LIB=ON -DENABLE_NATIVE_ARGON=ON
cmake --build build --target clamscan clamd -j4
cargo test --locked --manifest-path native-argon/Cargo.toml
sh native-argon/tests/smoke.sh build/clamscan/clamscan
python3 native-argon/tests/daemon.py build/clamd/clamd
```

The smoke test runs seven HTTP cases and starts a single-request loopback fixture. With all matches enabled, expect ExtractedText, Combined and LocalMarker. Only the returned child contains the LocalMarker string. For transport testing alone run `cc -std=c11 native-argon/tests/http.c -pthread -lcurl -o /tmp/argon-http && /tmp/argon-http`.

Install libclam_argon.so alongside libclamav and make both discoverable by the dynamic linker. The build option defaults off. A local rule needs no backend settings.

```sh
printf CLAM-ARGON-LOCAL-MARKER > /tmp/argon-marker
build/clamscan/clamscan -d native-argon/examples/local.argon /tmp/argon-marker
```

Expected result is `Argon.Test.LocalMarker.UNOFFICIAL FOUND` and exit code 1. Explicit -d arguments replace the default database selection. Add your normal databases separately.

## Enrichment

Only load trusted rules. A matching gate can send the entire current layer, including sensitive content, to the configured endpoint. Set one engine and exactly one backend before loading gated databases. Configure secrets through the service environment. Leave CLAMAV_ANALYSIS_SOCKET unset to disable the older broker.

```sh
export CLAMAV_ARGON_ENGINE=titanarum
export CLAMAV_ARGON_BLASTBOX_URL=https://blastbox.example.org
export CLAMAV_ANALYSIS_TIMEOUT_MS=15000 CLAMAV_ANALYSIS_BUDGET_MS=30000
export CLAMAV_ARGON_CONNECT_MS=750 CLAMAV_ARGON_REQUEST_MS=5000 CLAMAV_ARGON_POLL_MS=250
# Supply BLASTBOX_API_KEY through the environment.
build/clamscan/clamscan --allmatch -d native-argon/examples/blastbox.argon invoice.pdf
```

For direct HTTP, unset CLAMAV_ARGON_BLASTBOX_URL, set CLAMAV_ARGON_HTTP_URL to the complete URL, supply CLAMAV_ANALYSIS_API_KEY, and load [http.argon](examples/http.argon). HTTPS uses certificate and host checks. Plain HTTP is limited to 127.0.0.1 with an explicit port. Both clients use bearer authentication without redirects or proxies.

[local.argon](examples/local.argon) sees the original binary layer as payload. In a gated rule, enrich.when selects a predicate, tool must equal the configured engine and input must be payload. Each matching gate resumes independently after one shared backend result per layer.

* With contract bytes, as selects a returned buffer name. Each value is evaluated separately.
* With contract json, as names the structured root. [blastbox.argon](examples/blastbox.argon) combines report.metadata.fields.doc_title with a text buffer and the original PDF marker. Use path for precise field selection. Buffer selectors also see JSON leaf names. Multiple returned values share a document in JSON mode. Argon output projections are supported.
* The signals namespace contains direct detection codes or Blastbox warning objects. Only a matching local rule supplies the ClamAV alert name. Rule IDs must be unique after replacing colons with dots. Labels use Argon.&lt;id&gt;.UNOFFICIAL.
* Returned files run through normal recursive ClamAV scanning, including local Argon rules. Further enrichment is suppressed in that subtree. Use --allmatch to continue past the first detection.

### Direct HTTP response

POST raw bytes as application/pdf or application/octet-stream with X-Analysis-Engine, X-Input-SHA256 and X-Timeout-Ms. Return 200 application/json. Echo the engine and exact lowercase input digest. The native extension adds structured to clam-analysis/1. It is required for JSON rules. The following example corresponds to the exact bytes ARGON-EXTRACT-ME without a newline.

```json
{
  "schema": "clam-analysis/1",
  "engine": "titanarum",
  "status": "ok",
  "input_sha256": "39acf18d76e3b7b0bb3f4a85c755ec93d7e115619ffa468dfc55e914f7ca5360",
  "detections": [],
  "buffers": [{"name":"text","data_b64":"VkVSSUZZIFlPVVIgQUNDT1VOVCBwYXNzd29yZA=="}],
  "structured": {"document":{"brand":"Example Bank"}},
  "files": []
}
```

Each file carries kind (embedded or decoded), bytes, sha256 and data_b64. See the [fixture](tests/http.c). The native client verifies size and digest and rejects a copy of the parent.

### Blastbox

POST multipart file, engine and net_policy=none to /v1/jobs. Poll the returned job ID until done and validate /metadata against the input digest and engine. The payload becomes the JSON root. Recognized extraction nodes produce text, ocr and qr buffers. Script artifacts become script buffers. Embedded files are fetched by artifact ID and verified before recursion.

The [mail fixture](examples/mail.argon) uses the email-convert engine. It looks for a synthetic marker in the original bytes and matches the first normalization in the returned JSON. For mail-convert/1 the declared message count must agree with the artifact list. Each message-NNNNNN.eml is fetched by ID, checked against the declared size and SHA-256, and passed back through ClamAV. The example detection is for testing only.

The native client trusts the configured ingress for metadata and artifact digests. It currently lacks independent verification of the signed dispatcher receipt. Use a trusted local test ingress for this prototype.

## Limits and failure behavior

Default call and cumulative analysis budgets are 750 and 2000 ms, capped at 60000 and 240000 ms. Connect, request and poll defaults are 750, 5000 and 250 ms, each configurable from 1 to 60000 ms. The smaller remaining deadline wins. Local matching and synchronous system DNS cannot be forcibly interrupted. Use an asynchronous-resolver libcurl build for bounded DNS. A timed-out Blastbox job may continue remotely.

The adapter accepts up to 8 MiB per database and per input layer, 100000 rules including up to 128 gated rules, and 32 unique hits per layer. Each top-level scan allows four enrichment calls, eight returned children and 8 MiB of decoded results shared with any configured legacy hook. Each result allows 256 buffers up to 256 KiB each. Structured and signals trees are individually limited to 2 MiB, 16384 nodes and depth 32. HTTP bodies are bounded before decoding. Failed enrichment, oversized layers and malformed responses make an otherwise clean scan incomplete. Independent local alerts survive. Normal ClamAV early exits, trust decisions and small-layer skips still apply.

This implementation supports one backend per engine, one enrichment stage, and stateless rules. It excludes correlation state, extra context inputs, agent tools and packaged .argon entries inside archive databases.
