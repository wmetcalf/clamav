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
export CLAMAV_ARGON_PIN=/etc/clamav/dispatcher-public.pem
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

The native Rust client requires an operator-pinned P-256 public key in PEM format for Blastbox. Load the key from a trusted source before starting ClamAV. The verifier checks the ES256 signature over the canonical v1 attestation, the derived key ID, job ID, engine, input digest and exact metadata digest. It requires a completed job with effective network policy none. Missing or invalid receipts prevent use of the entire result. The direct HTTP contract uses its own transport and has no dispatcher receipt.

### Silent LDB routing

Leave CLAMAV_ARGON_ROUTE unset to disable routing. An empty value is invalid. This setting applies to every engine compiled in the process. Set CLAMAV_ARGON_ROUTE to the exact unsigned local LDB name before database load, for example Blastbox.Route.Pdf. Supply the name as written in the file without ClamAV’s .UNOFFICIAL suffix.

~~~text
Blastbox.Route.Pdf;Target:0;0;0:255044462d
~~~

Only the selected Blastbox.Route.* rule becomes silent. With routing disabled this database entry is an ordinary detection. Install it together with the route configuration. A match submits the current layer even if no .argon rule qualifies. Use the LDB expression to control submission. Matching Argon rules share that request and evaluate the verified result. Without Argon rules ClamAV still rescans verified child files. A miss blocks enrichment while local rules continue. Child scans cannot submit again. The engine supports one configured route and one dispatcher key per load. A missing or duplicate configured route fails database loading or compilation.

### Matching rendered PNGs

ClippyShot, email-render and ics-ics-baby can return signed metadata listing rendered PNG artifacts. A gated rule requests one derived buffer through its enrichment alias. The scanner fetches images only when a qualifying rule requests one of the following buffers.

| Alias | Value | Matching |
| --- | --- | --- |
| `render_phash` | Rosetta Squint 8×8 perceptual hash | Hamming distance |
| `render_dhash` | 8×8 horizontal difference hash | Hamming distance |
| `render_ahash` | 8×8 average hash | Hamming distance |
| `render_chash` | Color hash with four bits per bin | Hamming distance with `"binbits": 4` |
| `render_ocr` | English Tesseract text per image | Content or regex |
| `render_qr` | Decoded bytes per QR code | Content or regex |

The [sample rules](examples/render.argon) use the synthetic HTML mail fixture. They share one email-render job. The hash reference is a test value. Use a reference from the same rendering profile for real rules. For calendars with rich HTML, an Argon gate on the original BEGIN:VCALENDAR bytes worked in cases where ClamAV's ordinary LDB scan missed the calendar.

For OCR rules, set `CLAMAV_ARGON_TESSERACT` to an absolute executable path at database load. Install English language data. Rust starts Tesseract locally as the scanner user with a cleared environment, one OpenMP thread and sparse-text segmentation. The process receives grayscale pixels via an anonymous file. Its runtime counts against the enrichment deadline. Configure the timeout to cover both cold worker startup and analysis of all requested images. The integration tests use 55 seconds per call.

The adapter verifies the dispatcher receipt and metadata first, then checks the size and SHA-256 of every fetched image. It decodes each PNG once and computes only the requested features. Each hash is passed to Argon as a hexadecimal string. Each page and QR payload is evaluated independently. A rule emits at most one alert per layer. QR data stays local and URLs are never followed.

A response can contain up to 16 processed images, 12 million pixels per image, 8192 pixels per dimension and 32 million pixels total. Image bytes and derived buffers consume the existing shared byte budget. ClippyShot reports must be complete and account for each page through a rendered image or an explicitly recorded skipped blank page. A signed all-blank ClippyShot result needs no images and yields no visual hits. Otherwise missing images, invalid PNGs, digest failures, OCR failures or exhausted budgets make enrichment incomplete. Local matches survive. In-process image operations check the deadline between operations.

### Local worker verification

The opt-in suite uses pytest, Blastbox with host dependencies, python-docx, Pillow, qrcode, English Tesseract on PATH, Docker and gVisor. Run it from the source root. Select a subset with pytest's `-k` option, e.g. `-k email-render`. Each case requires only its own local worker image.

~~~sh
CALLOUT_CLAMSCAN=build/clamscan/clamscan CALLOUT_CERTS=certs \
  BLASTBOX_TEST_LOCAL_CALLOUT=1 python -m pytest -q native-argon/tests/test_workers.py
~~~

Set `CALLOUT_CLAMD=build/clamd/clamd` alongside the variables above to repeat the three visual cases over a private Unix socket and compare ordered ALLMATCHSCAN alerts with clamscan.

The fixture creates temporary keys, starts a loopback dispatcher with an in-memory job store, and requires runsc. Every case has a routing miss and a synthetic positive control. Each positive checks the submitted digest and a match against the signed response. These example rules test data flow and make no claims about maliciousness.

| Worker image | Input and checks |
| --- | --- |
| email-convert:dev | Quoted EML, normalized child detection, first-match and wrong-key rejection |
| email-render:dev | Plain and HTML mail, standalone ICS and a multipart invitation. Check image hashes, image integrity, calendar display and capture roles |
| ics-ics-baby:dev | REQUEST event, preview PNG and Outlook-style PNG |
| titanarum-cold-worker:dev | PDF at offset zero, signed report content type |
| redtusk-burst-worker:agent | Generated DOCX, reported Office content type |
| clippyshot-cold-worker:argon-gvisor | Generated DOCX, reported Office content type and verified page images |
| violetsvg:argon-local | Static SVG inspection, reported width |

Each case uses one configured engine. The visual cases compare all four hashes with Python Rosetta Squint references and exercise OCR, QR, one-bit thresholds and negative controls. The test harness independently checks the stored image digests and capture roles.

The two local test images can be built from the existing ClippyShot image and a VioletSVG checkout. The ClippyShot configuration below is specific to an isolated runsc worker. The VioletSVG test adapter uses only the static analysis API from revision `097d86e`. It runs inside the worker, with no JavaScript execution or image hashing. The scanner calls Rust and libcurl directly.

~~~sh
docker build --pull=false --network=none -t clippyshot-cold-worker:argon-gvisor - <<'EOF'
FROM clippyshot:seccomp-master
ENV BLASTBOX_ENGINE=clippyshot.engine:ClippyShotEngine CLIPPYSHOT_SANDBOX=container CLIPPYSHOT_WARN_ON_INSECURE=1
ENTRYPOINT ["/opt/clippyshot/bin/python","-m","blastbox.worker.cold"]
CMD []
EOF

# Set VIOLET_SRC to the VioletSVG repository root. Use Python 3.12 on the worker architecture.
context=$(mktemp -d)
cp native-argon/tests/violet_worker.py "$VIOLET_SRC/violet_svg/violet_svg.py" "$context/"
python3.12 -m pip download --only-binary=:all: -d "$context/wheels" beautifulsoup4 regex lxml
docker build --pull=false --network=none -t violetsvg:argon-local -f - "$context" <<'EOF'
FROM clippyshot-cold-worker:argon-gvisor
USER root
COPY wheels /wheels
RUN /opt/clippyshot/bin/python -m pip install --no-index --find-links=/wheels beautifulsoup4 regex lxml
COPY violet_svg.py violet_worker.py /opt/violet/
ENV PYTHONPATH=/opt/violet BLASTBOX_ENGINE=violet_worker:VioletEngine OPENBLAS_NUM_THREADS=1
USER clippy
EOF
~~~

## Limits and failure behavior

Default call and cumulative analysis budgets are 750 and 2000 ms, capped at 60000 and 240000 ms. Connect, request and poll defaults are 750, 5000 and 250 ms, each configurable from 1 to 60000 ms. The smaller remaining deadline wins. Local matching and synchronous system DNS cannot be forcibly interrupted. Use an asynchronous-resolver libcurl build for bounded DNS. A timed-out Blastbox job may continue remotely.

The adapter accepts up to 8 MiB per database and per input layer, 100000 rules including up to 128 gated rules, and 32 unique hits per layer. Each top-level scan allows four enrichment calls, eight returned children and 8 MiB of decoded results shared with any configured legacy hook. Each result allows 256 buffers, including projections, with up to 256 KiB per byte buffer. Projections consume the shared byte budget and cannot use reserved render aliases. Structured and signals trees are individually limited to 2 MiB, 16384 nodes and depth 32. HTTP bodies are bounded before decoding. Failed enrichment, oversized layers and malformed responses make an otherwise clean scan incomplete. Independent local alerts survive. Normal ClamAV early exits, trust decisions and small-layer skips still apply.

This implementation supports one backend per engine, one enrichment stage, and stateless rules. It excludes correlation state, extra context inputs, agent tools and packaged .argon entries inside archive databases.
