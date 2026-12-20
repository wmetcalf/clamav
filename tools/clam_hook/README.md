# ClamAV rule-driven analysis hooks

For native .argon databases and direct HTTP or Blastbox calls without Python, see the [native integration](../../native-argon/README.md). This page covers the optional socket broker.

Experimental Linux shared-library integration. Both the build switch and the per-process socket setting are required. The scanner selects a layer, the broker submits those bytes to one configured Blastbox engine, and Argon Matrix evaluates the returned values. The scanner consumes a bounded reply before finalizing the layer. Standard bytecode files and the VM ABI are unchanged.

The branch also includes Argon acceleration. That switch is independent. The broker uses the Python RuleSet API for structured matching. The native accelerator alone cannot run this broker.

## Calling a scanner from a rule

**Migration** — setting CLAMAV_ANALYSIS_SOCKET now enables rule-driven dispatch by default. To keep the previous behavior of sending every eligible PDF to the configured engine, explicitly set CLAMAV_ANALYSIS_TRIGGER=pdf. Upgrade the broker before the scanner. Both HTTP backends use the same rules.

### ClamAV logical signature

Load [triggers.ldb](triggers.ldb) alongside your databases in an enabled build. This example selects Titan Arum only after a logical expression matches.

```text
Example.PDF.Active;Engine:51-255,Target:0,External:titanarum;0&(1|2);255044462d;2f4a617661536372697074;2f4f70656e416374696f6e
```

Subsignature 0 matches %PDF-, 1 matches /JavaScript, and 2 matches /OpenAction. Because Target:0 is generic and these strings are unanchored, a container holding literal PDF text can match too. For a stricter selection, anchor the first subsignature with `0:255044462d` or use native container and size constraints. The action consumes the current layer once the native expression and target checks succeed. Its name never becomes an alert.

| Attribute | Action |
|---|---|
| External:titanarum | Request PDF analysis from the configured Titan Arum backend |
| External:redtusk | Request text, OCR and embedded objects from RedTusk |
| External:williamtells | Request barcode decoding from William Tells |
| External:argon | Evaluate the Argon enrichment rules locally before deciding whether to send the layer |

An action requires Engine first with a minimum level of at least 51. One External attribute per logical signature. Combining it with HandlerType or bytecode is invalid. Use a trusted database. A matching rule authorizes transmission of the entire current layer to the operator-configured endpoint. Loading databases into a build without the extension or running without a configured socket does not enable these actions.

### Argon Matrix rule

Use [enrich.json](enrich.json) as the broker's `--rules` file with `--engine titanarum`. To evaluate it on eligible PDFs without an .ldb gate, set CLAMAV_ANALYSIS_TRIGGER=argon in the scanner environment. For a two-stage gate use CLAMAV_ANALYSIS_TRIGGER=rules and an .ldb with External:argon instead. Both modes use the Python binding's scan_enriched_obj method.

```json
{
  "id": "phish:credential_language",
  "strings": {
    "pdf": {"buffer": "payload", "content": "%PDF-"},
    "verify": {"buffer": "text", "content": "verify your account", "nocase": true},
    "pw": {"buffer": "text", "content": "password", "nocase": true}
  },
  "enrich": {"when": "pdf", "tool": "titanarum", "input": "payload", "as": "text", "contract": "bytes"},
  "condition": "pdf and verify and pw"
}
```

Wrap the rule in an array. The broker first supplies the layer as payload. The engine emits an enrichment request when pdf matches. The broker verifies the tool and exact input, calls the backend once, and resumes the rule separately for each extracted text value. Both returned predicates must match in the same value. A gate miss makes no network request unless an independent direct .ldb action selected that engine. An Argon-only gate still uses one local broker call and consumes its budget. Explicit backend findings and extracted files always follow their own contract, independent of the resumed rule's condition.

The first version supports one configured engine per process, byte outputs named text, script, qr or ocr, and only the registered alert IDs below. No rule can supply a command, URL, alternate input slice or credentials. Ordinary rules and enrich rules can share an array with distinct IDs. A missing requested buffer cannot produce a resumed match. Duplicate actions coalesce per layer. Conflicting tools, unsupported requests or an Argon gate with no enrichment rules fail the hook. Returning a child never re-enters these actions.

## Build and exercise

From the fork root, use the normal ClamAV build dependencies and toolchain on Linux.

```sh
cmake -S . -B build -DENABLE_SHARED_LIB=ON -DENABLE_ANALYSIS_HOOK=ON
cmake --build build --target clamscan -j4
python3 tools/clam_hook/smoke.py "$PWD/build/clamscan/clamscan"
(cd tools/clam_hook && python3 -m unittest -v)
cc -Ilibclamav -Ibuild -Ibuild/libclamav tools/clam_hook/raw_scan.c -Lbuild/libclamav -Wl,-rpath,"$PWD/build/libclamav" -lclamav -o build/raw_scan
build/raw_scan "$PWD/build/missing-broker.sock"
```

The smoke test uses an inert PDF, a temporary local signature database and a synthetic broker. It checks disabled mode, two findings, child scanning and loss of the broker. Unit tests compile the actual wire codec and the scanner helper with test doubles. The binding test skips when argon_matrix is absent. The smoke test requires the built shared library and binary.

Install the Python binding from [Argon Matrix](https://github.com/wmetcalf/argon-matrix/blob/f8d05e27341488eeee33e5b9a4c594cc59c7deef/src/python.rs) in the broker environment. Confirm that importing argon_matrix exposes RuleSet.scan_obj and run the binding test. Supply BLASTBOX_API_KEY to the broker process only. Use a trusted Blastbox ingress with an operator-pinned worker, no egress, and a test corpus approved for submission. The broker forwards the selected layer to that endpoint. Ingress job retention applies. Configure the selected engine on the Blastbox host with the corresponding operator setting, for example `BLASTBOX_ENGINE_TITANARUM_NETPOLICY=none`. Ingress can ignore job-level policy when overrides are disabled. The broker rejects an explicitly conflicting job policy. An absent job override does not attest to runtime isolation. Verify operator placement and egress settings before submitting any real file.

```sh
# Run under the same dedicated uid as the scanner in a private directory.
install -d -m 0700 "$HOME/.clam-hook"
python3 tools/clam_hook/broker.py --socket "$HOME/.clam-hook/pdf.sock" \
    --endpoint https://blastbox.example.invalid --engine titanarum \
    --rules tools/clam_hook/rules.json
```

In a second process with the same uid, scan a test PDF. Replace the example endpoint and paths. Use a separate test daemon if testing clamd.

```sh
CLAMAV_ANALYSIS_SOCKET="$HOME/.clam-hook/pdf.sock" build/clamscan/clamscan \
    -d /path/to/clamav-db -d tools/clam_hook/triggers.ldb --allmatch --gen-json sample.pdf
```

The socket parent must be protected against untrusted writes. Both peers verify the effective uid. The broker accepts HTTPS or numeric loopback HTTP only and follows no redirects. Remove a stale socket only after verifying the old process has stopped. To disable the hook, unset CLAMAV_ANALYSIS_SOCKET and restart scanner processes. Use a fresh daemon when changing profiles.

## HTTP backends and deadlines

Choose exactly one operator-configured backend. The scanner still talks to its private local Unix socket. Only the broker handles HTTP and credentials.

- `--endpoint https://blastbox.example.invalid` uses the existing Blastbox submit, poll, metadata and artifact API with BLASTBOX_API_KEY.
- `--api-url https://analysis.example.invalid/v1/scan` posts the selected layer once and expects a synchronous JSON response. Set CLAMAV_ANALYSIS_API_KEY only on the broker. The URL can contain a path. Credentials in URLs, query strings, redirects and plaintext HTTP outside numeric loopback are disallowed. Use a trusted service approved to receive submitted content. The remote service controls retention.

Example for an API allowed five seconds per layer, with ten seconds of hook time across the scan. Replace the reserved example hostname and supply the key in the broker service environment.

```sh
python3 tools/clam_hook/broker.py --socket "$HOME/.clam-hook/pdf.sock" \
    --api-url https://analysis.example.invalid/v1/scan --engine titanarum \
    --rules tools/clam_hook/rules.json --connect-timeout-ms 500 \
    --read-timeout-ms 4500 --total-timeout-ms 5000
```

Configure the scanner process separately. Restart clamd after changing its environment.

```sh
CLAMAV_ANALYSIS_SOCKET="$HOME/.clam-hook/pdf.sock" \
CLAMAV_ANALYSIS_TIMEOUT_MS=5000 CLAMAV_ANALYSIS_BUDGET_MS=10000 \
    build/clamscan/clamscan -d /path/to/clamav-db -d tools/clam_hook/triggers.ldb --allmatch --gen-json sample.pdf
```

| Setting | Default ms | Allowed ms | Scope |
|---|---:|---:|---|
| --connect-timeout-ms | 750 | 1–60000 | Socket connection and TLS setup, bounded by remaining time |
| --read-timeout-ms | 750 | 1–60000 | Idle read including time to first response |
| --total-timeout-ms | 750 | 1–60000 | Whole broker call, including job polling, artifact reads and local rules |
| --poll-wait-ms | 250 | 0–60000 | Blastbox long poll, capped at half the read and remaining budgets |
| CLAMAV_ANALYSIS_TIMEOUT_MS | 750 | 1–60000 | Scanner deadline per layer |
| CLAMAV_ANALYSIS_BUDGET_MS | 2000 | 1–240000 | Scanner cumulative budget per root |

The earliest applicable deadline wins, including ClamAV's native scan deadline. Configure both processes when raising defaults. Read timeouts measure inactivity. Polling and incremental reads never renew the total budget. The scanner enforces its monotonic deadline even during remote DNS resolution or blocked broker work. The broker's request process has a hard watchdog with 50 ms cleanup allowance. No automatic POST retries. A timeout, malformed response, missing data or non-success status cannot produce a successful empty result. A disconnected remote service may continue processing.

### Synchronous API contract

POST the layer bytes with Content-Type application/pdf for PDFs or application/octet-stream otherwise, Accept application/json, Authorization Bearer, X-Analysis-Engine, X-Input-SHA256 (lowercase hex) and X-Timeout-Ms (remaining duration at request construction). Return HTTP 200 with application/json. All six identity and output fields plus schema below are required, with no extras. Echo the input digest and requested engine. The following illustrative response uses placeholders for digests.

```json
{
  "schema": "clam-analysis/1",
  "engine": "titanarum",
  "status": "ok",
  "input_sha256": "<sha256 of raw request body>",
  "detections": ["js_indicator.executable_dropper"],
  "buffers": [{"name": "text", "data_b64": "dGVzdA=="}],
  "files": [{"kind": "embedded", "bytes": 14, "sha256": "<sha256 of decoded file>", "data_b64": "aGFybWxlc3MgY2hpbGQ="}]
}
```

Use empty arrays for absent outputs. Only a complete response may set status to ok. The encoded body cap is 12 MiB. At most 32 detection entries, 256 buffer entries and eight files are allowed, subject to the remaining native budgets. The direct detection allowlist accepts js_indicator.executable_dropper only for titanarum. Other engines return an empty detection array and supply rule inputs. Buffers named text, qr, script or ocr use standard base64. Each value is independently evaluated by local Argon rules. Files use embedded or decoded, a decoded byte count, a SHA-256 digest and standard base64. Files are scanned recursively. Remote filenames, commands and ClamAV signature strings are never accepted. See test_api.py for executable request and response examples.

## Engine contracts

One configured engine per broker. Input cannot override the engine, endpoint, rule path or network policy. The broker submits multipart file, engine and net_policy=none, polls the job, reads dispatcher-validated metadata and retrieves selected artifacts by ID. It rechecks input and artifact digests, lengths, engine and completion. Artifact paths and supplied filenames never enter ClamAV.

| Engine | Selected output | Treatment |
|---|---|---|
| [Titan Arum](https://github.com/wmetcalf/pdf-titan-arum/blob/c38fe08705d975439e23b68cdb47c5233d765c82/blastbox-engine.toml) | Summary v1, text, script, embedded_file, executable_dropper warning | Argon text and script buffers, child bytes, one mapped engine finding |
| [RedTusk](https://github.com/wmetcalf/redtusk/blob/e6a40f8f1f294f0b2883d23147ec73e4ff8d747e/blastbox-engine.toml) | EmbeddedResource, ExtractedText, redtusk:ocr, embedded_file | Argon text and OCR buffers, child bytes |
| [William Tells](https://github.com/wmetcalf/william-tells/blob/main/blastbox-engine.toml) | wtqrk.scan/1 payloads | Argon QR buffers. Merely decoding a barcode raises no alert |

Classification in envelope.detected has no malware meaning here. Warnings outside the mapped Titan analysis families fail the request. Reports, thumbnails, screenshots, exported pages and unselected artifact kinds stay with Blastbox. Argon evaluates each text, script, OCR or QR value separately via scan_obj. Repeated values for a given name are joined with LF only for return to ClamAV. A buffer is never automatically parsed as a file. Metadata collection records only SHA-256 per returned buffer name on the current layer.

The example rules are plumbing tests. Do not enforce them as production signatures. The fixed code table is shared by broker.py and scanners.c. Unknown rule IDs fail startup. New IDs need coordinated code and tests.

| Code | Source | Native ClamAV alert |
|---|---|---|
| 1 | phish:credential_language | Argon.PDF.CredentialLanguage.UNOFFICIAL |
| 2 | phish:qr_link | Argon.PDF.QRLink.UNOFFICIAL |
| 3 | Titan js_indicator.executable_dropper | Blastbox.PDF.ExecutableDropper.UNOFFICIAL |

## BBH2 and BBH1 binary contract

Rule-driven requests use magic BBH2 and add one byte between the fixed 64-byte request header and the unmodified layer. Bits 0, 1, 2 select Titan Arum, RedTusk and William Tells respectively. Bit 3 asks for local Argon gating. Bit 7 marks PDF transport. Bits 4–6 must be zero. The declared byte count and digest cover the layer only. BBH1 remains available for unconditional PDF dispatch. The response echoes the corresponding protocol magic.

This first implementation replaces the earlier draft JSON framing between C and Python with a fixed binary layout. JSON stays on the Blastbox side. All integers are unsigned big endian. Each stream carries one transaction. Each sender half-closes or closes after its body. The recipient rejects extra bytes. A prefix is 52 bytes consisting of ASCII BBH1 or BBH2, a fresh 16-byte random request ID and the 32-byte SHA-256 of the submitted layer. The response must echo the entire prefix.

| Message | Python struct | Fields in order |
|---|---|---|
| Request | !52sIBBHI | prefix, input bytes, recursion depth, remaining file count, remaining call ms, remaining output bytes |
| Response | !52sBBBBI | prefix, status, detection count, buffer count, file count, sum of data lengths |
| Item | !BI32s | kind, byte length, SHA-256, followed immediately by the raw data |

The request body contains exactly the current fmap slice. The success response body starts with one byte per unique detection in order, then all buffer items, then all file items. Status 0 means completed, 1 timeout and 2 failure. An error has no consumable payload. Buffer IDs 1–4 are text, QR, script and OCR respectively. File IDs 16 and 17 mean embedded and decoded. Blastbox adapters emit 16. The synchronous API supports both. File names are synthesized locally. Files must exceed five bytes for ClamAV to scan them. A direct echo of the input is rejected.

## Boundaries and operational limits

- Up to four calls per root. Defaults are 2,000 ms cumulative and 750 ms per call. The C side enforces an absolute monotonic cutoff. The broker forks up to four same-uid processes with an adjustable deadline watchdog. A slow or saturated service causes an incomplete scan. Remote jobs may continue after disconnect. Configure independent Blastbox job and retention limits.
- At most 8 MiB of input per eligible layer, 8 MiB combined returned data and eight children per root. Each reply has at most four named buffers of 256 KiB each. The header permits 32 findings but the initial allowlist permits only three unique codes. Metadata HTTP responses are capped at 1 MiB.
- Validate the entire frame before emitting findings. First-hit mode can stop before child scans. All-match follows native callback behavior. Returned children use cli_magic_scan_buff, the ordinary scan limits and the same root context. External hooks are suppressed throughout returned child subtrees. Clean-cache reads and writes are bypassed for the entire enabled scan including containers.
- A required failure is sticky at the root when no native positive or trust verdict supersedes it. The hook runs on normal parser fall-through. Raw-only, trusted, aborted and early-exit paths retain native semantics. There is no signed bundle loader, cross-engine fan-out or remote cancellation yet. The default time budget assumes warm workers. Measure it locally before any rollout.
