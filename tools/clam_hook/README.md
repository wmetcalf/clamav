# ClamAV PDF analysis hooks

Experimental Linux shared-library integration. Both the build switch and the per-process socket setting are required. The scanner selects a PDF layer, the broker submits those bytes to one configured Blastbox engine, and Argon Matrix evaluates the returned values. The scanner consumes a bounded reply before finalizing the layer. Standard bytecode files and the VM ABI are unchanged.

The branch also includes Argon acceleration. That switch is independent. The broker uses the Python RuleSet API for structured matching. The native accelerator alone cannot run this broker.

## Build and exercise

From the fork root, use the normal ClamAV build dependencies and toolchain on Linux.

```sh
cmake -S . -B build -DENABLE_SHARED_LIB=ON -DENABLE_ANALYSIS_HOOK=ON
cmake --build build --target clamscan -j4
python3 tools/clam_hook/smoke.py "$PWD/build/clamscan/clamscan"
(cd tools/clam_hook && python3 -m unittest -v)
```

The smoke test uses an inert PDF, a temporary local signature database and a synthetic broker. It checks disabled mode, two findings, child scanning and loss of the broker. Unit tests compile the actual wire codec and the scanner helper with test doubles. The binding test skips when argon_matrix is absent. The smoke test requires the built shared library and binary.

Install the Python binding from [Argon Matrix](https://github.com/wmetcalf/argon-matrix/blob/f8d05e27341488eeee33e5b9a4c594cc59c7deef/src/python.rs) in the broker environment. Confirm that importing argon_matrix exposes RuleSet.scan_obj and run the binding test. Supply BLASTBOX_API_KEY to the broker process only. Use a trusted Blastbox ingress with an operator-pinned worker, no egress, and a test corpus approved for submission. The broker forwards the selected PDF layer to that endpoint. Ingress job retention applies. Configure the selected engine on the Blastbox host with the corresponding operator setting, for example `BLASTBOX_ENGINE_TITANARUM_NETPOLICY=none`. Ingress can ignore job-level policy when overrides are disabled. The broker rejects an explicitly conflicting job policy. An absent job override does not attest to runtime isolation. Verify operator placement and egress settings before submitting any real file.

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
    --allmatch --gen-json sample.pdf
```

The socket parent must be protected against untrusted writes. Both peers verify the effective uid. The broker accepts HTTPS or numeric loopback HTTP only and follows no redirects. Remove a stale socket only after verifying the old process has stopped. To disable the hook, unset CLAMAV_ANALYSIS_SOCKET and restart scanner processes. Use a fresh daemon when changing profiles.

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

## BBH1 binary contract

This first implementation replaces the earlier draft JSON framing between C and Python with a fixed binary layout. JSON stays on the Blastbox side. All integers are unsigned big endian. Each stream carries one transaction. Each sender half-closes or closes after its body. The recipient rejects extra bytes. A prefix is 52 bytes consisting of ASCII BBH1, a fresh 16-byte random request ID and the 32-byte SHA-256 of the submitted layer. The response must echo the entire prefix.

| Message | Python struct | Fields in order |
|---|---|---|
| Request | !52sIBBHI | prefix, input bytes, recursion depth, remaining file count, remaining call ms, remaining output bytes |
| Response | !52sBBBBI | prefix, status, detection count, buffer count, file count, sum of data lengths |
| Item | !BI32s | kind, byte length, SHA-256, followed immediately by the raw data |

The request body contains exactly the current fmap slice. The success response body starts with one byte per unique detection in order, then all buffer items, then all file items. Status 0 means completed, 1 timeout and 2 failure. An error has no consumable payload. Buffer IDs 1–4 are text, QR, script and OCR respectively. File IDs 16 and 17 mean embedded and decoded. Current adapters emit 16. File names are synthesized locally. Files must exceed five bytes for ClamAV to scan them. A direct echo of the input is rejected.

## Boundaries and operational limits

- Up to four calls and 2,000 ms of cumulative broker work per root. Each call gets at most 750 ms or the remaining native deadline. The C side enforces an absolute monotonic cutoff. The broker forks up to four same-uid processes with an 800 ms watchdog. A slow or saturated service causes an incomplete scan. Remote jobs may continue after disconnect. Configure independent Blastbox job and retention limits.
- At most 8 MiB of input per eligible PDF, 8 MiB combined returned data and eight children per root. Each reply has at most four named buffers of 256 KiB each. The header permits 32 findings but the initial allowlist permits only three unique codes. Metadata HTTP responses are capped at 1 MiB.
- Validate the entire frame before emitting findings. First-hit mode can stop before child scans. All-match follows native callback behavior. Returned children use cli_magic_scan_buff, the ordinary scan limits and the same root context. External hooks are suppressed throughout returned child subtrees. Clean-cache reads and writes are bypassed for the entire enabled scan including containers.
- A required failure is sticky at the root when no native positive or trust verdict supersedes it. The hook runs on normal PDF parser fall-through. Raw-only, trusted, aborted and early-exit paths retain native semantics. There is no generic logical-signature trigger, signed bundle loader, cross-engine fan-out or remote cancellation yet. The default time budget assumes warm workers. Measure it locally before any rollout.
