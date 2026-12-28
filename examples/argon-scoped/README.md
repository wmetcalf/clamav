# ZIP sibling correlation with libclamav and Argon Matrix

See the [native modules and recovery tests](web/native/recovery/README.md)
and the [common HTTP rules and HAR example](web/http-contract.md).
When a ZIP central directory and local header disagree on a member name,
the example marks PE correlation incomplete and continues content scanning.

See [persistent workers and HTTP inspection](web/README.md) and the [benchmark](web/results/README.md) for the optional long-running version.

Use Rust 1.89 or later for the worker file lock.

This experimental Linux scanner uses libclamav callbacks. Build with the
member-path accessor in this branch and Argon Matrix
(revision bd134de3371cd2f46d619b9df1405a0e7e2f9051, with the http-contract feature). It does not change stock clamscan or clamd policy. The standard
ClamAV verdict and Argon findings are separate fields in each result.

The engine and correlation plan load once per process. Every input path
gets a new session. ClamAV unpacks and assigns layer IDs. A callback reads
the immediate parent ID and the untrusted ZIP local-header path without
changing the extraction filename. The Rust adapter reads PE headers and
the ordinary import directory, then emits compact facts. It never executes
the files. The engine's clean cache is disabled for this example so a
cached file cannot hide the facts needed in a new context.

The example policy requires an EXE import and a separate PE DLL with that
basename, PE machine type, direct ZIP parent and directory. It folds ASCII
case and normalizes slash direction. Evidence IDs are scan-local. The
rule reports a possible dependency relationship, including for legitimate
applications. It does not establish a malicious DLL, signer trust, search
order, delay imports, runtime loading or execution. Treat it as telemetry.

## Build and reproduce

Start in this ClamAV tree. Supply the path to the companion Argon HTTP checkout. The example includes its own archive join helper.
Requires ClamAV build dependencies, Cargo, CMake, Python 3, x86_64 MinGW,
Docker and Ubuntu 24.04 amd64 for the web harness.

```bash
export CLAM_SRC=$PWD
export ARGON_SRC=/absolute/path/to/argon-matrix
git -C "$ARGON_SRC" fetch https://github.com/wmetcalf/argon-matrix.git bd134de3371cd2f46d619b9df1405a0e7e2f9051
git -C "$ARGON_SRC" checkout --detach bd134de3371cd2f46d619b9df1405a0e7e2f9051
export WORK=$(mktemp -d)
export CLAM_BUILD=$WORK/build
cmake -S . -B "$CLAM_BUILD" -DENABLE_LIBCLAMAV_ONLY=ON -DENABLE_TESTS=OFF -DENABLE_UNRAR=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build "$CLAM_BUILD" -j8 --target clamav
ex=$CLAM_SRC/examples/argon-scoped
bash "$ex/build.sh" --locked
export LD_LIBRARY_PATH="$CLAM_BUILD/libclamav:$CLAM_BUILD/libclammspack"
export CVD_CERTS_DIR="$CLAM_SRC/certs"
python3 "$ex/fixtures.py" "$WORK/fixtures"
(cd "$WORK/fixtures" && python3 "$ex/verify.py" "$WORK/scanner/target/debug/argon-scoped-scan" "$ex/rules.json")
docker build -t argon-waf-test:local - <"$ex/web/Dockerfile"
IMAGE=argon-waf-test:local bash "$ex/web/test.sh"
```

The scanner accepts a database path, a JSON plan and one or more files.
Exit 0 means no findings, 1 means a finding, 2 means an error or incomplete
correlation. The test database contains one benign marker signature. An
incomplete result can still have positive evidence. Completeness covers
observed callbacks, read errors, parsing errors, explicit scan limits and
session budgets. It cannot guarantee that the unpacker exposed every
object. The path accessor covers the ZIP catalogue extraction path only.
The adapter limits mapped PE members to 32 MiB, paths to 4096 ASCII bytes,
import descriptors to 1024. Unsupported paths or malformed PE inputs
withhold a clean result. Other formats and fallback ZIP parsing need
separate path support. The example is not a full archive integrity check.

## HTTP test only

The isolated harness runs NGINX with ModSecurity v3 and Apache with
ModSecurity v2 against a local HTTP origin. Both connectors use the
same phase-2 FILES_TMPNAMES rule with @inspectFile. Temporary upload
saving must be enabled in both. Never pass a client filename or arbitrary
request fields to the external command. This integration covers multipart
file uploads, one root per file. It does not correlate across HTTP requests.

The helper starts a process for each file and blocks the requesting worker
while it waits. It rejects a finding, timeout or reported failure for
testing. A missing operator invocation or unavailable helper may pass
through the connector. No production policy is installed. Before real
traffic, use a supervised persistent worker, explicit handling for
uninspected bodies, and detection-only operation to measure false positives.

## Observed results

20 benign ZIP cases passed forward and in reverse, including a nested
pair, two independent pairs, reverse order, separate directories, mixed
case, wrong machine, deep recursion, invalid PE, and a simultaneous
ClamAV marker and Argon match. Each HTTP stack passed 22 cases including
separate uploads of the EXE and DLL and a finding in the second upload.
The 403/204 expectations are test assertions, not malware verdicts.
