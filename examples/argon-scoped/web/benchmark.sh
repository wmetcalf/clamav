#!/bin/bash
set -euo pipefail
: "${CLAM_SRC:?}" "${CLAM_BUILD:?}" "${ARGON_SRC:?}" "${WORK:?}"
export IMAGE=${IMAGE:-argon-waf-test:local}
ex=$CLAM_SRC/examples/argon-scoped
mkdir -p "$WORK"
export STAGE=$(mktemp -d "$WORK/waf.XXXXXXXX")
if [[ -z "${COLD:-}" ]]; then
    # Rebuild the actual previous CLI from its own lockfile.
    baseline=$(mktemp -d "$WORK/original.XXXXXXXX")
    git -C "$CLAM_SRC" archive 27f31b2d8 examples/argon-scoped | tar -x -C "$baseline"
    bash "$ex/web/prepare-baseline.sh" "$baseline"
    ln -s "$CLAM_SRC/libclamav" "$baseline/libclamav"
    WORK="$baseline/work" CLAM_SRC="$baseline" bash "$baseline/examples/argon-scoped/build.sh" --release --locked
    export COLD="$WORK/original-scanner"
    cp "$baseline/work/scanner/target/release/argon-scoped-scan" "$COLD"
fi
bash "$ex/build.sh" --release --locked
bash "$ex/web/stage.sh"
python3 "$ex/web/bench.py" | tee "$WORK/measurements.jsonl"
python3 "$ex/web/report.py" "$WORK/measurements.jsonl"
python3 -B "$ex/web/failures.py"
