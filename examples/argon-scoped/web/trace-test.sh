#!/bin/bash
# Build the trace probe in a disposable copy. Never install it.
set -eu
export STAGE=$(mktemp -d "$WORK/trace-stage.XXXXXX")
cp "$MODULE_STAGE"/*.so "$STAGE/"
export WORK=$(mktemp -d "$WORK/trace-build.XXXXXX")
bash build.sh --release --locked
sed -i '/let ids = match_ids(rs, doc)?;/a\    { use std::io::Write; let mut f=std::fs::OpenOptions::new().create(true).append(true).open("/run/argon/ids").unwrap(); writeln!(f,"{}",serde_json::to_string(\&ids).unwrap()).unwrap(); }' "$WORK/scanner/src/policy.rs"
(cd "$WORK/scanner" && cargo build --locked --release)
cp "$WORK/scanner/target/release/libargon_http.so" "$STAGE/"
bash web/stage.sh
python3 -B web/ordered_http.py
