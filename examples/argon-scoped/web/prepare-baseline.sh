#!/bin/bash
# Apply only the public dependency compatibility shim to an archived example.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$1/examples/argon-scoped"
if grep -q 'use argon_matrix::scoped::' src/main.rs; then
    cp "$here"/src/{scoped.rs,strict_json.rs,LICENSE-MIT} src/
    sed -i 's/^use argon_matrix::scoped::/mod scoped;\nmod strict_json;\nuse scoped::/' src/main.rs
    sed -i '/^serde_json =/i serde = { version = "1", features = ["derive"] }' Cargo.toml
    sed -i '/^name = "argon-scoped-scan"$/,/^]/s/^ "serde_json",/ "serde",\n "serde_json",/' Cargo.lock
fi
