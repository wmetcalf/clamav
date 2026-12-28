#!/bin/bash
set -eu
: "${CLAM_SRC:?}" "${CLAM_BUILD:?}" "${ARGON_SRC:?}" "${WORK:?}"
mkdir -p "$WORK/scanner"
ln -sfnT "$ARGON_SRC" "$WORK/argon-matrix"
cp -r "$CLAM_SRC"/examples/argon-scoped/{Cargo.toml,Cargo.lock,build.rs,bridge.c,src} "$WORK/scanner/"
cd "$WORK/scanner"
cargo build "$@"
