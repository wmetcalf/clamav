#!/bin/bash
set -eu
ex=$CLAM_SRC/examples/argon-scoped
mkdir -p "$STAGE"/{db,lib,certs}
python3 "$ex/fixtures.py" "$WORK/benign"
cp "$WORK/benign/test.ndb" "$STAGE/db"
cp "$CLAM_SRC/certs/clamav.crt" "$STAGE/certs"
cp -L "$CLAM_BUILD"/libclamav/libclamav.so.14 "$CLAM_BUILD"/libclammspack/libclammspack.so.0 "$STAGE/lib/"
cp "$ex"/web/{inspect-upload,run-worker,parity.py,*.conf,origin.py} "$ex"/rules.json "$ex"/verify.py "$STAGE"
cp "$WORK/scanner/target/release/http-guard" "$ex/web/"{http.json,transactions.py} "$STAGE/"
cp "$COLD" "$STAGE/argon-scoped-scan"
cp "$WORK/scanner/target/release/argon-scoped-scan" "$STAGE/worker"
cc -O2 -Wall -Werror "$ex/web/inspect-client.c" -o "$STAGE/inspect-client"
chmod -R a+rX "$STAGE"
