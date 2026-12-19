#!/bin/sh
# Run from repository root. Uses one ephemeral loopback endpoint.
set -eu
tmp=$(mktemp -d)
cleanup() {
    if [ -n "${server:-}" ]; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT
cc -std=c11 -Wall -Wextra -Werror native-argon/tests/http.c -pthread -lcurl -o "$tmp/server"
"$tmp/server"
"$tmp/server" serve >"$tmp/url" &
server=$!
while [ ! -s "$tmp/url" ]; do kill -0 "$server"; sleep 0.02; done
unset CLAMAV_ANALYSIS_SOCKET CLAMAV_ARGON_BLASTBOX_URL
export CLAMAV_ARGON_ENGINE=titanarum CLAMAV_ANALYSIS_API_KEY=fixture
export CLAMAV_ARGON_HTTP_URL="$(cat "$tmp/url")"
printf ARGON-EXTRACT-ME >"$tmp/input"
status=0
"${1:-build/clamscan/clamscan}" --cvdcertsdir=certs --allmatch -d native-argon/examples/http.argon \
    -d native-argon/examples/local.argon "$tmp/input" >"$tmp/output" || status=$?
cat "$tmp/output"
test "$status" = 1
wait "$server"
server=
for name in ExtractedText Combined LocalMarker; do
    grep -Fq "Argon.Test.$name.UNOFFICIAL FOUND" "$tmp/output"
done

# The CVD age check must not suppress an explicitly supplied Argon database.
printf CLAM-ARGON-LOCAL-MARKER >"$tmp/local"
echo 'Test.Age;Target:0;0;434c414d2d4152474f4e' >"$tmp/age.ldb"
status=0
"${1:-build/clamscan/clamscan}" --cvdcertsdir=certs --fail-if-cvd-older-than=30 \
    --allmatch -d "$tmp/age.ldb" -d native-argon/examples/local.argon "$tmp/local" >"$tmp/age" || status=$?
test "$status" = 1
grep -Fq 'Argon.Test.LocalMarker.UNOFFICIAL FOUND' "$tmp/age"
grep -Fq 'Test.Age.UNOFFICIAL FOUND' "$tmp/age"

# cl_load follows directory symlinks. Apply the same age check to their targets.
mkdir "$tmp/db"
cp unit_tests/input/freshclam_testfiles/test-5.cvd "$tmp/db/daily.cvd"
ln -s "$tmp/db" "$tmp/linked.ldb"
status=0
"${1:-build/clamscan/clamscan}" --cvdcertsdir=certs --fail-if-cvd-older-than=1 \
    -d "$tmp/linked.ldb" "$tmp/local" >"$tmp/stale" 2>&1 || status=$?
test "$status" = 2
grep -Fq 'Virus database is older' "$tmp/stale"

# A directory containing only standalone rules has no CVD age.
rm "$tmp/db/daily.cvd"
cp native-argon/examples/local.argon "$tmp/db/"
status=0
"${1:-build/clamscan/clamscan}" --cvdcertsdir=certs --fail-if-cvd-older-than=1 \
    -d "$tmp/linked.ldb" "$tmp/local" >"$tmp/rules-only" 2>&1 || status=$?
test "$status" = 1
grep -Fq 'Argon.Test.LocalMarker.UNOFFICIAL FOUND' "$tmp/rules-only"
