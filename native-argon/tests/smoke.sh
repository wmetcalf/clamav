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
