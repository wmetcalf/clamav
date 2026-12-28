#!/bin/bash
# Stage a previous native build in an isolated directory. Run from examples/argon-scoped.
set -euo pipefail
: "${CLAM_SRC:?}" "${CLAM_BUILD:?}" "${WORK:?}" "${SOCKET_STAGE:?}" "${BUILDER:?}"
base=$(mktemp -d "$WORK/socket.XXXXXXXX")
git -C "$CLAM_SRC" archive "${BASE_REV:-36aabdb7b}" examples/argon-scoped | tar -xC "$base"
bash web/prepare-baseline.sh "$base"
ln -s "$CLAM_SRC/libclamav" "$base/libclamav"
ln -s "$CLAM_SRC/certs" "$base/certs"
export WORK="$base/work" CLAM_SRC="$base" STAGE="$SOCKET_STAGE"
cd "$base/examples/argon-scoped"
bash build.sh --release --locked
bash web/stage.sh
bash web/native/build.sh
