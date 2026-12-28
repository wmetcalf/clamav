#!/bin/bash
# Requires a local Ubuntu 24.04 test image with the packages in README.md.
set -euo pipefail
: "${CLAM_SRC:?}" "${CLAM_BUILD:?}" "${WORK:?}" "${IMAGE:?}"
ex=$CLAM_SRC/examples/argon-scoped
bin=$WORK/scanner/target/debug/argon-scoped-scan
fixtures=$WORK/benign
python3 "$ex/fixtures.py" "$fixtures"
export LD_LIBRARY_PATH="$CLAM_BUILD/libclamav:$CLAM_BUILD/libclammspack" CVD_CERTS_DIR="$CLAM_SRC/certs"
(cd "$fixtures" && python3 "$ex/verify.py" "$bin" "$ex/rules.json")
stage=$(mktemp -d "$WORK/http.XXXXXXXX")
mkdir "$stage"/{lib,certs,db}
cp "$ex/web/"{apache.conf,nginx.conf,common.conf,inspect-upload,origin.py} "$ex/rules.json" "$bin" "$stage/"
cp -L "$CLAM_BUILD"/libclamav/libclamav.so.14 "$CLAM_BUILD"/libclammspack/libclammspack.so.0 "$stage/lib/"
cp "$CLAM_SRC"/certs/clamav.crt "$stage/certs/"
cp "$fixtures/test.ndb" "$stage/db/"
chmod -R a+rX "$stage"
d=$(docker run --network none -d "$IMAGE" sleep 300)
trap 'docker rm -f "$d" >/dev/null' EXIT
docker cp "$stage" "$d:/opt/argon"
docker cp "$fixtures" "$d:/fixtures"
docker cp "$ex/verify.py" "$d:/verify.py"
docker exec "$d" install -d -o www-data -m700 /var/tmp/argon
docker exec -d "$d" python3 /opt/argon/origin.py
docker exec "$d" bash -ec '
    apache2 -f /opt/argon/apache.conf
    nginx -c /opt/argon/nginx.conf
    sleep 1
    cd /fixtures
    python3 /verify.py web
    test -z "$(ls -A /var/tmp/argon)"
'
