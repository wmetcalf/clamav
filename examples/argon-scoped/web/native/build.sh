#!/bin/bash
set -eu
: "${BUILDER:?}" "${STAGE:?}" "${WORK:?}"
docker exec "$BUILDER" mkdir -p /tmp/native
docker cp web/native/. "$BUILDER:/tmp/native/"
cp "$WORK/scanner/target/release/libargon_http.so" "$STAGE/"
docker cp "$STAGE/libargon_http.so" "$BUILDER:/tmp/native/"
docker exec "$BUILDER" bash -ec '
cd /usr/share/nginx/src
source ./conf_flags
./configure "${NGX_CONF_FLAGS[@]}" --add-dynamic-module=/tmp/native/nginx >/tmp/configure.log
make -B -f objs/Makefile modules
cc -Wall -Werror -fPIC -shared -O2 -I/usr/include/apache2 -I/usr/include/apr-1.0 /tmp/native/apache.c -L/tmp/native -largon_http -Wl,-rpath,/opt/argon -o /tmp/native/mod_argon.so'
docker cp "$BUILDER:/usr/share/nginx/src/objs/ngx_http_argon_module.so" "$STAGE/"
docker cp "$BUILDER:/tmp/native/mod_argon.so" "$STAGE/"
