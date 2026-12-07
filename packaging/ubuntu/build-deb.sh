#!/usr/bin/env bash
# Build inside the target Ubuntu release. Supply the Argon Matrix checkout.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export PATH="/rust/bin:$PATH" RUSTC=/rust/bin/rustc CARGO_HOME=/cargo CARGO_BUILD_JOBS=4
. /etc/os-release
case "$ID:$VERSION_ID" in ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) ;; *) exit 2;; esac
apt-get -o Acquire::Retries=3 update
if apt-cache show libvectorscan-dev >/dev/null 2>&1; then
    vector_package=libvectorscan-dev
else
    vector_package=libhyperscan-dev
fi
apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
    ca-certificates git build-essential cmake pkg-config libclang-dev bison flex dpkg-dev \
    libbz2-dev libcurl4-openssl-dev libjson-c-dev libncurses-dev libpcre2-dev libssl-dev \
    libxml2-dev zlib1g-dev libre2-dev "$vector_package"
# Configure from the repository that Docker mounted at /src. Argon is an
# external dependency and must be explicitly provided at /argon.
test -r /argon/include/argon_match.h
cargo rustc --manifest-path /argon/Cargo.toml --locked --release --lib \
    --features capi,re2 --target-dir /work/argon-target -- -C link-arg=-Wl,-soname,libargon_matrix.so
prefix=/opt/clamav-argon
stage=$(mktemp -d)
argon_so=/work/argon-target/release/libargon_matrix.so
hs_path=$(pkg-config --variable=libdir libhs)
hs_include=$(pkg-config --variable=includedir libhs)
cmake -S /src -B /work/clamav-build -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$prefix" -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_RPATH="$prefix/lib" \
    -DAPP_CONFIG_DIRECTORY=etc -DDATABASE_DIRECTORY=/var/lib/clamav-argon \
    -DCLAMAV_USER=clamav-argon -DCLAMAV_GROUP=clamav-argon \
    -DENABLE_SHARED_LIB=ON -DENABLE_STATIC_LIB=OFF -DENABLE_APP=ON \
    -DENABLE_SYSTEMD=OFF -DENABLE_MILTER=OFF -DENABLE_CLAMONACC=OFF \
    -DENABLE_EXAMPLES=OFF -DENABLE_TESTS=OFF -DENABLE_MAN_PAGES=OFF \
    -DENABLE_JSON_SHARED=ON -DENABLE_UNRAR=ON \
    -DENABLE_ARGON_MATCHER=ON -DENABLE_ARGON_VECTORSCAN=ON \
    -DARGON_MATCH_INCLUDE=/argon/include "-DARGON_MATCH_LIBRARY=$argon_so" \
    "-DARGON_VECTORSCAN_INCLUDE=$hs_include" "-DARGON_VECTORSCAN_LIBRARY=$hs_path/libhs.so"
cmake --build /work/clamav-build --parallel 5
DESTDIR="$stage" cmake --install /work/clamav-build
install -m 0755 "$argon_so" "$stage$prefix/lib/libargon_matrix.so"
install -d "$stage/DEBIAN" "$stage/usr/share/doc/clamav-argon"
cat > "$stage$prefix/etc/freshclam.conf" <<'CONFIG'
DatabaseOwner clamav-argon
DatabaseMirror database.clamav.net
CONFIG
printf '%s\n' "$prefix/etc/freshclam.conf" > "$stage/DEBIAN/conffiles"
cat > "$stage/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -eu
if [ "$1" = configure ]; then
    if ! getent passwd clamav-argon >/dev/null; then
        adduser --quiet --system --group --no-create-home --home /var/lib/clamav-argon clamav-argon
    fi
    install -d -m 0755 -o clamav-argon -g clamav-argon /var/lib/clamav-argon
fi
POSTINST
chmod 0755 "$stage/DEBIAN/postinst"
install -m 0644 /src/COPYING.txt "$stage/usr/share/doc/clamav-argon/copyright"
for notice in LICENSE-APACHE LICENSE-MIT THIRD_PARTY_NOTICES.md; do
    install -m 0644 "/argon/$notice" "$stage/usr/share/doc/clamav-argon/argon-$notice"
done
for notice in licenses/PCRE2-LICENCE.md licenses/SLJIT-LICENSE licenses/Rosetta-Squint-LICENSE \
              vendor/pcre2-sys/LICENSE-MIT vendor/pcre2-sys/UNLICENSE; do
    install -D -m 0644 "/argon/$notice" "$stage/usr/share/doc/clamav-argon/$notice"
done
cat > "$stage/usr/share/doc/clamav-argon/README.Debian" <<'README'
ClamAV with optional Argon acceleration

Binaries and libraries are installed together under /opt/clamav-argon.
Use /opt/clamav-argon/bin/clamscan -d PATH_TO_RULES FILE for a direct scan.
The bundled programs coexist with Ubuntu's clamav packages. The package
installs no services and contains no signature database.

For a direct scan with both optional matchers, use:
  /opt/clamav-argon/bin/clamscan --argon-matcher --optimize-boyer-moore -d PATH_TO_RULES FILE

To enable the same options in clamd, set these directives in clamd.conf:
  ArgonMatcher yes
  OptimizeBoyerMoore yes

Both matcher options default to off. To reproduce the benchmark cache setting,
pass --disable-cache to clamscan or set DisableCache yes in clamd.conf.
README
arch=$(dpkg --print-architecture)
# A minimal control file supplies package context to dpkg-shlibdeps.
mkdir -p /work/pkgmeta/debian
cd /work/pkgmeta
printf 'Source: clamav-argon\nSection: utils\nPriority: optional\nMaintainer: ClamAV Argon packaging\n\nPackage: clamav-argon\nArchitecture: any\nDescription: ClamAV with optional Argon acceleration\n' > debian/control
mapfile -d '' scan_files < <(find "$stage$prefix/bin" "$stage$prefix/sbin" "$stage$prefix/lib" -type f -print0 2>/dev/null || true)
elf=()
for f in "${scan_files[@]}"; do
    if readelf -h "$f" >/dev/null 2>&1; then elf+=("-e$f"); fi
done
(("${#elf[@]}">0))
deps=$(dpkg-shlibdeps -O --ignore-missing-info -l"$stage$prefix/lib" "${elf[@]}")
depends=${deps#shlibs:Depends=}
test -n "$depends"
release=${ARGON_PACKAGE_RELEASE:-1}
if [[ ! "$release" =~ ^[1-9][0-9]*$ ]]; then
    printf '%s\n' 'ARGON_PACKAGE_RELEASE must be a positive integer' >&2
    exit 2
fi
argon_build=$(sha256sum "$argon_so" | cut -c1-12)
version="1.6.0~main-${release}+ubuntu${VERSION_ID}.g${CLAMAV_REVISION:?}.a${argon_build}"
cat > "$stage/DEBIAN/control" <<CONTROL
Package: clamav-argon
Version: $version
Section: utils
Priority: optional
Architecture: $arch
Maintainer: ClamAV Argon packaging
Depends: $depends, adduser
Description: ClamAV with optional Argon acceleration
 ClamAV command-line tools and daemon with optional grouped literals and
 Argon regex acceleration. Installed under /opt/clamav-argon.
CONTROL
find "$stage$prefix/lib" -type f -name '*.a' -delete
dpkg-deb --root-owner-group --build "$stage" "/out/clamav-argon_${version}_${arch}.deb"
