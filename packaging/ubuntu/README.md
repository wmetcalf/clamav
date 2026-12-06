# Ubuntu packages

The builder targets Ubuntu 22.04, 24.04 and 26.04 LTS. It installs ClamAV and the runtime libraries under `/opt/clamav-argon`, alongside any distribution ClamAV package. It includes `clamscan`, `clamd`, `clamdscan` and `freshclam`. The package supplies example configuration files and does not enable services. Provide your own authorized Argon Matrix source checkout with the `capi` and `re2` features and a compatible Rust toolchain.

From this repository, provide absolute paths for `ARGON_SOURCE` and `RUST_TOOLCHAIN` (the directory containing `bin/rustc` and `bin/cargo`). Choose a release:

```bash
release=24.04
revision=$(git rev-parse --short=12 HEAD)
mkdir -p "$PWD/packaging/ubuntu/build-deb/$release" "$PWD/packaging/ubuntu/debs"
docker volume create clamav-argon-cargo
docker run --rm \
  -e "CLAMAV_REVISION=$revision" -e ARGON_PACKAGE_RELEASE=1 \
  -v "$PWD:/src:ro" \
  -v "$ARGON_SOURCE:/argon:ro" \
  -v "$RUST_TOOLCHAIN:/rust:ro" \
  -v clamav-argon-cargo:/cargo \
  -v "$PWD/packaging/ubuntu/build-deb/$release:/work" \
  -v "$PWD/packaging/ubuntu/debs:/out" \
  "ubuntu:$release" bash /src/packaging/ubuntu/build-deb.sh
```

Increment the integer `ARGON_PACKAGE_RELEASE` when distributing a replacement build so apt can order upgrades correctly.

Install the package from the target Ubuntu release from `packaging/ubuntu/debs/`. Run `sudo apt install` with the exact filename containing the matching Ubuntu release and architecture. Both matcher options default to off. Use `--argon-matcher` and `--optimize-boyer-moore` with `clamscan`, or set `ArgonMatcher yes` and `OptimizeBoyerMoore yes` in `clamd.conf`. See the package's `/usr/share/doc/clamav-argon/README.Debian` for the benchmark cache setting. Point the scanner at an existing signature database with `-d`, or run `sudo /opt/clamav-argon/bin/freshclam` to populate the separate `/var/lib/clamav-argon` database owned by the package's dedicated account.
