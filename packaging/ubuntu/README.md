# Ubuntu packages

The builder targets Ubuntu 22.04, 24.04 and 26.04 LTS. It installs ClamAV under `/opt/clamav-argon`, alongside any distribution ClamAV package. The package manager installs Argon Matrix as a shared runtime dependency. It includes `clamscan`, `clamd`, `clamdscan` and `freshclam`. The package supplies example configuration files and does not enable services. The builder uses the public Argon Matrix C ABI with the `capi` and `re2` features.

Download the Argon Matrix runtime and development packages for the same Ubuntu release and architecture. [v0.1.2 packages and checksums](https://github.com/wmetcalf/argon-matrix/releases/tag/v0.1.2). Set `ARGON_DEBS` to the directory containing both files and `RUST_TOOLCHAIN` to the Rust toolchain directory, which contains `bin/rustc` and `bin/cargo`.

```bash
release=24.04
revision=$(git rev-parse --short=12 HEAD)
mkdir -p "$PWD/packaging/ubuntu/build-deb/$release" "$PWD/packaging/ubuntu/debs"
docker volume create clamav-argon-cargo
docker run --rm \
  -e "CLAMAV_REVISION=$revision" -e ARGON_PACKAGE_RELEASE=2 \
  -v "$PWD:/src:ro" \
  -v "$ARGON_DEBS:/argon-debs:ro" \
  -v "$RUST_TOOLCHAIN:/rust:ro" \
  -v clamav-argon-cargo:/cargo \
  -v "$PWD/packaging/ubuntu/build-deb/$release:/work" \
  -v "$PWD/packaging/ubuntu/debs:/out" \
  "ubuntu:$release" bash /src/packaging/ubuntu/build-deb.sh
```

The builder selects Argon Matrix `0.1.2-1+ubuntu<release>`. To use a different tested build, pass its full Debian version with `-e ARGON_DEB_VERSION=...`. The output records which version it was built against and declares a minimum runtime version in its package dependencies.

Increment the integer `ARGON_PACKAGE_RELEASE` when distributing a replacement build so apt can order upgrades correctly.

Install the ClamAV package and the Argon Matrix runtime package together using `sudo apt install ./libargon-matrix0_<version>_<arch>.deb ./clamav-argon_<version>_<arch>.deb`. Use files built for the target Ubuntu release and architecture. The development package is needed only on the build host. Both matcher options default to off. Use `--argon-matcher` and `--optimize-boyer-moore` with `clamscan`, or set `ArgonMatcher yes` and `OptimizeBoyerMoore yes` in `clamd.conf`. See the package's `/usr/share/doc/clamav-argon/README.Debian` for the benchmark cache setting. Point the scanner at an existing signature database with `-d`, or run `sudo /opt/clamav-argon/bin/freshclam` to populate the separate `/var/lib/clamav-argon` database owned by the package's dedicated account.
