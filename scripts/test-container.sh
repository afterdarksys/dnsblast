#!/bin/sh
# Run only against the test suite's own loopback fixtures, with no external network.
set -eu
cd "$(dirname "$0")/.."
lab=$(mktemp -d "${TMPDIR:-/tmp}/dnsblast-test.XXXXXXXX")
trap 'rm -rf "$lab"' EXIT
mkdir "$lab/.cargo"
cp -R Cargo.toml Cargo.lock src tests examples scripts "$lab/"
cargo vendor --locked --offline "$lab/vendor" > "$lab/.cargo/config.toml"
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges \
  --mount "type=bind,source=$lab,target=$lab,readonly" -w "$lab" \
  -e CARGO_TARGET_DIR=/tmp/target rust:1.94-bookworm \
  sh -ec 'cargo test --frozen --all-targets && python3 tests/results.py'
