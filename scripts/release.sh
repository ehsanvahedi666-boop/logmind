#!/usr/bin/env bash
# Collect release artifacts that exist and write their SHA-256 manifest to release/SHA256SUMS.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p release
: > release/SHA256SUMS
for f in \
  target/release/logmind \
  target/release/bundle/deb/LogMind_*_amd64.deb \
  target/x86_64-pc-windows-gnu/release/bundle/nsis/LogMind_*_x64-setup.exe \
  target/release/bundle/nsis/LogMind_*_x64-setup.exe; do
  [ -f "$f" ] || continue
  cp "$f" release/
  (cd release && sha256sum "$(basename "$f")" >> SHA256SUMS)
done
cat release/SHA256SUMS
