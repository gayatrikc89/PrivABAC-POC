#!/usr/bin/env bash
# Decompress the compiled Circom matrices (stored as .gz so the repository stays below GitHub's 100 MB file limit)
# and check them against SHA256SUMS. Safe to run repeatedly.
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)/matrices"
for gz in "$dir"/*.gz; do
  raw="${gz%.gz}"
  [ -f "$raw" ] || gzip -dc "$gz" > "$raw"
done
cd "$dir"
if command -v sha256sum >/dev/null; then sha256sum -c --quiet SHA256SUMS; else shasum -a 256 -c --quiet SHA256SUMS; fi
echo "matrices ready in $dir"
