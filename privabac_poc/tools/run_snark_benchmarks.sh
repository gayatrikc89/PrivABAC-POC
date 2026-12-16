#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ITERS="${1:-20}"

cd "$ROOT/snark"
cargo build --workspace --release
cargo run --release -p privabac-snark-cli -- \
  bench --all --iters "$ITERS" --out ../benchmarks/snark_groth16.json
cp ../benchmarks/snark_groth16.json ../benchmarks/snark_groth16_20.json
