#!/usr/bin/env bash
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
RESULTS="$HERE/rerun"
if [[ $# -gt 0 ]]; then RESULTS="$1"; fi
# Fail fast: the matched comparison compiles the public ZK-EHR circuit with Circom
CIRCOM_BIN="$(command -v circom || true)"
if printenv CIRCOM >/dev/null; then CIRCOM_BIN="$CIRCOM"; fi
if [[ -z "$CIRCOM_BIN" || ! -x "$CIRCOM_BIN" ]]; then
  echo "circom 2.2.3 was not found. Install it (see README, Option 2) or set CIRCOM=/path/to/circom." >&2
  echo "Without Circom you can still run the nine-relation proof suite: docker run ... suite" >&2
  exit 1
fi
mkdir -p "$RESULTS"
RESULTS="$(cd "$RESULTS" && pwd)"
bash "$HERE/unpack_matrices.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
if ! printenv CARGO_TARGET_DIR >/dev/null; then CARGO_TARGET_DIR="$WORK/target"; fi
: "${RAYON_NUM_THREADS:=10}"   # override with e.g. RAYON_NUM_THREADS=2 on a small machine
export CARGO_TARGET_DIR RAYON_NUM_THREADS

(
  cd "$ROOT/privabac_poc/snark"
  cargo build --locked --release -p privabac-snark-cli
  cargo build --locked --release -p privabac-circuits --example benchmark_r1cs
)
EXAMPLE="$CARGO_TARGET_DIR/release/examples/benchmark_r1cs"

mkdir -p "$WORK/zk-ehr"
SOURCE="$WORK/zk-ehr/access.circom"
if printenv ZKEHR_SOURCE >/dev/null; then
  cp "$ZKEHR_SOURCE" "$SOURCE"
else
  curl --fail --location \
    "https://raw.githubusercontent.com/FbalwyTU/ZK-EHR/main/circuits/access.circom" \
    --output "$SOURCE"
fi
EXPECTED=814899864b388069672f8f6dc56c6f0c66273b8f
[[ "$(git hash-object "$SOURCE")" == "$EXPECTED" ]] || {
  echo "ZK-EHR source blob did not match $EXPECTED" >&2
  exit 1
}
"$CIRCOM_BIN" "$SOURCE" --O2 --r1cs --wasm -o "$WORK/zk-ehr"
node "$HERE/cohort_inputs.cjs" "$WORK/zk-ehr"
for file in "$WORK"/zk-ehr/[01][12][01].json; do
  base="$(basename "$file" .json)"
  node "$WORK/zk-ehr/access_js/generate_witness.js" \
    "$WORK/zk-ehr/access_js/access.wasm" "$file" "$WORK/zk-ehr/$base.wtns"
done

"$EXAMPLE" cohort "$WORK/zk-ehr" 20 > "$RESULTS/closest-work.json"
"$CARGO_TARGET_DIR/release/privabac-snark-cli" bench \
  --all --iters 20 --out "$RESULTS/native.json" > /dev/null
for name in onb revoke audit tls acct; do
  "$EXAMPLE" "$name" "$HERE/matrices/$name.r1cs" \
    "$HERE/matrices/$name.wtns" 20 > "$RESULTS/$name.json"
done
node "$HERE/plaintext.cjs" "$RESULTS/closest-work.json" > "$RESULTS/plaintext.json"
echo "Wrote raw measurements to $RESULTS"
