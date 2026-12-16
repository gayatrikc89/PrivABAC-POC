#!/usr/bin/env bash
# Compiles every spike circuit and records the compiler summary in compile.log.
set -euo pipefail
cd "$(dirname "$0")/.."

CIRCOM="${CIRCOM:-./tools/circom-2.2.3}"
for c in cacct_main cacct_main_448 cacct_main_512tight cacct_main_1024 ctls_main ctls_main_384 ctls_main_1024 ctls_main_2048; do
  mkdir -p "build/$c"
  echo "== $c =="
  /usr/bin/time -p "$CIRCOM" "src/$c.circom" \
    -l vendor -l vendor/node_modules \
    --O2 --r1cs --wasm --sym -o "build/$c" 2>&1 | tee "build/$c/compile.log"
done
