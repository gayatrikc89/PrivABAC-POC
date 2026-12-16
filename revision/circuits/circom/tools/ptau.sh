#!/usr/bin/env bash
# Generates a prototype powers-of-tau file with one contribution and a
# deterministic beacon, then prepares phase 2.
#
# THIS IS NOT A CEREMONY. The contribution entropy is in this script and the
# toxic waste is known. Use only for local feasibility work.
set -euo pipefail
cd "$(dirname "$0")/.."

power="${1:-19}"
mkdir -p vendor/ptau
base="vendor/ptau/pot${power}"
echo "== phase 1 =="
npx snarkjs powersoftau new bn128 "$power" "${base}_0000.ptau" -v
echo "== contribution =="
npx snarkjs powersoftau contribute "${base}_0000.ptau" "${base}_0001.ptau" \
  --name="PrivABAC R1 prototype only" -e="w2-circom-spike-entropy"
echo "== beacon =="
npx snarkjs powersoftau beacon "${base}_0001.ptau" "${base}_beacon.ptau" \
  0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f 10 \
  -n="PrivABAC R1 prototype beacon"
echo "== prepare phase 2 (slow: ~70 min at power 19 on this host) =="
npx snarkjs powersoftau prepare phase2 "${base}_beacon.ptau" "${base}_final.ptau"
npx snarkjs powersoftau verify "${base}_final.ptau"
ls -lh "${base}_final.ptau"
