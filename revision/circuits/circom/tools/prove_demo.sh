#!/usr/bin/env bash
# End-to-end Groth16 demo for the two headline circuits.
# Assumes tools/build.sh and a prepared ptau at $PTAU (default pot19).
# This uses a prototype setup; it is not a production ceremony.
set -euo pipefail
cd "$(dirname "$0")/.."

PTAU="${PTAU:-vendor/ptau/pot19_final.ptau}"
if [ ! -f "$PTAU" ]; then
  echo "missing $PTAU; run tools/ptau.sh 19 or point PTAU at a prepared file" >&2
  exit 1
fi

run_one() {
  local c="$1" tag="$2" input="$3"
  echo "== $c =="
  npx snarkjs groth16 setup "build/$c/$c.r1cs" "$PTAU" "build/$c/${tag}_0000.zkey"
  npx snarkjs zkey contribute "build/$c/${tag}_0000.zkey" "build/$c/${tag}_final.zkey" \
    --name="R1 prototype only" -e="w2-circom-spike-prototype"
  npx snarkjs zkey verify "build/$c/$c.r1cs" "$PTAU" "build/$c/${tag}_final.zkey"
  npx snarkjs zkey export verificationkey "build/$c/${tag}_final.zkey" "build/$c/verification_key.json"
  npx snarkjs wtns calculate "build/$c/${c}_js/${c}.wasm" "fixtures/$tag/$input" "build/$c/witness.wtns"
  npx snarkjs groth16 prove "build/$c/${tag}_final.zkey" "build/$c/witness.wtns" "build/$c/proof.json" "build/$c/public.json"
  npx snarkjs groth16 verify "build/$c/verification_key.json" "build/$c/public.json" "build/$c/proof.json"
}

run_one cacct_main_512tight cacct input.json
run_one ctls_main_384 ctls input_384.json

node tools/check_binding.mjs
node tools/verify_notary.mjs

echo "== negative: tampered Cacct acm must fail =="
node -e 'const fs=require("fs");const p=JSON.parse(fs.readFileSync("build/cacct_main_512tight/public.json"));p[0]=(BigInt(p[0])+1n).toString();fs.writeFileSync("/tmp/cacct_tampered.json",JSON.stringify(p))'
if npx snarkjs groth16 verify build/cacct_main_512tight/verification_key.json /tmp/cacct_tampered.json build/cacct_main_512tight/proof.json; then
  echo "ERROR: tampered public input verified" >&2
  exit 1
fi

echo "== negative: tampered Ctls response commitment must fail =="
node -e 'const fs=require("fs");const p=JSON.parse(fs.readFileSync("build/ctls_main_384/public.json"));p[2]=(BigInt(p[2])+1n).toString();fs.writeFileSync("/tmp/ctls_tampered.json",JSON.stringify(p))'
if npx snarkjs groth16 verify build/ctls_main_384/verification_key.json /tmp/ctls_tampered.json build/ctls_main_384/proof.json; then
  echo "ERROR: tampered public input verified" >&2
  exit 1
fi

echo "demo complete"
