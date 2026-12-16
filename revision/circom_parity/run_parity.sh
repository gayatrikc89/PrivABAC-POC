#!/usr/bin/env bash
# Regenerate the Circom Poseidon from the arkworks profile and check every KAT.
set -euo pipefail
cd "$(dirname "$0")"

PY=${PYTHON:-python3}
CIRCOM=${CIRCOM:-circom}
SNARKJS=${SNARKJS:-snarkjs}
POC=../../privabac_poc

echo "== dump arkworks profile =="
(cd "$POC/snark" && cargo run -q -p privabac-circuits --example dump_poseidon) > ../../revision/findings/poseidon_profile.json

echo "== generate circom =="
"$PY" gen_poseidon_ark.py

echo "== compile =="
mkdir -p build
for n in 1 2; do
  "$CIRCOM" "test_h$n.circom" --r1cs --wasm --sym -o build -l . >"build/compile_$n.log" 2>&1
done

echo "== compare witnesses against KATs =="
"$PY" - "$CIRCOM" "$SNARKJS" <<'EOF'
import json, subprocess, sys
circom, snarkjs = sys.argv[1], sys.argv[2]
prof = json.load(open("../findings/poseidon_profile.json"))
ok = True
for k in prof["kats"]:
    n = len(k["inputs"])
    c = f"build/test_h{n}"
    json.dump({"domain": k["domain"], "x": [str(v) for v in k["inputs"]]},
              open(f"build/in_{n}.json", "w"))
    subprocess.run(["node", f"{c}_js/generate_witness.js",
                    f"{c}_js/test_h{n}.wasm", f"build/in_{n}.json",
                    "build/w.wtns"], check=True)
    subprocess.run([snarkjs, "wtns", "export", "json", "build/w.wtns",
                    "build/w.json"], check=True, capture_output=True)
    got = str(json.load(open("build/w.json"))[1])
    good = got == k["output"]
    ok &= good
    print(f"  domain={k['domain']} inputs={k['inputs']}: "
          + ("OK" if good else f"MISMATCH {got} != {k['output']}"))
sys.exit(0 if ok else 1)
EOF
echo "== parity OK =="
