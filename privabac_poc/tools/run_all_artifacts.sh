#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="${PYTHON:-python}"

cd "$ROOT"
"$PYTHON" -m pytest -q

cd "$ROOT/snark"
cargo fmt --all -- --check
cargo test --workspace --release
cargo run --release -p privabac-snark-cli -- fixtures --out ../fixtures/snark

cd "$ROOT"
"$PYTHON" tools/augment_snark_fixtures.py --fixtures fixtures/snark

for circuit in match grant use release; do
  cargo run --manifest-path snark/Cargo.toml --release -p privabac-snark-cli -- \
    setup --circuit "$circuit" --out "artifacts/snark/$circuit"
  cargo run --manifest-path snark/Cargo.toml --release -p privabac-snark-cli -- \
    prove --circuit "$circuit" --fixture "fixtures/snark/${circuit}_valid.json" \
    --pk "artifacts/snark/$circuit/proving.key" \
    --proof "artifacts/snark/$circuit/proof.bin" \
    --public "artifacts/snark/$circuit/public.json"
  cargo run --manifest-path snark/Cargo.toml --release -p privabac-snark-cli -- \
    verify --circuit "$circuit" \
    --vk "artifacts/snark/$circuit/verifying.key" \
    --proof "artifacts/snark/$circuit/proof.bin" \
    --public "artifacts/snark/$circuit/public.json"
done

"$PYTHON" -m privabac_poc.bench \
  --fixture fixtures/aa_income_tlsnotary_presentation.json \
  --profile profiles/aa_income_demo_profile.json \
  --mode raw-field --iterations 20 --out benchmarks/control_path.json
"$PYTHON" -m privabac_poc.vertical_slice \
  --iterations 20 --out benchmarks/controlled_vertical_slice.json

bash tools/run_snark_benchmarks.sh 20
"$PYTHON" tools/run_groth16_demo.py --out demo_groth16_output.json
"$PYTHON" tools/make_graphs.py
