#!/usr/bin/env bash
# Entry point of the PrivABAC reproduction image. See README.md.
set -euo pipefail
cd /privabac
cmd="${1:-help}"; [ $# -gt 0 ] && shift
case "$cmd" in
  test)      cd privabac_poc && exec python -m pytest -q tests ;;
  demo)      cd privabac_poc && exec python tools/run_groth16_demo.py --out "${1:-/tmp/demo_groth16_output.json}" ;;
  harness)   cd privabac_poc && exec python -m privabac_poc.bench_harness \
               --workload privabac_poc/bench_harness/configs/workloads/aa_income.json \
               --all --iterations "${ITERATIONS:-20}" --warmup 1 --seed 20261130 \
               --label "${LABEL:-reviewer_run}" --out "${1:-/results/harness}" ;;
  verify)    python verify_packaged_run.py revision/runs/r1_final_20261209 --out /tmp/workflow-verification.json
             python verify_packaged_run.py revision/runs/r1_final_20261209/rust --out /tmp/retained-proof-verification.json ;;
  suite)     # nine Groth16 relations (4 native + 5 imported matrices); no network or circom needed
             out="${1:-/results/suite}"; mkdir -p "$out"; n="${ITERATIONS:-20}"
             bash benchmark/unpack_matrices.sh
             "$CARGO_TARGET_DIR/release/privabac-snark-cli" bench --all --iters "$n" --out "$out/native.json" >/dev/null
             for name in onb revoke audit tls acct; do
               "$CARGO_TARGET_DIR/release/examples/benchmark_r1cs" "$name" "benchmark/matrices/$name.r1cs" \
                 "benchmark/matrices/$name.wtns" "$n" > "$out/$name.json"
             done
             echo "Wrote $out" ;;
  bench)     # full matched benchmark incl. ZK-EHR, JsonLogic, JMESPath (needs network for the ZK-EHR circuit)
             exec bash benchmark/run.sh "${1:-/results/bench}" ;;
  all)       "$0" test; "$0" verify; "$0" demo; "$0" harness; "$0" suite ;;
  *)         echo "Usage: test | verify | demo | harness [out] | suite [out] | bench [out] | all" >&2
             echo "Env: ITERATIONS (default 20), LABEL" >&2; exit 2 ;;
esac
