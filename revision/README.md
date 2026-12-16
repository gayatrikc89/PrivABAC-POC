# revision/

| Path | Purpose |
|---|---|
| `circuits/circom/` | Circom sources, fixtures and build tools for `C_acct` and `C_tls` |
| `circom_onb/`, `circom_extra/` | Circom sources for `C_onb`, `C_revoke`, `C_audit` |
| `circom_parity/` | Poseidon parity checks between Circom and arkworks |
| `runs/r1_final_20261209/` | Raw samples and summaries of the run reported in the paper |
| `verify_run.py` | Independent recomputation of every reported statistic (run through `../verify_packaged_run.py`) |

Proving and verification for every reported number use arkworks 0.6.0 (Groth16, BN254); see `../benchmark/`.
Circom is used only to compile constraints and generate witnesses. The `snarkjs` calls in `circom_parity/` and `circom_extra/`
only export witnesses as JSON for consistency checks. No snarkjs proof is used in any reported measurement.
Timings of "~8.5 s" or "~4.1 s" in older notes under `circuits/` come from an early snarkjs spike and are superseded by `../benchmark/results/summary.json`.
