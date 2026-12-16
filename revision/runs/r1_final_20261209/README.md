# Benchmark run r1_final_20261209

- Workload: `aa_income`
- Designs: `consent_log`, `fixture_commit_only`, `managed_abac`, `privabac_control`, `privabac_vertical`
- Iterations: 20 measured, 1 warm-up
- Base seed: 20261130
- Created: 2026-12-09T05:43:28.797710+00:00

This directory is immutable once written. Re-run the command in
`manifest.json` to reproduce it; do not edit raw samples.

| Design | n | Total mean (ms) | Total SD | Total p95 (ms) |
|---|---:|---:|---:|---:|
| `consent_log` | 20 | 0.269 | 0.002 | 0.274 |
| `fixture_commit_only` | 20 | 0.008 | 0.002 | 0.011 |
| `managed_abac` | 20 | 0.005 | 0.001 | 0.007 |
| `privabac_control` | 20 | 95.272 | 0.864 | 97.001 |
| `privabac_vertical` | 20 | 96.328 | 0.824 | 97.610 |

Files: `manifest.json`, `environment.json`, `config.json`, `raw/<design>.jsonl`,
`summary.json`, `summary.csv`, `comparisons.json`.

Every paper table must cite this run ID; see `revision/claims/claims.yaml`.
