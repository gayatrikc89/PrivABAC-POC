# PrivABAC comparative benchmark harness

This harness produces one immutable run directory per benchmark. It is designed
to answer R1 major comment 2 (quantitative comparison) and to provide the
measurement backbone for comments 3, 6 and the decentralized run.

## What it measures

Each adapter returns one `Sample` per iteration with:

- `phases_ms`: named phase timings, always including `total`.
- `metrics`: design-specific values (fields, registry gas units, state bytes,
  signature bytes, committee size, ...).
- `seed`, `iteration`, `ok`, `error`.

The runner writes raw samples, a summary with mean/SD/95% CI/median/p95/p99,
explicitly configured unpaired comparisons, a run manifest and the environment. Nothing is
hand-copied into the paper.

## Designs

| Name | What runs | What it is for |
|---|---|---|
| `privabac_control` | Existing fixture-backed PrivABAC control path | Current baseline; excludes Groth16 proving |
| `privabac_vertical` | RS256 OIDC + fixture TLSNotary + metered registry + local-thread committee | Current controlled end-to-end slice |
| `managed_abac` | Same predicate over a plaintext record in a centralized PDP | Closest practical baseline for `C_match` |
| `consent_log` | Ed25519 signed append-only consent log | Consent-log baseline |
| `fixture_commit_only` | Fixture schema check + field commitment | **Not a zkTLS baseline.** Zero cryptographic verification; excluded from paper tables until a live verifier exists |

`OConsent`, `Consenso`, live TLSNotary and an encrypted marketplace adapter are deliberately not
listed until their artifacts are re-runnable on this host. Do not add a row to
the paper before the adapter exists.

## Run

From the outer `privabac_poc` directory:

```bash
python -m privabac_poc.bench_harness \
  --workload privabac_poc/bench_harness/configs/workloads/aa_income.json \
  --all --iterations 20 --warmup 1 \
  --out revision/runs/aa_income_smoke
```

Or one design:

```bash
python -m privabac_poc.bench_harness \
  --workload privabac_poc/bench_harness/configs/workloads/aa_income.json \
  --design managed_abac --iterations 5 --warmup 1
```

Output:

```
<out>/
  manifest.json          git commit, dirty state, environment, command, seeds
  config.json            designs and workload used
  raw/<design>.jsonl     one JSON object per measured iteration
  summary.json           per-design phase/metric statistics
  summary.csv            flat statistics for tables
  comparisons.json       paired phase comparisons (mean diff, CI, Wilcoxon p)
  README.md              human-readable run card
```

## Fairness rules

1. Same host, same workload, same iteration count, same warmup.
2. Run one design per process when measuring wall-clock tails; the runner
   currently runs sequentially in one process to keep the smoke path simple.
3. Do not compare a full PrivABAC flow with a bare predicate check without
   labelling the layers. Report `C_match` vs `managed_abac` separately from the
   full protocol.
4. Do not edit `runs/` after it is written. Re-run with a new run ID.
5. Every table row must cite a run ID in `revision/claims/claims.yaml`.
6. `fixture_commit_only` is not a zkTLS baseline; never cite it as one.

## Next adapters

- `rust_groth16`: read raw proof samples from `privabac-snark-cli bench`.
- `evm_registry`: deploy the verifier/registry and read `gasUsed`.
- `oconsent` / `consenso`: only if their artifacts run.
- `multihost`: three hosts plus a real consensus client.
