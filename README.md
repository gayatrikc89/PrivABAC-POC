# PrivABAC proof-of-concept (manuscript PAPER024987-1, Revision 1)

Prototype and benchmark code behind the evaluation in the manuscript (manuscript sections "Prototype and evaluation methodology" and "Deployment model").
Everything runs on synthetic fixtures. It is a controlled prototype, not a production wallet or deployment
(see `privabac_poc/KNOWN_LIMITATIONS.md`). The repository is about 25 MB and needs no Git LFS.

## Repository layout

| Path | Contents |
|---|---|
| `privabac_poc/privabac_poc/` | Python prototype: relations, crypto, registry, vertical slice, benchmark harness (`bench_harness/`) |
| `privabac_poc/snark/` | Rust workspace (arkworks 0.6.0, BN254/Groth16): native circuits `C_match`, `C_grant`, `C_use`, practical `C_release`, CLI, R1CS importer |
| `privabac_poc/tests/`, `fixtures/`, `tools/` | 28 tests, fixtures, run scripts |
| `benchmark/` | Nine-relation proof suite and matched comparison (ZK-EHR, JsonLogic, JMESPath). Compiled Circom matrices are in `matrices/*.gz` |
| `revision/circuits`, `circom_*` | Circom sources for `C_acct`, `C_tls`, `C_onb`, `C_revoke`, `C_audit` |
| `revision/runs/r1_final_20261209/` | Raw samples of the run reported in the paper (seed 20261130; recorded in `manifest.json` under commit 68c949d of the original working repository, which is not part of this repository's history) |
| `Dockerfile`, `container/entrypoint.sh` | Reproduction image |

## Option 1: run with Docker

Requirements: Docker 24 or later, about 6 GB of disk, internet access for the build. Linux, macOS (Intel or Apple Silicon)
and Windows with WSL2 are supported.

    git clone <repo-url> privabac && cd privabac
    docker build -t privabac-repro .        # about 10 minutes the first time (compiles Circom and the Rust crates)

Then run any of these. Add `-v "$PWD/results:/results"` to keep the output files, and `-e ITERATIONS=5` for a quick run
(the default is the paper's 20 measured iterations).

| Command | What it does | Expected result |
|---|---|---|
| `docker run --rm privabac-repro test` | Python tests | `28 passed` |
| `docker run --rm privabac-repro verify` | Recomputes every statistic of the reported run from its raw samples | `"status": "passed"` for the workflow run (190 checks) and for the proof run (185 checks) |
| `docker run --rm privabac-repro demo` | Four native Groth16 proofs, threshold release, audit | `"replay_rejected": true`, `"revocation_rejected": true` |
| `docker run --rm -v "$PWD/results:/results" privabac-repro harness` | Control path and vertical slice (paper Table 7) | `results/harness/summary.json` |
| `docker run --rm -v "$PWD/results:/results" privabac-repro suite` | The nine Groth16 relations (paper Table 8) | `results/suite/*.json` |
| `docker run --rm -v "$PWD/results:/results" privabac-repro bench` | Matched comparison with ZK-EHR, JsonLogic, JMESPath (Tables 9-10); downloads the public ZK-EHR circuit | `results/bench/*.json` |
| `docker run --rm -v "$PWD/results:/results" privabac-repro all` | `test`, `verify`, `demo`, `harness`, `suite` in turn | all of the above |

## Option 2: run from source

Requirements: Linux, macOS, or Windows with WSL2 (the shell scripts need bash). Python 3.10 or later, Rust 1.97.1
(`rustup toolchain install 1.97.1`), a C linker (`build-essential` or Xcode tools). For `bench` also Node.js 25, Git, curl, and
Circom 2.2.3 (`cargo install --locked --git https://github.com/iden3/circom.git --tag v2.2.3 circom`).

    git clone <repo-url> privabac && cd privabac

    # 1. Python environment and tests
    python3 -m venv .venv && . .venv/bin/activate
    pip install "./privabac_poc[evaluation]"
    (cd privabac_poc && python -m pytest -q tests)                    # 28 passed

    # 2. Check the statistics of the reported run
    python verify_packaged_run.py revision/runs/r1_final_20261209 --out /tmp/verify.json   # "status": "passed", 190 checks

    # 3. Build the Groth16 CLI, then run the demo
    (cd privabac_poc/snark && cargo build --locked --release -p privabac-snark-cli)
    (cd privabac_poc && python tools/run_groth16_demo.py --out /tmp/demo.json)

    # 4. Control path and vertical slice (paper Table 7)
    (cd privabac_poc && python -m privabac_poc.bench_harness \
        --workload privabac_poc/bench_harness/configs/workloads/aa_income.json \
        --all --iterations 20 --warmup 1 --seed 20261130 --label my_run --out /tmp/harness)

    # 5. Nine relations and matched comparison (paper Tables 8-10)
    bash benchmark/run.sh /tmp/bench

Step 5 unpacks the matrices, builds the Rust benchmark, compiles the public ZK-EHR circuit with Circom, and writes
`/tmp/bench/*.json`. It takes 10 to 20 minutes. Without Circom or network access, use the Docker `suite` command
or run the CLI directly: `privabac_poc/snark/target/release/privabac-snark-cli bench --all --iters 20 --out native.json`
for the four native relations.

## What a reviewer should expect

Timings depend on the host. The paper's figures come from an Apple M4 (10 logical CPUs, 16 GB RAM). A smaller machine gives
larger absolute times, with the same ordering and the same deterministic values.

| Paper claim | Command | Must match exactly | Host-dependent |
|---|---|---|---|
| Control path 95.27 ms, vertical slice 96.33 ms (Table 7) | `harness` | designs, committee (4,3), 20 iterations, seed 20261130 | wall-clock means and SDs |
| Nine Groth16 relations, 128-byte proofs (Table 8) | `suite` | constraints: `C_match` 6,267, `C_grant` 12,285, `C_use` 2,874, `C_release` 7,698, `C_acct` 483,443, `C_tls` 193,045, `C_onb` 24,127, `C_revoke` 5,080, `C_audit` 27,350; proof size 128 B | proving 37-800 ms, verification 0.67-1.24 ms (M4) |
| Matched comparison with ZK-EHR, JsonLogic and JMESPath (Tables 9-10) | `bench` | all engines agree on the eight-record fixture; ZK-EHR has 5 constraints | proving times (M4: 66.74 ms vs 1.19 ms) |
| Reported statistics are internally consistent | `verify` | all checks pass | none |

## Troubleshooting

- `missing release CLI`: run step 3 (`cargo build ... -p privabac-snark-cli`) first.
- `ZK-EHR source blob did not match`: the upstream circuit changed. Set `ZKEHR_SOURCE` to a local copy of the pinned blob
  `814899864b388069672f8f6dc56c6f0c66273b8f`.
- `circom 2.2.3 was not found`: install Circom (Option 2) or set `CIRCOM=/path/to/circom`; the `suite` command does not need it.
- Windows: use WSL2. Clone with the repository's `.gitattributes` (LF line endings); do not convert the `.sh` files to CRLF. The PowerShell scripts in `privabac_poc/tools/` are provided as a convenience only.
- Out of memory in `suite` or `bench`: `C_acct` needs several GB. Set `RAYON_NUM_THREADS=2` (honoured by `docker run -e` and by `benchmark/run.sh`).

## Scope and limits

The threshold committee uses a 2048-bit RFC 3526 MODP group with dealer-generated shares, local threads and simulated
latency. The manuscript's design (Ristretto255, GJKR distributed key generation, HSM-attested release, slashing, epoch
rotation) is not implemented. The prototype does implement the share interface that Section 12 relies on: each node returns a
DLEQ proof, and a share is accepted only if the proof verifies against the node's published verification key. A rejected
share is reported with its reason, and a node that does not answer is recorded as offline.

Live MPC-TLS, production zkLogin, strict release, independent committee hosts, IPFS network behaviour and on-chain gas are not
implemented or measured. Setup keys use a deterministic seed for reproducibility and are not suitable for production. The imported
relations are fixed-layout fixture instances. Regenerating the matrices from the Circom sources needs Circom 2.2.3 and the pinned
vendor libraries (`revision/circuits/circom/tools/fetch_vendor.sh`); that path was not re-run for this package.

## Publishing on GitHub

All files are under 100 MB (the largest is `acct.r1cs.gz`, 10 MB), so a normal push works:

    git init && git add . && git commit -m "PrivABAC proof-of-concept, Revision 1"
    git branch -M main && git remote add origin <repo-url> && git push -u origin main

Keep the repository private or anonymous until the review is complete if the journal uses double-blind review.
