# Arkworks benchmark and artifact release

This release contains the clean PrivABAC prose manuscript for PAPER024987-1, its
LaTeX and vector figure sources, the prototype, and raw benchmark data. Retained AA/FIP workflow measurements are archived separately
from the new proof and matched-policy measurements.

## Measurement scope

- All nine PrivABAC relations and the ZK-EHR baseline use arkworks 0.6.0
  BN254/Groth16, Rust 1.97.1 release builds, and ten Rayon threads. The host
  was Apple M4 (10 logical CPUs, 16 GB RAM, macOS 26.5.2).
- Four PrivABAC relations synthesize constraints in Rust. The other five
  and ZK-EHR import precompiled Circom R1CS matrices into arkworks.
  “Imported” identifies the constraint source. Setup, proving, verification
  and serialization all use arkworks.
- Each proof measurement has one warm-up and 20 prove/verify calls. Setup,
  matrix-file parsing, precomputed witness generation, compilation, process
  startup, and serialization take place outside the timed intervals. Native
  synthesis and imported matrix instantiation are within the prover call.
- The matched cohort has eight records, covering every combination of role
  in {0,1}, department in {1,2}, and authorized in {0,1}. The allowed tuple
  is (1,2,1). Both proof relations are timed on that tuple. The other seven
  are included in the correctness check. PrivABAC proves a committed value,
  inclusion, policy parameters, and request binding. ZK-EHR evaluates the
  three supplied attributes on the bounded domain.
- All three plaintext engines (JsonLogic, JMESPath.js and Cedar) run the
  eight records and must return the expected decision for each before timing.
  Each sample is a block of 8,000 decisions. The script rotates which engine
  runs first in each block. The 20 block averages are the observations used
  for the plaintext intervals. The run uses Node.js 25.4.0.
- Cedar is a dedicated authorization-policy language. The three attributes
  are principal (subject) attributes and the policy is one `permit` rule,
  parsed once before timing. Each decision passes the entity through the
  WebAssembly boundary, so the Cedar time includes that serialization.
- The plaintext table can be rerun alone, without Circom or the proof suite:
  `node benchmark/plaintext.cjs > plaintext.json`, then
  `python3 benchmark/plaintext_rows.py plaintext.json` prints the LaTeX rows.
- Native verifier latency, compressed proof size and total R1CS constraints
  are measured. Deployed gas, full-system latency and empirical privacy
  leakage are outside the matched benchmark.

## Sources and inputs

| Component | Source |
|---|---|
| ZK-EHR | [Published study](https://doi.org/10.3390/systems14040385) and [upstream access circuit](https://github.com/FbalwyTU/ZK-EHR/blob/main/circuits/access.circom). Measured Git blob 814899864b388069672f8f6dc56c6f0c66273b8f. |
| JsonLogic 2.0.5 | [Upstream tag](https://github.com/jwadhams/json-logic-js/tree/2.0.5). Measured Git blob 3d238d5ffc7ef4997a6192aaf434eba5ecf88f4a. |
| JMESPath.js 0.16.0 | [Upstream tag](https://github.com/jmespath/jmespath.js/tree/0.16.0). Measured Git blob 0a3669142d32a97bc58314f3563f2ccf7749e62f. |
| Cedar 4.16.0 | npm `@cedar-policy/cedar-wasm@4.16.0`, Node.js build, Apache-2.0 ([upstream tag v4.16.0](https://github.com/cedar-policy/cedar/tree/v4.16.0)). Measured Git blobs: cedar_wasm.js 989ce79b7961cb2583479548e4b184f0c320665e, cedar_wasm_bg.wasm d691110627731316797aea6374e80da95f7d9e8d. |
| PrivABAC native relations | Rust sources and standard fixtures in privabac_poc/. |
| PrivABAC account and TLS | Fixed JWT and fixed-response sources in revision/circuits/circom/. The retained cacct_main_512tight and ctls_main_384 matrices use O2. |
| PrivABAC onboarding, revocation and audit | Fixture sources and generators in revision/circom_onb/ and revision/circom_extra/. benchmark/matrices/ holds the exact imported matrices and fixture witnesses. |

The supplied JWTs, responses, account identifiers and keys are synthetic
fixtures. Deterministic setup keys serve artifact reproduction.

## Reproduce

From the extracted release root, use Rust and Cargo, Node.js, Git, Python 3,
Circom 2.2.3 and TeX Live. Cargo can use a populated offline cache. The run
script fetches the ZK-EHR circuit and checks its Git blob before compiling it.
Set ZKEHR_SOURCE to a local copy or CIRCOM to a compiler path as needed.
Set CARGO_NET_OFFLINE=true if Cargo must use its local cache.

    shasum -a 256 -c CHECKSUMS.sha256
    bash benchmark/run.sh benchmark/rerun
    python3 manuscript/figsrc/make_performance.py . benchmark/rerun
    (cd manuscript/figsrc && latexmk -pdf -halt-on-error fig_*.tex)
    (cd manuscript && latexmk -pdf -halt-on-error main.tex)

Use benchmark/results in place of benchmark/rerun to regenerate the original
release figures. summary.json holds means, sample SDs, Student intervals,
median, p95 and p99 for the new measurements. The benchmark checks every
generated proof before recording its sample.
