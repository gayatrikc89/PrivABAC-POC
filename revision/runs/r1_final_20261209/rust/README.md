# Rust Groth16 suite r1_final_20261209

- Iterations: 20 measured + 1 warm-up
- Git: 68c949d20bfd
- Raw: `rust_raw.json`

Tables must cite this run ID and the circuit row.

Note: this directory is an earlier native-Rust profiling pass over four
relations (match, grant, use, release). It is retained as raw data only. The
manuscript's per-relation proving and verification figures come from
`benchmark/results/summary.json` (all nine relations, same backend and 20
iterations). Do not mix the two sets; for example the grant proving SD is
14.77 ms here and 3.42 ms in the cited set.
