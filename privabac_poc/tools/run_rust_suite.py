#!/usr/bin/env python3
"""Run the Rust Groth16 suite and convert it to harness raw samples.

The CLI now records raw proving/verification samples. This wrapper keeps the
same immutable output layout as the Python harness so paper tables can cite one
run ID.
"""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from privabac_poc.bench_harness.manifest import git_info, manifest, utc_run_id, write_json  # noqa: E402
from privabac_poc.bench_harness.models import Sample  # noqa: E402
from privabac_poc.bench_harness.stats import summary_rows, summarize_samples  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--iters", type=int, default=20)
    ap.add_argument("--out", default=None)
    ap.add_argument("--no-build", action="store_true")
    ap.add_argument("--run-id", default=None)
    args = ap.parse_args()

    run_id = args.run_id or utc_run_id()
    out = Path(args.out).resolve() if args.out else ROOT.parent / "revision" / "runs" / f"rust_{run_id}"
    out.mkdir(parents=True, exist_ok=True)
    raw_json = out / "rust_raw.json"

    cmd = [
        "cargo",
        "run",
        "--release",
        "-p",
        "privabac-snark-cli",
        "--",
        "bench",
        "--all",
        "--iters",
        str(args.iters),
        "--out",
        str(raw_json),
    ]
    if not args.no_build:
        cmd.insert(2, "--quiet")
    print("[rust-suite] " + " ".join(cmd), file=sys.stderr)
    subprocess.run(cmd, cwd=ROOT / "snark", check=True)
    doc = json.loads(raw_json.read_text())

    all_samples: dict[str, list[Sample]] = {}
    for circuit in doc["circuits"]:
        name = circuit["circuit"]
        prove_samples = circuit["proving_samples_ms"]
        verify_samples = circuit["verification_samples_ms"]
        if len(prove_samples) != len(verify_samples):
            raise RuntimeError(f"{name}: prove/verify sample counts differ")
        samples = []
        for i, (prove, verify) in enumerate(zip(prove_samples, verify_samples)):
            samples.append(
                Sample(
                    design=name,
                    workload="snark_suite",
                    iteration=i,
                    seed=0,
                    ok=True,
                    phases_ms={"prove": prove, "verify": verify, "total": prove + verify},
                    metrics={
                        "constraints": circuit["constraints"],
                        "public_inputs": circuit["public_input_count"],
                        "proof_size_bytes": circuit["proof_size_bytes"],
                        "proving_key_size_bytes": circuit["proving_key_size_bytes"],
                        "verifying_key_size_bytes": circuit["verifying_key_size_bytes"],
                        "setup_ms": circuit["setup_ms"],
                        "setup_seed_ascii": circuit["setup_seed_ascii"],
                    },
                )
            )
        all_samples[name] = samples
        (out / "raw").mkdir(exist_ok=True)
        with (out / "raw" / f"{name}.jsonl").open("w", encoding="utf-8") as fh:
            for sample in samples:
                fh.write(json.dumps(sample.to_dict(), sort_keys=True) + "\n")

    summary = {name: summarize_samples(values) for name, values in all_samples.items()}
    write_json(out / "summary.json", summary)
    rows = []
    for name, doc_summary in summary.items():
        for row in summary_rows(doc_summary):
            rows.append({"design": name, **row})
    with (out / "summary.csv").open("w", newline="", encoding="utf-8") as fh:
        if rows:
            writer = csv.DictWriter(fh, fieldnames=sorted({k for row in rows for k in row}))
            writer.writeheader()
            writer.writerows(rows)
    manifest_doc = manifest(
        root=ROOT.parent,
        run_id=run_id,
        config={"suite": "rust_groth16", "raw": str(raw_json)},
        workload={"name": "snark_suite"},
        designs=sorted(all_samples),
        iterations=args.iters,
        warmup=1,
        seed=0,
        adapter_metadata={"rust": doc.get("machine", {})},
        command=[sys.executable, *sys.argv],
        artifact_paths=[
            ROOT / "snark" / "crates" / "privabac-snark-cli" / "src" / "main.rs",
            Path(__file__).resolve(),
        ],
    )
    write_json(out / "manifest.json", manifest_doc)
    write_json(out / "environment.json", manifest_doc["environment"])
    write_json(out / "config.json", {"suite": "rust_groth16", "iters": args.iters, "raw": str(raw_json)})
    write_json(out / "comparisons.json", {})
    (out / "README.md").write_text(
        f"# Rust Groth16 suite {run_id}\n\n"
        f"- Iterations: {args.iters} measured + 1 warm-up\n"
        f"- Git: {git_info(ROOT.parent).get('short_commit')}\n"
        f"- Raw: `rust_raw.json`\n\n"
        "Tables must cite this run ID and the circuit row.\n",
        encoding="utf-8",
    )
    print(json.dumps({"run": str(out), "summary": summary}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
