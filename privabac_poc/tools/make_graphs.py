#!/usr/bin/env python3
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[1]
BENCHMARKS = ROOT / "benchmarks"
FIGURES = ROOT / "figures" / "generated"


def _load(name: str) -> dict[str, Any]:
    path = BENCHMARKS / name
    if not path.is_file():
        raise SystemExit(f"missing benchmark input: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _save(fig: plt.Figure, filename: str) -> None:
    FIGURES.mkdir(parents=True, exist_ok=True)
    fig.tight_layout()
    fig.savefig(FIGURES / filename, bbox_inches="tight")
    plt.close(fig)


def _bar_chart(
    names: list[str],
    values: list[float],
    ylabel: str,
    title: str,
    filename: str,
    *,
    color: str,
) -> None:
    fig, ax = plt.subplots(figsize=(6.6, 3.8))
    bars = ax.bar(names, values, color=color, edgecolor="#222222", linewidth=0.6)
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.grid(axis="y", alpha=0.25)
    ax.bar_label(bars, fmt="%.2f", padding=3, fontsize=8)
    _save(fig, filename)


def _coverage() -> dict[str, Any]:
    components = [
        ("C_acct", 1, 0, 0.5),
        ("C_tls", 1, 0, 0.5),
        ("C_onb", 1, 0, 1),
        ("C_match", 1, 1, 1),
        ("C_grant", 1, 1, 1),
        ("C_use", 1, 1, 1),
        ("C_release practical", 1, 1, 1),
        ("C_revoke", 1, 0, 1),
        ("C_audit", 1, 0, 1),
        ("C_release strict", 0, 0, 0),
    ]
    return {
        "schema": "privabac.artifact-coverage.v1",
        "legend": {
            "0": "not implemented",
            "0.5": "controlled fixture or external verifier only",
            "1": "implemented in the artifact",
        },
        "columns": ["executable_relation", "groth16_backend", "controlled_path"],
        "components": [
            {
                "component": name,
                "executable_relation": relation,
                "groth16_backend": groth16,
                "controlled_path": controlled,
            }
            for name, relation, groth16, controlled in components
        ],
    }


def _write_summary(
    snark: dict[str, Any],
    control: dict[str, Any],
    vertical: dict[str, Any],
) -> None:
    columns = [
        "tier",
        "component",
        "samples",
        "setup_ms",
        "prove_mean_ms",
        "prove_median_ms",
        "prove_p95_ms",
        "verify_mean_ms",
        "verify_median_ms",
        "verify_p95_ms",
        "latency_mean_ms",
        "latency_median_ms",
        "latency_p95_ms",
        "constraints",
        "public_inputs",
        "proof_bytes",
        "proving_key_bytes",
        "verifying_key_bytes",
        "notes",
    ]
    rows: list[dict[str, Any]] = []
    for circuit in snark["circuits"]:
        rows.append(
            {
                "tier": "groth16",
                "component": circuit["circuit"],
                "samples": snark["iterations"],
                "setup_ms": circuit["setup_ms"],
                "prove_mean_ms": circuit["proving_ms"]["mean_ms"],
                "prove_median_ms": circuit["proving_ms"]["median_ms"],
                "prove_p95_ms": circuit["proving_ms"]["p95_ms"],
                "verify_mean_ms": circuit["verification_ms"]["mean_ms"],
                "verify_median_ms": circuit["verification_ms"]["median_ms"],
                "verify_p95_ms": circuit["verification_ms"]["p95_ms"],
                "constraints": circuit["constraints"],
                "public_inputs": circuit["public_input_count"],
                "proof_bytes": circuit["proof_size_bytes"],
                "proving_key_bytes": circuit["proving_key_size_bytes"],
                "verifying_key_bytes": circuit["verifying_key_size_bytes"],
                "notes": snark["deterministic_setup_warning"],
            }
        )
    for tier, document in [
        ("control_path", control),
        ("controlled_vertical_slice", vertical),
    ]:
        summary = document["summary"]
        for phase, stats in summary["phases_ms"].items():
            rows.append(
                {
                    "tier": tier,
                    "component": phase,
                    "samples": summary["samples"],
                    "latency_mean_ms": stats["mean"],
                    "latency_median_ms": stats["median"],
                    "latency_p95_ms": stats["p95"],
                    "notes": " | ".join(summary["notes"]),
                }
            )
    with (BENCHMARKS / "summary.csv").open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def main() -> None:
    plt.rcParams.update(
        {
            "font.size": 9,
            "axes.titlesize": 10,
            "axes.labelsize": 9,
            "pdf.fonttype": 42,
        }
    )
    snark = _load("snark_groth16.json")
    control = _load("control_path.json")
    vertical = _load("controlled_vertical_slice.json")
    circuits = snark["circuits"]
    names = [item["circuit"] for item in circuits]

    _bar_chart(
        names,
        [item["proving_ms"]["mean_ms"] for item in circuits],
        "Mean proof-generation time (ms)",
        "Groth16 proof-generation time for implemented practical-profile circuits",
        "snark_prover_time.pdf",
        color="#4472C4",
    )
    _bar_chart(
        names,
        [item["verification_ms"]["mean_ms"] for item in circuits],
        "Mean verification time (ms)",
        "Groth16 verification time for implemented practical-profile circuits",
        "snark_verifier_time.pdf",
        color="#70AD47",
    )
    _bar_chart(
        names,
        [item["constraints"] for item in circuits],
        "R1CS constraints",
        "Constraint counts for implemented practical-profile circuits",
        "constraint_counts.pdf",
        color="#ED7D31",
    )

    coverage = _coverage()
    (BENCHMARKS / "artifact_coverage.json").write_text(
        json.dumps(coverage, indent=2) + "\n", encoding="utf-8"
    )
    labels = [item["component"] for item in coverage["components"]]
    matrix = np.array(
        [
            [
                item["executable_relation"],
                item["groth16_backend"],
                item["controlled_path"],
            ]
            for item in coverage["components"]
        ]
    )
    fig, ax = plt.subplots(figsize=(7.0, 4.8))
    image = ax.imshow(matrix, cmap="Blues", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(3), ["Executable relation", "Groth16", "Controlled path"])
    ax.set_yticks(range(len(labels)), labels)
    ax.set_title("Implemented artifact coverage by component")
    for row in range(matrix.shape[0]):
        for column in range(matrix.shape[1]):
            value = matrix[row, column]
            text = "yes" if value == 1 else "controlled" if value == 0.5 else "no"
            ax.text(
                column,
                row,
                text,
                ha="center",
                va="center",
                color="white" if value >= 0.75 else "black",
                fontsize=8,
            )
    fig.colorbar(image, ax=ax, fraction=0.025, pad=0.03)
    _save(fig, "artifact_coverage.pdf")

    phases = [
        (name, stats)
        for name, stats in vertical["summary"]["phases_ms"].items()
        if name != "total"
    ]
    fig, ax = plt.subplots(figsize=(7.0, 4.2))
    phase_names = [name.replace("_", " ") for name, _ in phases]
    values = [stats["mean"] for _, stats in phases]
    positions = np.arange(len(phases))
    bars = ax.barh(positions, values, color="#5B9BD5", edgecolor="#222222")
    ax.set_yticks(positions, phase_names)
    ax.invert_yaxis()
    ax.set_xlabel("Mean latency (ms)")
    ax.set_title(
        "Controlled vertical-slice latency (live services and real-chain gas excluded)"
    )
    ax.grid(axis="x", alpha=0.25)
    ax.bar_label(bars, fmt="%.2f", padding=3, fontsize=8)
    _save(fig, "vertical_slice_latency_breakdown.pdf")

    _write_summary(snark, control, vertical)
    print(
        json.dumps(
            {
                "summary_csv": str(BENCHMARKS / "summary.csv"),
                "coverage_json": str(BENCHMARKS / "artifact_coverage.json"),
                "figures": sorted(str(path) for path in FIGURES.glob("*.pdf")),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
