from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .adapters import REGISTRY, build_adapter
from .manifest import git_info, manifest, utc_run_id, write_json
from .models import Adapter, Sample
from .stats import holm_bonferroni, summary_rows, summarize_samples, unpaired_compare

REPO_ROOT = Path(__file__).resolve().parents[3]
HARNESS_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = HARNESS_DIR / "configs" / "designs.json"
DEFAULT_RUNS = REPO_ROOT / "revision" / "runs"


def load_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def resolve_workload(path: Path) -> dict[str, Any]:
    workload = load_json(path)
    workload.setdefault("name", path.stem)
    return workload


def write_jsonl(path: Path, samples: list[Sample]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for sample in samples:
            fh.write(json.dumps(sample.to_dict(), sort_keys=True) + "\n")


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not rows:
        path.write_text("", encoding="utf-8")
        return
    fields = sorted({key for row in rows for key in row})
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields)
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def run_design(
    adapter: Adapter,
    *,
    large_workload: dict[str, Any],
    config: dict[str, Any],
    iterations: int,
    warmup: int,
    seed: int,
    allow_failures: bool,
) -> list[Sample]:
    for i in range(warmup):
        adapter.run_once(iteration=-1 - i, seed=seed + i)
    samples: list[Sample] = []
    for i in range(iterations):
        sample = adapter.run_once(iteration=i, seed=seed + i)
        if not sample.ok and not allow_failures:
            raise RuntimeError(f"{adapter.name} sample {i} failed: {sample.error}")
        samples.append(sample)
    return samples


def compare_designs(
    summaries: dict[str, list[Sample]],
    comparisons_config: list[dict[str, Any]],
    *,
    seed: int = 20261130,
) -> dict[str, Any]:
    """Run only explicitly configured, semantically aligned comparisons."""
    out: dict[str, Any] = {}
    for item in comparisons_config:
        a_name = item["a"]
        b_name = item["b"]
        a_phase = item["a_phase"]
        b_phase = item["b_phase"]
        if a_name not in summaries or b_name not in summaries:
            continue
        a_samples = summaries[a_name]
        b_samples = summaries[b_name]
        a = [s.phases_ms[a_phase] for s in a_samples if a_phase in s.phases_ms]
        b = [s.phases_ms[b_phase] for s in b_samples if b_phase in s.phases_ms]
        if not a or not b:
            continue
        key = item.get("name", f"{a_name}.{a_phase}__vs__{b_name}.{b_phase}")
        out[key] = {
            "a": a_name,
            "a_phase": a_phase,
            "b": b_name,
            "b_phase": b_phase,
            **unpaired_compare(a, b, label_a=a_name, label_b=b_name, bootstrap_seed=seed),
        }
    pvalues = {
        key: item.get("welch_p")
        for key, item in out.items()
        if isinstance(item.get("welch_p"), (int, float)) and item["welch_p"] == item["welch_p"]
    }
    for key, adjusted in holm_bonferroni(pvalues).items():
        out[key]["holm_p"] = adjusted
    return out


def generated_readme(
    *,
    run_id: str,
    workload: dict[str, Any],
    designs: list[str],
    iterations: int,
    warmup: int,
    seed: int,
    summary: dict[str, Any],
) -> str:
    lines = [
        f"# Benchmark run {run_id}",
        "",
        f"- Workload: `{workload['name']}`",
        f"- Designs: {', '.join(f'`{d}`' for d in designs)}",
        f"- Iterations: {iterations} measured, {warmup} warm-up",
        f"- Base seed: {seed}",
        f"- Created: {datetime.now(timezone.utc).isoformat()}",
        "",
        "This directory is immutable once written. Re-run the command in",
        "`manifest.json` to reproduce it; do not edit raw samples.",
        "",
        "| Design | n | Total mean (ms) | Total SD | Total p95 (ms) |",
        "|---|---:|---:|---:|---:|",
    ]
    for name in designs:
        doc = summary.get(name, {})
        total = doc.get("phases", {}).get("total", {})
        lines.append(
            f"| `{name}` | {doc.get('n', 0)} | {total.get('mean', float('nan')):.3f} | "
            f"{total.get('sd', float('nan')):.3f} | {total.get('p95', float('nan')):.3f} |"
        )
    lines += [
        "",
        "Files: `manifest.json`, `environment.json`, `config.json`, `raw/<design>.jsonl`,",
        "`summary.json`, `summary.csv`, `comparisons.json`.",
        "",
        "Every paper table must cite this run ID; see `revision/claims/claims.yaml`.",
        "",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the PrivABAC comparative benchmark harness")
    ap.add_argument("--config", default=str(DEFAULT_CONFIG), help="designs.json")
    ap.add_argument("--workload", required=True, help="workload JSON")
    ap.add_argument("--design", action="append", default=[], help="design name; repeatable")
    ap.add_argument("--all", action="store_true", help="run every design in the config")
    ap.add_argument("--iterations", type=int, default=20)
    ap.add_argument("--warmup", type=int, default=1)
    ap.add_argument("--seed", type=int, default=20261130)
    ap.add_argument("--out", default=None, help="output directory")
    ap.add_argument("--label", default=None, help="run label")
    ap.add_argument("--allow-failures", action="store_true")
    ap.add_argument("--list-designs", action="store_true")
    args = ap.parse_args(argv)

    config_path = Path(args.config).resolve()
    config = load_json(config_path)
    designs_cfg: dict[str, Any] = config.get("designs", {})
    if args.list_designs:
        for name, cfg in sorted(designs_cfg.items()):
            print(f"{name}\t{cfg.get('adapter', name)}\t{cfg.get('description', '')}")
        return 0

    if args.all:
        selected = sorted(designs_cfg)
    elif args.design:
        selected = args.design
    else:
        ap.error("choose --all or at least one --design")
    unknown = [d for d in selected if d not in designs_cfg]
    if unknown:
        ap.error(f"unknown designs: {', '.join(unknown)}")

    workload_path = Path(args.workload).resolve()
    workload = resolve_workload(workload_path)
    run_id = args.label or utc_run_id()
    commit = git_info(REPO_ROOT).get("short_commit") or "nogit"
    out_dir = Path(args.out).resolve() if args.out else DEFAULT_RUNS / f"{run_id}_{commit}"
    out_dir.mkdir(parents=True, exist_ok=True)

    adapters: dict[str, Adapter] = {}
    for name in selected:
        cfg = dict(designs_cfg[name])
        adapter_name = cfg.pop("adapter", name)
        adapters[name] = build_adapter(adapter_name, cfg)

    # Prepare once so metadata reflects resolved paths/keys.
    for name, adapter in adapters.items():
        adapter.prepare(workload, designs_cfg[name])

    samples: dict[str, list[Sample]] = {}
    for name, adapter in adapters.items():
        print(f"[bench] {name}: {args.warmup} warm-up + {args.iterations} measured", file=sys.stderr)
        samples[name] = run_design(
            adapter,
            large_workload=workload,
            config=designs_cfg[name],
            iterations=args.iterations,
            warmup=args.warmup,
            seed=args.seed,
            allow_failures=args.allow_failures,
        )
        write_jsonl(out_dir / "raw" / f"{name}.jsonl", samples[name])

    summary = {name: summarize_samples(values) for name, values in samples.items()}
    comparisons = compare_designs(samples, config.get("comparisons", []), seed=args.seed)
    write_json(out_dir / "summary.json", summary)
    rows = []
    for name, doc in summary.items():
        for row in summary_rows(doc):
            rows.append({"design": name, **row})
    write_csv(out_dir / "summary.csv", rows)
    write_json(out_dir / "comparisons.json", comparisons)
    write_json(out_dir / "config.json", {"designs": designs_cfg, "selected": selected, "workload": str(workload_path)})
    artifact_paths = list(HARNESS_DIR.rglob("*.py"))
    artifact_paths += [
        DEFAULT_CONFIG,
        workload_path,
        REPO_ROOT / "privabac_poc" / "tools" / "run_rust_suite.py",
        REPO_ROOT / "privabac_poc" / "snark" / "crates" / "privabac-snark-cli" / "src" / "main.rs",
        REPO_ROOT / "revision" / "verify_run.py",
    ]
    # Core protocol and circuit sources: a change here changes the numbers, so
    # they must be hashed into the run.
    pkg = REPO_ROOT / "privabac_poc" / "privabac_poc"
    artifact_paths += [p for p in pkg.glob("*.py") if p.name != "__init__.py"]
    artifact_paths += list((pkg / "bench_harness" / "configs").rglob("*.json"))
    circuits = REPO_ROOT / "privabac_poc" / "snark" / "crates" / "privabac-circuits" / "src"
    artifact_paths += list(circuits.glob("*.rs"))
    artifact_paths += [REPO_ROOT / "privabac_poc" / "snark" / "Cargo.lock"]
    profiles = REPO_ROOT / "privabac_poc" / "profiles"
    if profiles.is_dir():
        artifact_paths += list(profiles.rglob("*.json"))
    manifest_doc = manifest(
        root=REPO_ROOT,
        run_id=run_id,
        config=config,
        workload=workload,
        designs=selected,
        iterations=args.iterations,
        warmup=args.warmup,
        seed=args.seed,
        adapter_metadata={name: a.metadata() for name, a in adapters.items()},
        command=[sys.executable, *sys.argv],
        artifact_paths=artifact_paths,
    )
    write_json(out_dir / "manifest.json", manifest_doc)
    write_json(out_dir / "environment.json", manifest_doc["environment"])
    (out_dir / "README.md").write_text(
        generated_readme(
            run_id=run_id,
            workload=workload,
            designs=selected,
            iterations=args.iterations,
            warmup=args.warmup,
            seed=args.seed,
            summary=summary,
        ),
        encoding="utf-8",
    )
    print(json.dumps({"run": str(out_dir), "summary": summary, "comparisons": comparisons}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
