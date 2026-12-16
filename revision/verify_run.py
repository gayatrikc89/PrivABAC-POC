#!/usr/bin/env python3
"""Independent verifier for a harness run.

Checks raw samples, manifest cleanliness, script/fixture hashes, and recomputes
every phase/metric statistic from the raw JSONL. This is intentionally separate
from `run_bench.sh`; a builder must not stamp its own verification.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from pathlib import Path
from typing import Any


def _find_repo(start: Path) -> Path:
    for path in [start, *start.parents]:
        if (path / ".git").exists():
            return path
    return start


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _close(a: Any, b: Any, tol: float = 1e-6) -> bool:
    if a is None or b is None:
        return a is b
    try:
        return math.isclose(float(a), float(b), rel_tol=tol, abs_tol=tol)
    except (TypeError, ValueError):
        return a == b


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("run")
    ap.add_argument("--out", default=None)
    ap.add_argument("--allow-dirty", action="store_true")
    args = ap.parse_args()
    run = Path(args.run).resolve()
    manifest = json.loads((run / "manifest.json").read_text())
    summary = json.loads((run / "summary.json").read_text())
    repo = _find_repo(Path(__file__).resolve().parent)
    sys.path.insert(0, str(repo / "privabac_poc"))
    from privabac_poc.bench_harness.stats import summary as summarize  # noqa: PLC0415

    checks: list[dict[str, Any]] = []
    ok = True

    def check(name: str, passed: bool, **detail: Any) -> None:
        nonlocal ok
        checks.append({"check": name, "ok": bool(passed), **detail})
        ok &= bool(passed)

    dirty = bool(manifest.get("git", {}).get("dirty"))
    check("git_clean", args.allow_dirty or not dirty, dirty=dirty)

    artifact_hashes = manifest.get("artifact_hashes", {})
    check("artifact_hashes_present", bool(artifact_hashes), count=len(artifact_hashes))
    # Files changed after the reported run must be declared in revision/post_run_amendments.json
    # with the hash recorded in the manifest, the hash of the amended file, and a reason.
    # An undeclared change, or a declared file whose bytes match neither hash, still fails.
    amendments: dict[str, Any] = {}
    amend_path = Path(__file__).resolve().parent / "post_run_amendments.json"
    if amend_path.is_file():
        amendments = json.loads(amend_path.read_text(encoding="utf-8")).get("files", {})

    for rel, expected in sorted(artifact_hashes.items()):
        path = repo / rel
        if not path.is_file():
            check(f"artifact:{rel}", False, error="missing")
            continue
        actual = _sha256(path)
        note = amendments.get(rel)
        if actual == expected:
            check(f"artifact:{rel}", True)
        elif note and note.get("recorded_sha256") == expected and note.get("amended_sha256") == actual:
            check(f"artifact:{rel}", True, amended_after_run=True, reason=note.get("reason"))
        else:
            check(f"artifact:{rel}", False, error="hash differs from the run manifest and is not a declared amendment")

    for design in manifest["designs"]:
        raw_path = run / "raw" / f"{design}.jsonl"
        if not raw_path.is_file():
            check(f"{design}:raw_exists", False)
            continue
        rows = _read_jsonl(raw_path)
        check(f"{design}:sample_count", len(rows) == manifest["iterations"], value=len(rows))
        failed = [r for r in rows if not r.get("ok")]
        check(f"{design}:all_ok", not failed, failed=len(failed))
        doc = summary.get(design, {})
        check(f"{design}:summary_n", doc.get("n") == len(rows), value=doc.get("n"))

        for family in ("phases", "metrics"):
            for name, expected in doc.get(family, {}).items():
                values = [
                    float(r[family][name])
                    for r in rows
                    if name in r.get(family, {}) and isinstance(r[family][name], (int, float))
                ]
                if not values:
                    continue
                actual = summarize(values)
                for stat in ("mean", "sd", "median", "p95", "p99", "min", "max"):
                    check(
                        f"{design}:{family}:{name}:{stat}",
                        _close(expected.get(stat), actual.get(stat)),
                        expected=expected.get(stat),
                        actual=actual.get(stat),
                    )
                if any(not math.isfinite(v) for v in values):
                    check(f"{design}:{family}:{name}:finite", False)

    comparisons_path = run / "comparisons.json"
    if comparisons_path.is_file():
        comparisons = json.loads(comparisons_path.read_text())
        check("comparisons_is_object", isinstance(comparisons, dict))
        for key, item in comparisons.items():
            check(
                f"comparison:{key}:finite",
                all(
                    isinstance(item.get(k), (int, float)) and math.isfinite(float(item[k]))
                    for k in ("mean_difference", "ci_low", "ci_high")
                ),
            )
            # The reported difference must be the difference of the reported
            # means, and the interval must contain it.
            if isinstance(item.get("mean_a"), (int, float)) and isinstance(
                item.get("mean_b"), (int, float)
            ):
                diff = float(item["mean_a"]) - float(item["mean_b"])
                check(
                    f"comparison:{key}:difference_matches_means",
                    _close(diff, item.get("mean_difference")),
                    expected=item.get("mean_difference"),
                    actual=diff,
                )
            low, high = item.get("ci_low"), item.get("ci_high")
            if isinstance(low, (int, float)) and isinstance(high, (int, float)):
                check(
                    f"comparison:{key}:ci_ordered",
                    float(low) <= float(item.get("mean_difference", low)) <= float(high),
                    low=low,
                    high=high,
                )
            for side in ("a", "b"):
                design = item.get(side)
                if design in manifest["designs"]:
                    check(
                        f"comparison:{key}:{side}_n",
                        item.get(f"n_{side}") == summary.get(design, {}).get("n"),
                        value=item.get(f"n_{side}"),
                    )

    result = {
        "schema": "privabac.bench.verification.v2",
        "run": str(run),
        "run_id": manifest.get("run_id"),
        "git_commit": manifest.get("git", {}).get("commit"),
        "git_dirty": dirty,
        "amended_after_run": sorted(c["check"].removeprefix("artifact:") for c in checks if c.get("amended_after_run")),
        "status": "passed" if ok else "failed",
        "checks": checks,
    }
    out = Path(args.out) if args.out else run / "verification.json"
    out.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"status": result["status"], "checks": len(checks), "failed": sum(1 for c in checks if not c["ok"]), "amended_after_run": len(result["amended_after_run"])}, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
