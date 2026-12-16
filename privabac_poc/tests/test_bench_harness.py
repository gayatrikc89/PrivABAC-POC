from __future__ import annotations

import json
from pathlib import Path

from privabac_poc.bench_harness.runner import main
from privabac_poc.bench_harness.stats import paired_compare, percentile, summary

HARNESS = Path(__file__).resolve().parents[1] / "privabac_poc" / "bench_harness"
WORKLOAD = HARNESS / "configs" / "workloads" / "aa_income.json"
CONFIG = HARNESS / "configs" / "designs.json"


def test_summary_and_percentile():
    values = [1.0, 2.0, 3.0, 4.0, 5.0]
    s = summary(values)
    assert s["n"] == 5
    assert s["mean"] == 3.0
    assert s["median"] == 3.0
    assert s["min"] == 1.0
    assert s["max"] == 5.0
    assert s["ci_low"] <= s["mean"] <= s["ci_high"]
    assert percentile(values, 0.5) == 3.0


def test_paired_compare_is_paired():
    a = [10.0, 12.0, 11.0, 13.0, 14.0]
    b = [9.0, 11.0, 10.0, 12.0, 13.0]
    out = paired_compare(a, b)
    assert out["n"] == 5
    assert out["mean_difference"] == 1.0
    assert out["median_difference"] == 1.0


def test_harness_smoke(tmp_path):
    out = tmp_path / "run"
    rc = main(
        [
            "--config",
            str(CONFIG),
            "--workload",
            str(WORKLOAD),
            "--design",
            "managed_abac",
            "--design",
            "consent_log",
            "--design",
            "fixture_commit_only",
            "--iterations",
            "2",
            "--warmup",
            "1",
            "--out",
            str(out),
        ]
    )
    assert rc == 0
    for name in ("manifest.json", "environment.json", "summary.json", "summary.csv", "comparisons.json", "README.md"):
        assert (out / name).is_file(), name
    summary_doc = json.loads((out / "summary.json").read_text())
    assert summary_doc["managed_abac"]["n"] == 2
    assert summary_doc["consent_log"]["n"] == 2
    assert summary_doc["fixture_commit_only"]["n"] == 2
    assert (out / "raw" / "managed_abac.jsonl").read_text().strip()


def test_control_honours_workload_selected_fields(tmp_path):
    out = tmp_path / "control"
    rc = main(
        [
            "--config",
            str(CONFIG),
            "--workload",
            str(WORKLOAD),
            "--design",
            "privabac_control",
            "--iterations",
            "1",
            "--warmup",
            "0",
            "--out",
            str(out),
        ]
    )
    assert rc == 0
    raw = json.loads((out / "raw" / "privabac_control.jsonl").read_text().splitlines()[0])
    assert raw["metrics"]["released_field_count"] == 1
