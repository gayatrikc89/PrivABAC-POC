from __future__ import annotations

import math
import random
import statistics
from typing import Any, Iterable, Sequence

try:  # SciPy is optional; the harness must still run without it.
    from scipy import stats as _scipy_stats  # type: ignore
except Exception:  # pragma: no cover - exercised only when SciPy is absent
    _scipy_stats = None


def percentile(values: Sequence[float], p: float) -> float:
    """Linear-interpolated percentile, same convention as numpy's default."""
    if not values:
        raise ValueError("percentile of empty sequence")
    xs = sorted(values)
    if len(xs) == 1:
        return float(xs[0])
    k = (len(xs) - 1) * p
    lo = int(math.floor(k))
    hi = min(lo + 1, len(xs) - 1)
    frac = k - lo
    return float(xs[lo] * (1.0 - frac) + xs[hi] * frac)


def _t_critical(df: int, confidence: float = 0.95) -> float:
    if df <= 0:
        return float("nan")
    if _scipy_stats is not None:
        return float(_scipy_stats.t.ppf(0.5 + confidence / 2.0, df))
    # Small table for the common benchmark sizes; normal approximation beyond.
    table = {
        1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571,
        6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262, 10: 2.228,
        11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131,
        16: 2.120, 17: 2.110, 18: 2.101, 19: 2.093, 20: 2.086,
        21: 2.080, 22: 2.074, 23: 2.069, 24: 2.064, 25: 2.060,
        26: 2.056, 27: 2.052, 28: 2.048, 29: 2.045, 30: 2.042,
    }
    if df in table:
        return table[df]
    return 1.959963984540054


def summary(values: Iterable[float], *, confidence: float = 0.95) -> dict[str, Any]:
    xs = [float(v) for v in values]
    n = len(xs)
    if n == 0:
        return {"n": 0}
    mean = statistics.fmean(xs)
    sd = statistics.stdev(xs) if n > 1 else 0.0
    sem = sd / math.sqrt(n) if n > 1 else 0.0
    half = _t_critical(n - 1, confidence) * sem if n > 1 else 0.0
    boot_low = boot_high = None
    if n > 1:
        boot_low, boot_high = bootstrap_ci(xs, confidence=confidence, resamples=2000)
    return {
        "n": n,
        "mean": mean,
        "sd": sd,
        "sem": sem,
        "ci_low": mean - half,
        "ci_high": mean + half,
        "bootstrap_ci_low": boot_low,
        "bootstrap_ci_high": boot_high,
        "ci_method": "t" if (_scipy_stats is not None or n <= 30) else "normal",
        "median": statistics.median(xs),
        "p95": percentile(xs, 0.95),
        "p99": percentile(xs, 0.99),
        "min": min(xs),
        "max": max(xs),
    }


def bootstrap_ci(
    values: Sequence[float],
    *,
    confidence: float = 0.95,
    resamples: int = 10_000,
    seed: int = 20261130,
) -> tuple[float, float]:
    if not values:
        raise ValueError("bootstrap of empty sequence")
    rng = random.Random(seed)
    n = len(values)
    means = []
    for _ in range(resamples):
        means.append(sum(values[rng.randrange(n)] for _ in range(n)) / n)
    lo = percentile(means, (1.0 - confidence) / 2.0)
    hi = percentile(means, 1.0 - (1.0 - confidence) / 2.0)
    return lo, hi


def paired_compare(
    a: Sequence[float],
    b: Sequence[float],
    *,
    label_a: str = "a",
    label_b: str = "b",
    confidence: float = 0.95,
    bootstrap_seed: int = 20261130,
) -> dict[str, Any]:
    """Compare paired samples. Positive difference means a is slower than b."""
    if len(a) != len(b):
        raise ValueError(f"paired samples differ in length: {len(a)} vs {len(b)}")
    if not a:
        return {"n": 0}
    diffs = [float(x) - float(y) for x, y in zip(a, b)]
    s = summary(diffs, confidence=confidence)
    lo, hi = bootstrap_ci(diffs, confidence=confidence, seed=bootstrap_seed)
    out: dict[str, Any] = {
        "a": label_a,
        "b": label_b,
        "n": len(diffs),
        "mean_difference": s["mean"],
        "sd_difference": s["sd"],
        "ci_low": s["ci_low"],
        "ci_high": s["ci_high"],
        "bootstrap_ci_low": lo,
        "bootstrap_ci_high": hi,
        "median_difference": s["median"],
    }
    if _scipy_stats is not None and len(diffs) >= 5:
        try:
            result = _scipy_stats.wilcoxon(a, b, zero_method="wilcox", alternative="two-sided")
            out["wilcoxon_statistic"] = float(result.statistic)
            out["wilcoxon_p"] = float(result.pvalue)
        except ValueError:
            out["wilcoxon_p"] = None
    else:
        out["wilcoxon_p"] = None
    return out


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def summarize_samples(samples: Sequence[Any]) -> dict[str, Any]:
    """Summarize a list of Sample objects, grouping phases and numeric metrics."""
    if not samples:
        return {"n": 0}
    phases: dict[str, list[float]] = {}
    metrics: dict[str, list[float]] = {}
    for sample in samples:
        for name, value in sample.phases_ms.items():
            phases.setdefault(name, []).append(float(value))
        for name, value in sample.metrics.items():
            if _is_number(value):
                metrics.setdefault(name, []).append(float(value))
    return {
        "n": len(samples),
        "ok": sum(1 for s in samples if s.ok),
        "phases": {name: summary(values) for name, values in sorted(phases.items())},
        "metrics": {name: summary(values) for name, values in sorted(metrics.items())},
        "notes": [n for n in samples[0].metrics.get("notes", [])] if isinstance(samples[0].metrics.get("notes"), list) else [],
    }



def unpaired_compare(
    a: Sequence[float],
    b: Sequence[float],
    *,
    label_a: str = "a",
    label_b: str = "b",
    confidence: float = 0.95,
    bootstrap_seed: int = 20261130,
) -> dict[str, Any]:
    """Compare independent samples. Positive difference means a is slower."""
    if not a or not b:
        return {"n_a": len(a), "n_b": len(b)}
    mean_a = statistics.fmean(a)
    mean_b = statistics.fmean(b)
    sd_a = statistics.stdev(a) if len(a) > 1 else 0.0
    sd_b = statistics.stdev(b) if len(b) > 1 else 0.0
    diff = mean_a - mean_b
    se = math.sqrt((sd_a ** 2) / len(a) + (sd_b ** 2) / len(b))
    df = 0.0
    if se > 0:
        df = ((sd_a ** 2 / len(a) + sd_b ** 2 / len(b)) ** 2) / (
            (sd_a ** 2 / len(a)) ** 2 / max(len(a) - 1, 1)
            + (sd_b ** 2 / len(b)) ** 2 / max(len(b) - 1, 1)
        )
    half = _t_critical(int(round(df)), confidence) * se if se > 0 else 0.0
    rng = random.Random(bootstrap_seed)
    boot = []
    for _ in range(5000):
        ra = [a[rng.randrange(len(a))] for _ in range(len(a))]
        rb = [b[rng.randrange(len(b))] for _ in range(len(b))]
        boot.append(statistics.fmean(ra) - statistics.fmean(rb))
    out: dict[str, Any] = {
        "a": label_a,
        "b": label_b,
        "n_a": len(a),
        "n_b": len(b),
        "mean_a": mean_a,
        "mean_b": mean_b,
        "mean_difference": diff,
        "welch_se": se,
        "welch_df": df,
        "ci_low": diff - half,
        "ci_high": diff + half,
        "bootstrap_ci_low": percentile(boot, (1 - confidence) / 2),
        "bootstrap_ci_high": percentile(boot, 1 - (1 - confidence) / 2),
    }
    if _scipy_stats is not None and len(a) > 1 and len(b) > 1:
        try:
            out["welch_p"] = float(_scipy_stats.ttest_ind(a, b, equal_var=False).pvalue)
        except Exception:
            out["welch_p"] = None
        try:
            out["mannwhitney_p"] = float(_scipy_stats.mannwhitneyu(a, b, alternative="two-sided").pvalue)
        except Exception:
            out["mannwhitney_p"] = None
    else:
        out["welch_p"] = None
        out["mannwhitney_p"] = None
    return out

def holm_bonferroni(pvalues: dict[str, float]) -> dict[str, float]:
    """Holm-Bonferroni adjusted p-values; preserves keys."""
    items = [(k, v) for k, v in pvalues.items() if v is not None]
    items.sort(key=lambda kv: kv[1])
    m = len(items)
    adjusted: dict[str, float] = {}
    running = 0.0
    for rank, (key, p) in enumerate(items):
        value = min(1.0, (m - rank) * p)
        running = max(running, value)
        adjusted[key] = running
    return adjusted


def summary_rows(summary_doc: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten a summary document into CSV-friendly rows."""
    rows: list[dict[str, Any]] = []
    for family in ("phases", "metrics"):
        for name, stat in summary_doc.get(family, {}).items():
            rows.append({"family": family, "name": name, **stat})
    return rows
