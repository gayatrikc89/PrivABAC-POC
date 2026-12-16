from __future__ import annotations

import json, statistics, time
from pathlib import Path

from .circuits import CircuitResult

# The main circuit tests are intentionally pytest-based. This script records a
# simple relation-check overhead baseline by importing and calling pytest tests.


def summarize(samples):
    return {
        "count": len(samples),
        "mean_ms": statistics.mean(samples),
        "median_ms": statistics.median(samples),
        "p95_ms": sorted(samples)[int(0.95 * (len(samples)-1))],
        "min_ms": min(samples),
        "max_ms": max(samples),
    }
