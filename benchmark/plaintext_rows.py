"""Print the LaTeX rows of the plaintext-evaluation table from plaintext.json.

Usage: python3 benchmark/plaintext_rows.py benchmark/rerun/plaintext.json
Each row is the mean microseconds per decision over the block averages, with
a 95% Student-t confidence interval (same convention as the other tables).
"""
import json
import math
import statistics
import sys

from scipy import stats

data = json.load(open(sys.argv[1]))
print("% runtime:", data["runtime"], data["platform"], data["architecture"], data["cpu"])
print("\\newcommand{\\PlaintextRows}{%")
for engine, samples in data["samples"].items():
    values = [s["ns_per_decision"] / 1000 for s in samples]
    n = len(values)
    mean = statistics.mean(values)
    half = stats.t.ppf(0.975, n - 1) * statistics.stdev(values) / math.sqrt(n)
    name = engine.split(" (")[0]
    digits = 3 if mean < 10 else 2
    print(f"{name} & {mean:.{digits}f} {{\\scriptsize [{mean - half:.{digits}f}, {mean + half:.{digits}f}]}} \\\\")
print("}")
