from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any


def _row(name: str, stat: dict[str, Any]) -> dict[str, Any]:
    return {
        "design": name,
        "n": stat.get("n", 0),
        "mean": stat.get("mean"),
        "sd": stat.get("sd"),
        "ci_low": stat.get("ci_low"),
        "ci_high": stat.get("ci_high"),
        "median": stat.get("median"),
        "p95": stat.get("p95"),
        "p99": stat.get("p99"),
    }


def _fmt(value: Any, digits: int = 3) -> str:
    if value is None:
        return "--"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def markdown_table(rows: list[dict[str, Any]], phase: str) -> str:
    lines = [
        f"| Design | n | {phase} mean | SD | 95% CI | median | p95 | p99 |",
        "|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        ci = f"[{_fmt(row['ci_low'])}, {_fmt(row['ci_high'])}]"
        lines.append(
            f"| `{row['design']}` | {row['n']} | {_fmt(row['mean'])} | {_fmt(row['sd'])} | "
            f"{ci} | {_fmt(row['median'])} | {_fmt(row['p95'])} | {_fmt(row['p99'])} |"
        )
    return "\n".join(lines) + "\n"


def latex_table(rows: list[dict[str, Any]], phase: str, caption: str, label: str) -> str:
    lines = [
        "\\begin{table}[t]",
        "\\centering",
        "\\small",
        f"\\caption{{{caption}}}",
        f"\\label{{{label}}}",
        "\\begin{tabular}{@{}lrrrrrrr@{}}",
        "\\toprule",
        f"Design & $n$ & {phase} mean & SD & 95\\% CI & median & p95 & p99 \\\\",
        "\\midrule",
    ]
    for row in rows:
        ci = f"[{_fmt(row['ci_low'])}, {_fmt(row['ci_high'])}]"
        lines.append(
            f"\\texttt{{{row['design']}}} & {row['n']} & {_fmt(row['mean'])} & {_fmt(row['sd'])} & "
            f"{ci} & {_fmt(row['median'])} & {_fmt(row['p95'])} & {_fmt(row['p99'])} \\\\"
        )
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Render a benchmark summary as Markdown or LaTeX")
    ap.add_argument("summary", help="summary.json from a harness run")
    ap.add_argument("--family", choices=["phases", "metrics"], default="phases")
    ap.add_argument("--name", default="total")
    ap.add_argument("--format", choices=["md", "latex"], default="md")
    ap.add_argument("--caption", default="Benchmark summary.")
    ap.add_argument("--label", default="tab:bench")
    ap.add_argument("--out", default=None)
    ap.add_argument("--run", default=None, help="run directory; enforces verification.json and clean git")
    ap.add_argument("--allow-unverified", action="store_true")
    ap.add_argument("--exclude", action="append", default=[], help="design to omit; repeatable")
    args = ap.parse_args()
    stamp = ""
    run_dir = Path(args.run) if args.run else Path(args.summary).resolve().parent
    if run_dir and (run_dir / "verification.json").exists():
        run = run_dir
        verification = json.loads((run / "verification.json").read_text())
        manifest = json.loads((run / "manifest.json").read_text())
        if verification.get("status") != "passed" and not args.allow_unverified:
            raise SystemExit(f"run verification is {verification.get('status')!r}; refusing to render")
        if manifest.get("git", {}).get("dirty") and not args.allow_unverified:
            raise SystemExit("run was produced from a dirty git tree; refusing to render")
        stamp = f"% run_id: {manifest.get('run_id')} commit: {manifest.get('git', {}).get('commit')}\n"
    elif args.run:
        raise SystemExit(f"no verification.json in {run_dir}")
    doc = json.loads(Path(args.summary).read_text())
    rows = []
    for design, summary in sorted(doc.items()):
        if design in args.exclude:
            continue
        stat = summary.get(args.family, {}).get(args.name)
        if stat:
            rows.append(_row(design, stat))
    if args.format == "latex":
        text = stamp + latex_table(rows, args.name, args.caption, args.label)
    else:
        text = markdown_table(rows, args.name)
        if stamp:
            text = stamp.replace("%", "<!--").replace("\n", " -->\n") + text
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
