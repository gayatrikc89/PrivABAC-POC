#!/usr/bin/env python3
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from privabac_poc.snark_profile import build_python_relation


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Add the independent SHA-256 relation profile to Rust fixtures"
    )
    parser.add_argument("--fixtures", default="fixtures/snark")
    args = parser.parse_args()

    fixture_dir = Path(args.fixtures)
    paths = sorted(fixture_dir.glob("*.json"))
    if not paths:
        raise SystemExit(f"no fixture JSON files found under {fixture_dir}")
    for path in paths:
        document = json.loads(path.read_text(encoding="utf-8"))
        document["python_relation"] = build_python_relation(
            document["case"], document["semantic"]["relation"]
        )
        path.write_text(
            json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    print(json.dumps({"augmented": [str(path) for path in paths]}, indent=2))


if __name__ == "__main__":
    main()
