#!/usr/bin/env python3
"""Run the retained verifier against an extracted archive with no Git checkout."""
from pathlib import Path
from revision import verify_run

if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    verify_run._find_repo = lambda _: root
    raise SystemExit(verify_run.main())
