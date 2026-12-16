#!/usr/bin/env python3
from __future__ import annotations
import json
import sys
from pathlib import Path

if len(sys.argv) != 2:
    print("usage: mock_tlsnotary_verify.py presentation.json", file=sys.stderr)
    raise SystemExit(2)
path = Path(sys.argv[1])
try:
    data = json.loads(path.read_text())
except Exception as exc:
    print(f"invalid json: {exc}", file=sys.stderr)
    raise SystemExit(1)
required = ["server_name", "request_url", "mode", "notary_fingerprint", "results"]
missing = [k for k in required if k not in data]
if missing:
    print(f"missing fields: {missing}", file=sys.stderr)
    raise SystemExit(1)
if not data["results"]:
    print("empty results", file=sys.stderr)
    raise SystemExit(1)
print(json.dumps({"verified": True, "server_name": data["server_name"], "mode": data["mode"]}))
