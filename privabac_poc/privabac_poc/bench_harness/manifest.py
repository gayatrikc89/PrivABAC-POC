from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


def _run(args: list[str], cwd: Path | None = None) -> str | None:
    try:
        return subprocess.check_output(args, cwd=cwd, stderr=subprocess.DEVNULL, text=True).strip()
    except Exception:
        return None


def git_info(root: Path) -> dict[str, Any]:
    commit = _run(["git", "rev-parse", "HEAD"], root)
    branch = _run(["git", "rev-parse", "--abbrev-ref", "HEAD"], root)
    status = _run(["git", "status", "--porcelain"], root)
    return {
        "commit": commit,
        "short_commit": commit[:12] if commit else None,
        "branch": branch,
        "dirty": bool(status),
        "status_porcelain": status.splitlines() if status else [],
    }


def environment_info() -> dict[str, Any]:
    info: dict[str, Any] = {
        "platform": platform.platform(),
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "python": sys.version,
        "python_executable": sys.executable,
        "cpu_count": os.cpu_count(),
        "cwd": os.getcwd().replace(str(Path.home()), "$HOME"),
    }
    total_memory = None
    try:
        import psutil  # type: ignore

        total_memory = psutil.virtual_memory().total
        info["load_average"] = list(psutil.getloadavg())
        info["cpu_percent_at_start"] = psutil.cpu_percent(interval=0.2)
        info["available_memory_bytes_at_start"] = psutil.virtual_memory().available
    except Exception:
        if platform.system() == "Darwin":
            raw = _run(["sysctl", "-n", "hw.memsize"])
            total_memory = int(raw) if raw and raw.isdigit() else None
        elif platform.system() == "Linux":
            try:
                for line in Path("/proc/meminfo").read_text().splitlines():
                    if line.startswith("MemTotal:"):
                        total_memory = int(line.split()[1]) * 1024
                        break
            except Exception:
                pass
    info["total_memory_bytes"] = total_memory
    packages = {}
    try:
        from importlib import metadata

        for name in ("cryptography", "scipy", "psutil", "pytest"):
            try:
                packages[name] = metadata.version(name)
            except metadata.PackageNotFoundError:
                packages[name] = None
    except Exception:
        pass
    info["python_packages"] = packages
    info["pip_freeze"] = _run([sys.executable, "-m", "pip", "freeze"]) or ""
    for tool in ("rustc", "cargo", "node", "npm", "circom", "snarkjs", "solc", "docker"):
        path = shutil.which(tool)
        info[f"{tool}_path"] = path
        info[f"{tool}_version"] = _run([tool, "--version"]) if path else None
    return info


def hash_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hash_files(paths: Iterable[Path], root: Path) -> dict[str, str]:
    out = {}
    for path in sorted(paths):
        if not path.is_file():
            continue
        try:
            rel = path.relative_to(root)
        except ValueError:
            continue
        out[str(rel)] = hash_file(path)
    return out


def utc_run_id() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _sanitize(value: Any, home: str) -> Any:
    """Replace the absolute home directory in strings so a manifest is portable."""
    if isinstance(value, str):
        return value.replace(home, "$HOME")
    if isinstance(value, list):
        return [_sanitize(v, home) for v in value]
    if isinstance(value, dict):
        return {k: _sanitize(v, home) for k, v in value.items()}
    return value


def manifest(
    *,
    root: Path,
    run_id: str,
    config: dict[str, Any],
    workload: dict[str, Any],
    designs: list[str],
    iterations: int,
    warmup: int,
    seed: int,
    adapter_metadata: dict[str, Any],
    command: list[str],
    artifact_paths: Iterable[Path] | None = None,
) -> dict[str, Any]:
    doc = {
        "schema": "privabac.bench.manifest.v1",
        "run_id": run_id,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "command": command,
        "git": git_info(root),
        "environment": environment_info(),
        "config": config,
        "workload": workload,
        "designs": designs,
        "iterations": iterations,
        "warmup": warmup,
        "seed": seed,
        "adapter_metadata": adapter_metadata,
        "artifact_hashes": hash_files(artifact_paths or [], root),
    }
    return _sanitize(doc, str(Path.home()))
