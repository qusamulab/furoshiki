"""Opt-in, content-addressed JSON cache. Only use a private, trusted cache directory."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from dataclasses import asdict
from pathlib import Path

from .config import Policy
from .report import Finding, Region, Report

SCHEMA = 1


def location(directory: Path, digest: str, policy: Policy) -> Path:
    from . import __version__

    namespace = hashlib.sha256(f"{SCHEMA}:{__version__}:{policy!r}".encode()).hexdigest()
    return directory / namespace / f"{digest}.json"


def load(file: Path, path: str) -> Report | None:
    try:
        if file.stat().st_size > 16 * 1024 * 1024:
            return None
        d = json.loads(file.read_bytes())
        if d["sha256"] != file.stem or d["verdict"] not in ("clean", "packed", "suspicious"):
            return None
        d["findings"] = [Finding(**item) for item in d["findings"]]
        d["regions"] = [Region(**item) for item in d["regions"]]
        return Report(path=path, **d)
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None


def save(file: Path, report: Report) -> None:
    file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = asdict(report)
    del payload["path"]
    with tempfile.NamedTemporaryFile(dir=file.parent, delete=False) as tmp:
        try:
            tmp.write(json.dumps(payload).encode())
            tmp.close()
            os.replace(tmp.name, file)
        finally:
            Path(tmp.name).unlink(missing_ok=True)
