"""Path-based comparison with a previous JSON Lines scan."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .report import Report


class Baseline:
    def __init__(self, path: Path):
        self.previous = {}
        self.counts: Counter[str] = Counter()
        with path.open(encoding="utf-8") as stream:
            for n, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                row = json.loads(line)
                if (
                    not isinstance(row, dict)
                    or not isinstance(row.get("path"), str)
                    or type(row.get("score")) is not int
                    or not 0 <= row["score"] <= 100
                    or row.get("verdict") not in ("clean", "suspicious", "packed", "error")
                    or not isinstance(row.get("sha256"), str)
                ):
                    raise ValueError(f"{path}:{n}: expected a JSON Lines report")
                if row["verdict"] != "error":
                    self.previous[row["path"]] = (row["score"], row["verdict"], row["sha256"])

    def compare(self, report: Report) -> None:
        old = self.previous.pop(report.path, None)
        if report.error:
            return
        if old is None:
            status = "new"
        elif old[1] != "clean" and report.verdict == "clean":
            status = "resolved"
        elif old != (report.score, report.verdict, report.sha256):
            status = "changed"
        else:
            status = "unchanged"
        self.counts[status] += 1
        report.details["change"] = {
            "status": status,
            "previous": old[0] if old else None,
            "delta": report.score - old[0] if old else None,
        }
