"""Path-based comparison with a previous JSON Lines scan."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .report import STATUSES, Report


def _valid(row: object) -> bool:
    return (
        isinstance(row, dict)
        and isinstance(row.get("path"), str)
        and type(row.get("score")) is int
        and 0 <= row["score"] <= 100
        and row.get("verdict") in STATUSES
        and isinstance(row.get("sha256"), str)
    )


State = tuple[int, str, str]  # score, verdict, sha256


def _state(report: Report) -> State:
    return report.score, report.verdict, report.sha256


def change_status(old: State | None, new: State) -> str:
    if old is None:
        return "new"
    if old[1] != "clean" and new[1] == "clean":
        return "resolved"
    return "unchanged" if old == new else "changed"


def compare_reports(old: dict[str, Report], new: dict[str, Report]) -> dict:
    """Compare two sets of reports by name. List every difference, worst first."""
    counts = Counter({key: 0 for key in ("new", "removed", "resolved", "changed", "unchanged")})
    changes = []
    for name in sorted(old.keys() | new.keys()):
        before, after = old.get(name), new.get(name)
        if after is None:
            status = "removed"
        elif before and (before.error or after.error):
            status = "unchanged" if before.error and after.error else "changed"
        else:
            status = change_status(_state(before) if before else None, _state(after))
        counts[status] += 1
        if status == "unchanged":
            continue
        rules = [{f.rule_id for f in r.findings} if r else set() for r in (before, after)]
        changes.append(
            {
                "path": name,
                "status": status,
                "delta": (after.score if after else 0) - (before.score if before else 0),
                "before": _brief(before),
                "after": _brief(after),
                "added_rules": sorted(rules[1] - rules[0]),
                "removed_rules": sorted(rules[0] - rules[1]),
            }
        )
    changes.sort(key=lambda change: -change["delta"])
    return {"counts": dict(counts), "changes": changes}


def _brief(report: Report | None) -> dict | None:
    if report is None:
        return None
    if report.error:
        return {"verdict": "error", "error": report.error}
    return {
        "score": report.score,
        "verdict": report.verdict,
        "packers": report.packers,
        "sha256": report.sha256,
    }


class Baseline:
    def __init__(self, path: Path):
        self.previous: dict[str, State] = {}  # by path
        self.counts: Counter[str] = Counter()
        with path.open(encoding="utf-8") as stream:
            for n, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                row = json.loads(line)
                if not _valid(row):
                    raise ValueError(f"{path}:{n}: expected a JSON Lines report")
                if row["verdict"] != "error":
                    self.previous[row["path"]] = (row["score"], row["verdict"], row["sha256"])

    def compare(self, report: Report) -> bool:
        """Record the change. Return True for a new path or a higher score."""
        old = self.previous.pop(report.path, None)
        if report.error:
            return False
        status = change_status(old, _state(report))
        self.counts[status] += 1
        report.details["change"] = {
            "status": status,
            "previous": old[0] if old else None,
            "delta": report.score - old[0] if old else None,
        }
        return old is None or report.score > old[0]
