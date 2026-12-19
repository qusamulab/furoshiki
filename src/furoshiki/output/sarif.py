"""SARIF 2.1.0 output, e.g. for GitHub code scanning (`upload-sarif`)."""

from __future__ import annotations

import json
from pathlib import Path

from .. import __version__
from ..report import Report

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/qusamulab/furoshiki"
LEVELS = {"packed": "error", "suspicious": "warning", "clean": "note"}


def _uri(path: str) -> str:
    p = Path(path)
    return p.as_posix() if not p.is_absolute() else p.as_uri()


def render(reports: list[Report]) -> str:
    rules: dict[str, dict] = {}
    results = []
    for r in reports:
        if r.error:
            continue
        level = LEVELS[r.verdict]
        for f in r.findings:
            if f.rule_id not in rules:
                rules[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title.title().replace(" ", "").replace("/", ""),
                    "shortDescription": {"text": f.title},
                    "helpUri": f"{INFO_URI}#rules",
                    "properties": {"points": f.score},
                }
            results.append({
                "ruleId": f.rule_id,
                "ruleIndex": list(rules).index(f.rule_id),
                "level": level,
                "message": {"text": f"{f.title}: {f.detail} (+{f.score}; file score "
                                    f"{r.score}/100, {r.verdict})"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _uri(r.path)},
                    "region": {"startLine": 1},
                }}],
                # binaries have no lines to hash, so supply our own stable fingerprint
                "partialFingerprints": {"furoshiki/v1": f"{r.sha256}:{f.rule_id}"},
                "properties": {"format": r.format, "fileScore": r.score,
                               "verdict": r.verdict, "packers": r.packers,
                               "sha256": r.sha256},
            })
    doc = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "furoshiki", "version": __version__,
                                "informationUri": INFO_URI, "rules": list(rules.values())}},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
