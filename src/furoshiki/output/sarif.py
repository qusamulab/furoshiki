"""SARIF 2.1.0 output, e.g. for GitHub code scanning (`upload-sarif`)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import quote

from .. import __version__
from ..config import DEFAULT_POLICY, Policy
from ..report import Report

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/qusamulab/furoshiki"
LEVELS = {"packed": "error", "suspicious": "warning", "clean": "note"}


def _uri(path: str) -> str:
    p = Path(path)
    if p.is_absolute():
        return p.as_uri()
    # Keep "!" readable: it separates an archive from its member.
    return quote(os.fsencode(p.as_posix()), safe="/!")


def render(reports: list[Report], *, policy: Policy = DEFAULT_POLICY) -> str:
    catalog = policy.catalog
    rules: dict[str, dict] = {}
    positions: dict[str, int] = {}  # rule id -> index in the driver's rule list
    results = []
    for r in reports:
        if r.error:
            continue
        level = LEVELS[r.verdict]
        for f in r.findings:
            if f.rule_id not in rules:
                positions[f.rule_id] = len(rules)
                info = catalog.get(f.rule_id)
                rules[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title.title().replace(" ", "").replace("/", ""),
                    "shortDescription": {"text": f.title},
                    "helpUri": f"{INFO_URI}/blob/main/docs/rules.md",
                    # A finding can score less than its rule, so prefer the catalog.
                    "properties": {"points": info.points if info else f.score},
                }
            result = {
                "ruleId": f.rule_id,
                "ruleIndex": positions[f.rule_id],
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
            }
            if r.allowed:
                result["suppressions"] = [{"kind": "external", "justification": r.allowed}]
            results.append(result)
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
