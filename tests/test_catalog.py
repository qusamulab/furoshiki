"""The rule catalog (used by the MCP server) must match the rule code and docs."""

from __future__ import annotations

import re
from pathlib import Path

from furoshiki.catalog import RULES

ROOT = Path(__file__).resolve().parent.parent
FORMATS = {"0": "pe", "1": "elf", "2": "apk", "3": "macho", "4": "ipa"}


def ids_in_code() -> set[str]:
    src = ROOT / "src" / "furoshiki" / "formats"
    return {m for p in src.rglob("rules.py") for m in re.findall(r'"(FR\d{3})"', p.read_text())}


def test_catalog_matches_rule_code():
    assert set(RULES) == ids_in_code()


def test_catalog_matches_documented_points():
    docs = (ROOT / "docs" / "rules.md").read_text(encoding="utf-8")
    table = {rid: int(pts) for rid, pts in re.findall(r"^\| (FR\d{3}) \| .+? \| (\d+) \|$",
                                                       docs, re.M)}
    assert table == {rid: r.points for rid, r in RULES.items()}


def test_catalog_format_follows_id():
    for rid, r in RULES.items():
        assert r.format == FORMATS[rid[2]], rid
