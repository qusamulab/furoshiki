"""Shared test helpers."""

from __future__ import annotations

from pathlib import Path

from furoshiki.analyzer import build_report
from furoshiki.formats.pe import PE, PEInfo
from furoshiki.report import Report

FIXTURES = Path(__file__).parent / "fixtures"
PE_FIXTURES = FIXTURES / "pe"
ELF_FIXTURES = FIXTURES / "elf"
APK_FIXTURES = FIXTURES / "apk"


def evaluate_pe(info: PEInfo) -> Report:
    """Score a hand-built PEInfo without going through the parser."""
    return build_report(PE.evaluate(info), "pe")


def ids(report: Report) -> set[str]:
    return {f.rule_id for f in report.findings}
