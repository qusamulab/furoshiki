"""Android APK support. Rule IDs FR2xx."""

from __future__ import annotations

from ..base import FormatResult
from .model import ApkInfo
from .parser import NotAPKError, is_apk, parse
from .rules import APK_RULES


class _APK:
    name = "apk"

    def matches(self, data: bytes) -> bool:
        return is_apk(data)

    def evaluate(self, info: ApkInfo) -> FormatResult:
        return FormatResult(
            sha256=info.sha256,
            findings=[f for rule in APK_RULES for f in rule(info)],
            details={
                "entries": len(info.entries),
                "dex_classes": {n: d.class_defs if d.valid else "invalid"
                                for n, d in sorted(info.dex.items())},
                "native_libs": len(info.native_libs),
                "assets": len(info.assets),
            },
        )

    def analyze(self, data: bytes) -> FormatResult:
        return self.evaluate(parse(data))


APK = _APK()

__all__ = ["APK", "ApkInfo", "NotAPKError", "is_apk", "parse"]
