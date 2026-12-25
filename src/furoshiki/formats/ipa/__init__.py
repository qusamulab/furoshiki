"""iOS application package (IPA) support. Rule IDs FR4xx, plus FR3xx for the main executable."""

from __future__ import annotations

from ..base import FormatResult
from .model import IpaInfo
from .parser import NotIPAError, is_ipa, parse
from .rules import IPA_RULES


class _IPA:
    name = "ipa"

    def matches(self, data: bytes) -> bool:
        return is_ipa(data)

    def evaluate(self, info: IpaInfo) -> FormatResult:
        slices = (info.main.slices if info.main else None) or []
        details = {
            "app": info.app.split("/")[1],
            "bundle_id": info.bundle_id,
            "executable": info.executable,
            "architectures": [s.architecture for s in slices],
            "entries": info.entries,
            "embedded_binaries": len(info.embedded),
            "app_store_encryption": info.fairplay and any(s.encrypted for s in slices),
        }
        if info.skipped:
            details["not_read"] = len(info.skipped)
        return FormatResult(
            sha256=info.sha256,
            findings=[f for rule in IPA_RULES for f in rule(info)],
            regions=[
                g.to_region(f"{s.architecture}:" if len(slices) > 1 else "")
                for s in slices
                for g in s.segments
            ],
            details=details,
        )

    def analyze(self, data: bytes) -> FormatResult:
        return self.evaluate(parse(data))


IPA = _IPA()

__all__ = ["IPA", "IpaInfo", "NotIPAError", "is_ipa", "parse"]
