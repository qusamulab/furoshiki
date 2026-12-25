"""Format-independent result types shared by every analyzer."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

SUSPICIOUS = 30
PACKED = 60
VERDICTS = ("packed", "suspicious", "clean")  # most severe first
STATUSES = (*VERDICTS, "error")  # every value Report.verdict can hold


@dataclass
class Finding:
    rule_id: str
    title: str
    score: int
    detail: str
    packer: str | None = None  # set when the rule identifies a specific packer


@dataclass
class Region:
    """A PE section or ELF LOAD segment, normalized for reporting."""

    name: str
    address: int
    virtual_size: int
    raw_size: int
    perms: str  # e.g. "R-X"
    entropy: float


@dataclass
class Report:
    path: str
    format: str  # "pe" | "elf" | "apk" | "macho" | "ipa"
    sha256: str
    score: int
    verdict: str
    packers: list[str]
    findings: list[Finding]
    regions: list[Region] = field(default_factory=list)
    details: dict = field(default_factory=dict)  # format-specific extras
    error: str | None = None

    @property
    def allowed(self) -> str | None:
        """Reason from the allow list. The score and findings stay visible."""
        return self.details.get("allowed")

    @property
    def bundlers(self) -> list[str]:
        """Installer or application bundler. Informational, never scored."""
        return self.details.get("bundler", [])

    def to_dict(self) -> dict:
        d = asdict(self)
        for r in d["regions"]:
            r["entropy"] = round(r["entropy"], 3)
        return d


def score(findings: list[Finding]) -> int:
    return min(100, sum(f.score for f in findings))


def packer_names(findings: list[Finding]) -> list[str]:
    return sorted({f.packer for f in findings if f.packer})


def verdict_for(score: int, suspicious: int = SUSPICIOUS, packed: int = PACKED) -> str:
    if score >= packed:
        return "packed"
    if score >= suspicious:
        return "suspicious"
    return "clean"


def perms(readable: bool, writable: bool, executable: bool) -> str:
    return ("R" if readable else "-") + ("W" if writable else "-") + ("X" if executable else "-")
