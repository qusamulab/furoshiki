"""Explicit, immutable settings. Never discover configuration in a sample directory."""

from __future__ import annotations

import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass, replace
from pathlib import Path

import yaml

from .catalog import RULES, RuleInfo
from .formats import FORMAT_NAMES
from .report import PACKED, SUSPICIOUS, Finding

if sys.version_info < (3, 11):
    import tomli as tomllib
else:
    import tomllib

LANGUAGES = ("en", "ja")
STREAMING_FORMATS = ("text", "json")
DOCUMENT_FORMATS = ("html", "sarif", "yara")
OUTPUT_FORMATS = STREAMING_FORMATS + DOCUMENT_FORMATS
MAX_JOBS = 32

# Accepted TOML sections and the exact type of each setting.
SCHEMA: dict[str, dict[str, type]] = {
    "scan": {
        "recursive": bool,
        "jobs": int,
        "exclude": list,
        "archives": bool,
        "cache": bool,
        "entropy_map": bool,
        "rules": str,
    },
    "output": {"format": str, "lang": str},
    "scoring": {"suspicious": int, "packed": int, "disable": list},
}


@dataclass(frozen=True)
class CustomRule:
    info: RuleInfo
    pattern: bytes

    def match(self, data: bytes, fmt: str) -> Finding | None:
        r = self.info
        if r.format == fmt:
            offset = data.find(self.pattern)
            if offset >= 0:
                return Finding(r.id, r.check, r.points, f"offset 0x{offset:x}")
        return None


def _parse_rule(position: int, row: object, taken: set[str]) -> CustomRule:
    required = {"id", "format", "points", "title"}
    if not isinstance(row, dict) or set(row) not in (required | {"text"}, required | {"hex"}):
        raise ValueError(f"rule {position}: expected id, format, points, title and text or hex")
    rid, fmt, points, title = (row[k] for k in ("id", "format", "points", "title"))
    value = row.get("text", row.get("hex"))
    if (
        not isinstance(rid, str)
        or not re.fullmatch("[A-Z][A-Z0-9_-]{1,39}", rid)
        or rid in taken
        or fmt not in FORMAT_NAMES
        or type(points) is not int
        or not 1 <= points <= 100
        or not isinstance(title, str)
        or not title.isprintable()
        or not 1 <= len(title) <= 200
        or not isinstance(value, str)
    ):
        raise ValueError(f"invalid or duplicate rule at position {position}")
    pattern = value.encode() if "text" in row else bytes.fromhex(value)
    if not 1 <= len(pattern) <= 4096:
        raise ValueError(f"{rid}: expected 1 to 4096 pattern bytes")
    return CustomRule(RuleInfo(rid, fmt, points, title), pattern)


def load_rules(path: Path) -> tuple[CustomRule, ...]:
    if path.stat().st_size > 1024 * 1024:
        raise ValueError("rule file exceeds 1 MiB")
    try:
        rows = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, RecursionError) as exc:
        raise ValueError(f"invalid YAML in {path}") from exc
    if not isinstance(rows, list) or not 1 <= len(rows) <= 128:
        raise ValueError("expected a YAML list of 1 to 128 rules")
    taken = set(RULES)
    rules = []
    for i, row in enumerate(rows, 1):
        rule = _parse_rule(i, row, taken)
        taken.add(rule.info.id)
        rules.append(rule)
    return tuple(rules)


@dataclass(frozen=True)
class Allowed:
    """A reviewed file, identified by content so that a changed file is reported again."""

    sha256: str
    reason: str


@dataclass(frozen=True)
class Policy:
    suspicious: int = SUSPICIOUS
    packed: int = PACKED
    rules: tuple[CustomRule, ...] = ()
    entropy_map: bool = False
    disable: tuple[str, ...] = ()
    allow: tuple[Allowed, ...] = ()

    def __post_init__(self):
        if (
            type(self.suspicious) is not int
            or type(self.packed) is not int
            or not 1 <= self.suspicious < self.packed <= 100
        ):
            raise ValueError("require 1 <= suspicious < packed <= 100")

    @property
    def catalog(self) -> dict[str, RuleInfo]:
        """Every known rule, including disabled ones."""
        return RULES | {rule.info.id: rule.info for rule in self.rules}

    def allowed_reason(self, sha256: str) -> str | None:
        return next((entry.reason for entry in self.allow if entry.sha256 == sha256), None)


DEFAULT_POLICY = Policy()


@dataclass(frozen=True)
class Settings:
    policy: Policy = DEFAULT_POLICY
    recursive: bool = False
    jobs: int = 1
    exclude: tuple[str, ...] = ()
    archives: bool = False
    cache: bool = False
    format: str = "text"
    lang: str = "en"


def disabled_rules(ids: Iterable[object], policy: Policy) -> tuple[str, ...]:
    """Normalize rule IDs. Reject unknown ones so that a typo cannot go unnoticed."""
    known = policy.catalog
    disabled = set()
    for rid in ids:
        if not isinstance(rid, str) or rid.strip().upper() not in known:
            raise ValueError(f"cannot disable unknown rule {rid!r}")
        disabled.add(rid.strip().upper())
    return tuple(sorted(disabled))


def _parse_allow(rows: object) -> tuple[Allowed, ...]:
    if not isinstance(rows, list):
        raise ValueError("allow must be a list of [[allow]] tables")
    entries: dict[str, Allowed] = {}
    for i, row in enumerate(rows, 1):
        if not isinstance(row, dict) or set(row) != {"sha256", "reason"}:
            raise ValueError(f"allow entry {i}: expected sha256 and reason")
        digest, reason = row["sha256"], row["reason"]
        if not isinstance(digest, str) or not re.fullmatch("[0-9a-fA-F]{64}", digest):
            raise ValueError(f"allow entry {i}: sha256 must be 64 hexadecimal digits")
        if (
            not isinstance(reason, str)
            or not reason.strip()
            or not reason.isprintable()
            or len(reason) > 200
        ):
            raise ValueError(f"allow entry {i}: reason must be 1 to 200 printable characters")
        if digest.lower() in entries:
            raise ValueError(f"allow entry {i}: duplicate sha256")
        entries[digest.lower()] = Allowed(digest.lower(), reason.strip())
    return tuple(entries.values())


def _check_schema(doc: dict) -> None:
    for section, values in doc.items():
        if section not in SCHEMA or not isinstance(values, dict):
            raise ValueError(f"unknown section {section}")
        for name, value in values.items():
            if type(value) is not SCHEMA[section].get(name):
                raise ValueError(f"unknown setting or wrong type: {section}.{name}")


def load_config(path: Path | None) -> Settings:
    if not path:
        return Settings()
    with path.open("rb") as stream:
        doc = tomllib.load(stream)
    allow = _parse_allow(doc.pop("allow", []))
    _check_schema(doc)
    scan = doc.get("scan", {})
    scoring = doc.get("scoring", {})
    disable = scoring.pop("disable", [])
    output = doc.get("output", {})
    exclude = scan.pop("exclude", [])
    if not all(isinstance(x, str) and x for x in exclude):
        raise ValueError("exclude must contain nonempty strings")
    if not 1 <= scan.get("jobs", 1) <= MAX_JOBS:
        raise ValueError(f"jobs must be between 1 and {MAX_JOBS}")
    if output.get("lang", "en") not in LANGUAGES:
        raise ValueError("lang must be ja or en")
    if output.get("format", "text") not in OUTPUT_FORMATS:
        raise ValueError("unknown output format")
    rules = load_rules(path.parent / scan.pop("rules")) if "rules" in scan else ()
    policy = Policy(**scoring, rules=rules, entropy_map=scan.pop("entropy_map", False), allow=allow)
    policy = replace(policy, disable=disabled_rules(disable, policy))
    return Settings(policy, exclude=tuple(exclude), **scan, **output)
