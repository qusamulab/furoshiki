"""Heuristic rules. Each rule takes a PEInfo and returns zero or more Findings.

Scores are additive and capped at 100 in the analyzer. Weights reflect how
specific an indicator is: a known signature counts more than a generic anomaly.
"""

from __future__ import annotations

from collections.abc import Callable

from ...report import Finding
from ..base import HIGH_ENTROPY, MIN_REGION_SIZE
from . import signatures as sig
from .model import PEInfo

LOADER_APIS = {"loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw",
               "getprocaddress", "ldrloaddll", "ldrgetprocedureaddress"}
ALLOC_APIS = {"virtualalloc", "virtualprotect", "virtualallocex", "ntallocatevirtualmemory"}

Rule = Callable[[PEInfo], list[Finding]]


def known_section_names(info: PEInfo) -> list[Finding]:
    found: dict[str, list[str]] = {}
    for s in info.sections:
        packer = sig.SECTION_NAMES.get(s.name)
        if packer:
            found.setdefault(packer, []).append(s.name)
    return [
        Finding("FR001", "Known packer section name", 40,
                f"{packer} section(s): {', '.join(names)}", packer=packer)
        for packer, names in found.items()
    ]


def ep_signature(info: PEInfo) -> list[Finding]:
    hits = sig.match_ep(info.ep_bytes, info.is_64bit)
    seen = set()
    out = []
    for h in hits:
        if h.packer in seen:
            continue
        seen.add(h.packer)
        out.append(Finding("FR002", "Entry point matches packer stub", 45,
                           f"{h.packer} pattern: {h.pattern}", packer=h.packer))
    return out


def header_markers(info: PEInfo) -> list[Finding]:
    out = []
    for marker, packer in sig.HEADER_MARKERS.items():
        if marker in info.header_bytes:
            out.append(Finding("FR003", "Packer marker in header", 30,
                               f"found {marker!r}", packer=packer))
    return out


def high_entropy_sections(info: PEInfo) -> list[Finding]:
    hot = [s for s in info.sections
           if s.raw_size >= MIN_REGION_SIZE and s.entropy >= HIGH_ENTROPY]
    if not hot:
        return []
    # .rsrc often holds compressed images; weight it lower
    code_like = [s for s in hot if s.name != ".rsrc"]
    score = 25 if code_like else 8
    detail = ", ".join(f"{s.name or '<noname>'}={s.entropy:.2f}" for s in hot)
    return [Finding("FR010", "High-entropy section(s)", score,
                    f"entropy >= {HIGH_ENTROPY}: {detail}")]


def entry_point_anomalies(info: PEInfo) -> list[Finding]:
    if not info.sections:
        return []
    s = info.ep_section()
    if s is None:
        if info.entry_point == 0:
            return []  # DLLs/resource-only images may have no EP
        return [Finding("FR020", "Entry point outside all sections", 25,
                        f"EP RVA 0x{info.entry_point:x}")]
    out = []
    if s.writable:
        out.append(Finding("FR021", "Entry point in writable section", 20,
                           f"EP in {s.name!r} (W flag set)"))
    if s is info.sections[-1] and len(info.sections) > 1:
        out.append(Finding("FR022", "Entry point in last section", 10,
                           f"EP in final section {s.name!r}"))
    if not s.executable:
        out.append(Finding("FR023", "Entry point in non-executable section", 15,
                           f"EP in {s.name!r} without X/CODE flag"))
    return out


def rwx_sections(info: PEInfo) -> list[Finding]:
    rwx = [s.name or "<noname>" for s in info.sections if s.executable and s.writable]
    if not rwx:
        return []
    return [Finding("FR030", "Writable + executable section(s)", 15, ", ".join(rwx))]


def virtual_only_sections(info: PEInfo) -> list[Finding]:
    """Sections empty on disk but large in memory: room for unpacked code."""
    hits = [s for s in info.sections
            if s.raw_size == 0 and s.virtual_size >= 0x1000 and s.executable]
    if not hits:
        return []
    detail = ", ".join(f"{s.name} (vsize 0x{s.virtual_size:x})" for s in hits)
    return [Finding("FR031", "Executable section with no raw data", 20, detail)]


def size_ratio(info: PEInfo) -> list[Finding]:
    raw = sum(s.raw_size for s in info.sections)
    virt = sum(s.virtual_size for s in info.sections)
    if raw == 0 or virt / raw < 3:
        return []
    return [Finding("FR032", "Virtual size much larger than raw size", 10,
                    f"virtual/raw = {virt / raw:.1f}x")]


def sparse_imports(info: PEInfo) -> list[Finding]:
    if info.import_count == 0:
        return [Finding("FR040", "No imports", 15,
                        "import table empty or unparsable (APIs resolved at runtime)")]
    names = {n.lower() for fns in info.imports.values() for n in fns}
    if info.import_count <= 12 and names & LOADER_APIS:
        detail = f"{info.import_count} imports incl. {sorted(names & LOADER_APIS)}"
        if names & ALLOC_APIS:
            detail += f" and {sorted(names & ALLOC_APIS)}"
        return [Finding("FR041", "Minimal import table with dynamic loader APIs", 20, detail)]
    return []


def nonstandard_section_names(info: PEInfo) -> list[Finding]:
    odd = [s.name for s in info.sections
           if s.name not in sig.STANDARD_SECTION_NAMES
           and s.name not in sig.SECTION_NAMES
           and not s.name.startswith(".debug_")
           and not s.name.startswith("/")]  # MinGW long-name refs
    unprintable = [n for n in odd if not n.isprintable() or n == ""]
    out = []
    if unprintable:
        out.append(Finding("FR050", "Empty or unprintable section names", 15,
                           repr(unprintable)))
    rest = [n for n in odd if n not in unprintable]
    if rest:
        out.append(Finding("FR051", "Non-standard section names", 5, ", ".join(rest)))
    return out


def high_entropy_overlay(info: PEInfo) -> list[Finding]:
    if info.overlay_size >= 1024 and info.overlay_entropy >= HIGH_ENTROPY:
        return [Finding("FR060", "High-entropy overlay", 10,
                        f"{info.overlay_size} bytes, entropy {info.overlay_entropy:.2f} "
                        "(also common for installers / signed files)")]
    return []


def tls_callbacks(info: PEInfo) -> list[Finding]:
    if info.tls_callbacks:
        return [Finding("FR070", "TLS callbacks present", 5,
                        "code may run before the entry point")]
    return []


def rich_header_mismatch(info: PEInfo) -> list[Finding]:
    r = info.rich
    if r is None or r.valid:
        return []
    return [Finding("FR080", "Rich header checksum mismatch", 15,
                    f"stored key 0x{r.key:08x} != computed 0x{r.computed:08x} "
                    "(header edited or copied from another binary)")]


def dotnet_obfuscator(info: PEInfo) -> list[Finding]:
    if not info.is_dotnet:
        return []
    out, seen = [], set()
    for marker, name in sig.DOTNET_MARKERS.items():
        if name not in seen and marker in info.data:
            seen.add(name)
            out.append(Finding("FR090", ".NET obfuscator marker", 40,
                               f"{name}: {marker.decode()}", packer=name))
    return out


RULES: list[Rule] = [
    known_section_names,
    ep_signature,
    header_markers,
    high_entropy_sections,
    entry_point_anomalies,
    rwx_sections,
    virtual_only_sections,
    size_ratio,
    sparse_imports,
    nonstandard_section_names,
    high_entropy_overlay,
    tls_callbacks,
    rich_header_mismatch,
    dotnet_obfuscator,
]
