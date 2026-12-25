"""Generate YARA hunting rules from flagged files.

For every packed / suspicious file one rule is emitted. It matches the
exact file (sha256) or, more loosely, files that share its packer shape:

* PE:  entry-point bytes AND (same imphash OR same set of section names)
* ELF: entry-point bytes AND same number of program headers
* APK: sha256 only (APK contents are compressed, so byte patterns do not help)

The loose conditions are meant for hunting related samples built with the
same packer configuration; review hits before acting on them.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from .. import __version__
from ..report import Report


def _str(s: str) -> str:
    """Escape for a YARA text string; non-printable bytes become \\xNN."""
    out = []
    for ch in s:
        o = ord(ch)
        if ch in '"\\':
            out.append("\\" + ch)
        elif 0x20 <= o < 0x7F:
            out.append(ch)
        elif o < 0x100:
            out.append(f"\\x{o:02x}")
        else:
            out.append("?")
    return '"' + "".join(out) + '"'


def mask_operands(code: bytes) -> list[int | None]:
    """Wildcard x86 operands that change between builds (None = ``??``).

    Not a disassembler: a light pass over common stub opcodes so the
    pattern survives relocation. Masked: rel32 of call / jmp, imm32 of
    push / mov r32, and disp8 / disp32 / RIP-relative operands of lea / mov.
    """
    out: list[int | None] = list(code)
    i = 0
    while i < len(code):
        op = code[i]
        width = 0
        if op in (0xE8, 0xE9, 0x68) or 0xB8 <= op <= 0xBF:
            width, start = 4, i + 1
        elif op in (0x8D, 0x8B, 0x89) and i + 1 < len(code):
            modrm = code[i + 1]
            mod, rm = modrm >> 6, modrm & 7
            start = i + 2 + (1 if rm == 4 and mod != 3 else 0)  # skip SIB
            if mod == 0 and rm == 5:
                width = 4  # RIP-relative (x64) / absolute disp32 (x86)
            elif mod == 2:
                width = 4
            elif mod == 1:
                width = 1
        if width:
            for j in range(start, min(start + width, len(code))):
                out[j] = None
            i = start + width
        else:
            i += 1
    return out


def _hex(h: str) -> str:
    masked = mask_operands(bytes.fromhex(h))
    return "{ " + " ".join("??" if b is None else f"{b:02X}" for b in masked) + " }"


def _name(r: Report) -> str:
    return f"furoshiki_{r.format}_{r.sha256[:16]}"


def _meta(r: Report) -> list[str]:
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    rules = ",".join(sorted({f.rule_id for f in r.findings}))
    return [
        f"        description = {_str(f'furoshiki {r.verdict} ({r.score}/100)')}",
        f"        packers = {_str(', '.join(r.packers) or 'unknown')}",
        f"        rules = {_str(rules)}",
        f"        sha256 = {_str(r.sha256)}",
        f"        source = {_str(r.path.replace(chr(92), '/').split('/')[-1])}",
        f"        date = {_str(date)}",
        f"        generator = {_str('furoshiki ' + __version__)}",
    ]


# Cheap first condition per format. Mach-O has several magics, so it relies on the hash.
HEADS = {
    "pe": "uint16(0) == 0x5A4D",
    "elf": "uint32(0) == 0x464C457F",
    "apk": "uint32(0) == 0x04034B50",
    "macho": "true",
}


def _pe_shape(r: Report) -> str | None:
    """Same imphash or same section names."""
    shape = []
    if r.details.get("imphash"):
        shape.append(f'pe.imphash() == "{r.details["imphash"]}"')
    names = sorted({g.name for g in r.regions})
    if names:
        sections = [f"for any s in pe.sections : (s.name == {_str(n)})" for n in names]
        shape.append(f"({' and '.join(sections)} and pe.number_of_sections == {len(names)})")
    return f"({' or '.join(shape)})" if shape else None


def _packer_shape(r: Report) -> str | None:
    """Condition matching files wrapped the same way, on top of the entry-point bytes."""
    if r.format == "pe":
        shape = _pe_shape(r)
        return f"($ep at pe.entry_point and {shape})" if shape else None
    if r.format == "elf":
        return f"($ep at elf.entry_point and elf.number_of_segments == {_segments(r)})"
    return None


def _rule(r: Report) -> str | None:
    if r.format not in HEADS:
        return None
    conditions = [f'hash.sha256(0, filesize) == "{r.sha256}"']
    strings: list[str] = []
    ep = r.details.get("entry_bytes")
    shape = _packer_shape(r) if ep else None
    if shape:
        strings = ["    strings:", f"        $ep = {_hex(ep)}"]
        conditions.append(shape)
    return "\n".join([
        f"rule {_name(r)}", "{",
        "    meta:", *_meta(r),
        *strings,
        "    condition:", f"        {HEADS[r.format]} and (",
        "            " + " or\n            ".join(conditions),
        "        )", "}",
    ])


def _segments(r: Report) -> int:
    return int(r.details.get("program_headers", 0)) or len(r.regions)


def render(reports: list[Report], include_clean: bool = False) -> str:
    chosen = [r for r in reports
              if not r.error and (include_clean or (r.verdict != "clean" and not r.allowed))]
    unique = {r.sha256: r for r in chosen}
    rules = [x for x in (_rule(r) for r in unique.values()) if x]
    modules = {"hash"}
    if any(r.format == "pe" for r in chosen):
        modules.add("pe")
    if any(r.format == "elf" for r in chosen):
        modules.add("elf")
    header = "\n".join(f'import "{m}"' for m in sorted(modules))
    banner = (f"// Generated by furoshiki {__version__}. "
              f"{len(rules)} rule(s) from {len(reports)} scanned file(s).\n")
    body = "\n\n".join(rules)
    out = banner + header + "\n\n" + body + "\n" if rules else banner
    return re.sub(r"\n{3,}", "\n\n", out)
