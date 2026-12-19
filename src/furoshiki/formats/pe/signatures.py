"""Known packer indicators: section names and entry-point byte patterns.

Patterns are hex strings where `??` is a wildcard byte. They are matched
against the bytes at the entry point. These are well-known public
indicators. Treat a match as a strong hint, not proof.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# section name -> packer
SECTION_NAMES: dict[str, str] = {
    "UPX0": "UPX",
    "UPX1": "UPX",
    "UPX2": "UPX",
    ".aspack": "ASPack",
    ".adata": "ASPack",
    ".MPRESS1": "MPRESS",
    ".MPRESS2": "MPRESS",
    ".petite": "Petite",
    ".nsp0": "NsPack",
    ".nsp1": "NsPack",
    ".nsp2": "NsPack",
    "nsp0": "NsPack",
    "nsp1": "NsPack",
    ".themida": "Themida",
    ".winlice": "WinLicense",
    ".vmp0": "VMProtect",
    ".vmp1": "VMProtect",
    ".vmp2": "VMProtect",
    ".enigma1": "Enigma Protector",
    ".enigma2": "Enigma Protector",
    "PEC2": "PECompact",
    "pec1": "PECompact",
    "pec2": "PECompact",
    "PECompact2": "PECompact",
    "FSG!": "FSG",
    "MEW": "MEW",
    ".packed": "Generic packer",
    "kkrunchy": "kkrunchy",
    ".yP": "Y0da Protector",
    ".perplex": "Perplex",
    "ExeS": "EXE Stealth",
    "Themida": "Themida",
    ".Upack": "Upack",
    ".ByDwing": "Upack",
    ".RLPack": "RLPack",
    ".spack": "Simple Pack",
    ".neolit": "NeoLite",
    ".svkp": "SVKP",
    "PELOCKnt": "PELock",
    "PEPACK!!": "PEPack",
    ".WWPACK": "WWPack32",
    ".WWP32": "WWPack32",
    ".MaskPE": "MaskPE",
    "ProCrypt": "ProCrypt",
    ".sforce3": "StarForce",
    ".ccg": "CCG",
    "BitArts": "Crunch",
    ".boom": "The Boomerang",
}

# .NET obfuscators leave attribute / runtime type names in the metadata
# string heap. Only scanned when the file is a .NET assembly.
DOTNET_MARKERS: dict[bytes, str] = {
    b"ConfusedByAttribute": "ConfuserEx",
    b"DotfuscatorAttribute": "Dotfuscator",
    b"SmartAssembly.Attributes": "SmartAssembly",
    b"BabelObfuscatorAttribute": "Babel",
    b"BabelAttribute": "Babel",
    b"AgileDotNetRT": "Agile.NET",
    b"CryptoObfuscator": "Crypto Obfuscator",
    b"ObfuscatedByGoliath": "Goliath.NET",
    b"DeepSeaObfuscator": "DeepSea",
}

# Sections normally emitted by MSVC / MinGW / Go / Delphi / etc.
STANDARD_SECTION_NAMES = {
    ".text", ".data", ".rdata", ".rsrc", ".reloc", ".idata", ".edata",
    ".pdata", ".tls", ".bss", ".crt", ".CRT", ".didat", ".gfids", ".00cfg",
    ".xdata", ".debug", ".sxdata", ".ndata", "CODE", "DATA", "BSS",
    ".itext", ".symtab", ".textbss", ".giats", ".retplne", ".voltbl",
    "INIT", "PAGE", ".buildid", ".fptable", ".wixburn", "_RDATA",
}


@dataclass(frozen=True)
class EPSignature:
    packer: str
    pattern: str
    is_64bit: bool | None = None  # None = either


EP_SIGNATURES: list[EPSignature] = [
    # pushad; mov esi, imm32; lea edi, [esi+imm32]
    EPSignature("UPX", "60 BE ?? ?? ?? ?? 8D BE ?? ?? ?? ??", is_64bit=False),
    # push rbx; push rsi; push rdi; push rbp; lea rsi, [rip+...]
    EPSignature("UPX", "53 56 57 55 48 8D 35", is_64bit=True),
    # pushad; call +3; jmp ...
    EPSignature("ASPack", "60 E8 03 00 00 00 E9 EB", is_64bit=False),
    # pushad; call $+0x72 (MPRESS stub)
    EPSignature("MPRESS", "60 E8 00 00 00 00 58 05 ?? ?? ?? ?? 8B 30", is_64bit=False),
    # FSG 2.0: xchg [..], esp; popad; xchg eax, esp; push ebp
    EPSignature("FSG", "87 25 ?? ?? ?? ?? 61 94 55 A4 B6 80", is_64bit=False),
    # PECompact 2.x: mov eax, imm32; push eax; push dword fs:[0]
    EPSignature("PECompact", "B8 ?? ?? ?? ?? 50 64 FF 35 00 00 00 00", is_64bit=False),
    # Petite 2.x: mov eax, imm32; pushfd; pushad
    EPSignature("Petite", "B8 ?? ?? ?? ?? 66 9C 60 50", is_64bit=False),
]

# Strings that packers leave in the PE header region
HEADER_MARKERS: dict[bytes, str] = {
    b"UPX!": "UPX",
    b"$Info: This file is packed with the UPX": "UPX",
}


def _compile(pattern: str) -> re.Pattern[bytes]:
    parts = []
    for tok in pattern.split():
        parts.append(b"." if tok == "??" else re.escape(bytes([int(tok, 16)])))
    return re.compile(b"".join(parts), re.DOTALL)


_COMPILED = [(sig, _compile(sig.pattern)) for sig in EP_SIGNATURES]


def match_ep(ep_bytes: bytes, is_64bit: bool) -> list[EPSignature]:
    hits = []
    for sig, rx in _COMPILED:
        if sig.is_64bit is not None and sig.is_64bit != is_64bit:
            continue
        if rx.match(ep_bytes):
            hits.append(sig)
    return hits
