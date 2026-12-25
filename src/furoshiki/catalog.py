"""Rule descriptions and default scores shared by detectors and output writers."""

from __future__ import annotations

from dataclasses import dataclass

from .report import Finding


@dataclass(frozen=True)
class RuleInfo:
    id: str
    format: str
    points: int
    check: str


RULES: dict[str, RuleInfo] = {r.id: r for r in [
    RuleInfo("FR001", "pe", 40,
             "Known packer section name (UPX0, .aspack, .vmp0, .MPRESS1, .RLPack, ...)"),
    RuleInfo("FR002", "pe", 45,
             "Entry point bytes match a packer stub"),
    RuleInfo("FR003", "pe", 30,
             "Packer marker such as UPX! in the header"),
    RuleInfo("FR010", "pe", 25,
             "High-entropy (>= 7.2) section (8 if only .rsrc)"),
    RuleInfo("FR020", "pe", 25,
             "Entry point outside every section"),
    RuleInfo("FR021", "pe", 20,
             "Entry point in a writable section"),
    RuleInfo("FR022", "pe", 10,
             "Entry point in the last section"),
    RuleInfo("FR023", "pe", 15,
             "Entry point in a non-executable section"),
    RuleInfo("FR030", "pe", 15,
             "Writable + executable section"),
    RuleInfo("FR031", "pe", 20,
             "Executable section with no raw data (unpack target)"),
    RuleInfo("FR032", "pe", 10,
             "Total virtual size >= 3x total raw size"),
    RuleInfo("FR040", "pe", 15,
             "No imports"),
    RuleInfo("FR041", "pe", 20,
             "Few imports, including LoadLibrary / GetProcAddress"),
    RuleInfo("FR050", "pe", 15,
             "Empty or unprintable section names"),
    RuleInfo("FR051", "pe", 5,
             "Non-standard section names"),
    RuleInfo("FR060", "pe", 10,
             "High-entropy overlay"),
    RuleInfo("FR070", "pe", 5,
             "TLS callbacks present"),
    RuleInfo("FR080", "pe", 15,
             "Rich header checksum mismatch (edited or transplanted header)"),
    RuleInfo("FR090", "pe", 40,
             ".NET obfuscator marker (ConfuserEx, Dotfuscator, SmartAssembly, Babel, "
             "Agile.NET, ...)"),
    RuleInfo("FR101", "elf", 40,
             "UPX marker (UPX! in header / trailer, or the UPX info string)"),
    RuleInfo("FR102", "elf", 20,
             "No section headers"),
    RuleInfo("FR103", "elf", 15,
             "Section header table extends past end of file"),
    RuleInfo("FR110", "elf", 25,
             "High-entropy (>= 7.2) LOAD segment"),
    RuleInfo("FR120", "elf", 25,
             "Entry point outside every LOAD segment"),
    RuleInfo("FR121", "elf", 20,
             "Entry point in a writable segment"),
    RuleInfo("FR122", "elf", 15,
             "Entry point in a non-executable segment"),
    RuleInfo("FR130", "elf", 15,
             "Writable + executable LOAD segment"),
    RuleInfo("FR131", "elf", 15,
             "Total memsz >= 3x total filesz"),
    RuleInfo("FR140", "elf", 15,
             "ET_DYN image without PT_DYNAMIC or PT_INTERP"),
    RuleInfo("FR201", "apk", 45,
             "Known protector file in lib/ or assets/ (360 Jiagu, Bangcle, Tencent Legu, "
             "Ijiami, Baidu, Alibaba, DexProtector, ...)"),
    RuleInfo("FR202", "apk", 45,
             "Protector stub Application class in DEX or manifest"),
    RuleInfo("FR210", "apk", 35,
             "classes.dex missing or not a valid DEX (likely encrypted)"),
    RuleInfo("FR211", "apk", 15,
             "DEX checksum mismatch (modified after build)"),
    RuleInfo("FR212", "apk", 25,
             "Stub-sized classes.dex (<= 10 classes) next to >= 100 KiB of opaque payload"),
    RuleInfo("FR220", "apk", 15,
             "Encrypted-looking assets (entropy >= 7.9, not a known compressed format)"),
    RuleInfo("FR221", "apk", 15,
             "Embedded DEX / APK outside the main code"),
    RuleInfo("FR230", "apk", 20,
             "Native library that the ELF rules score as packed"),
    RuleInfo("FR240", "apk", 20,
             "ZIP entries flagged as encrypted (fake encryption against analysis tools)"),
    RuleInfo("FR241", "apk", 10,
             "Duplicate ZIP entry names"),
    RuleInfo("FR301", "macho", 30, "Encryption load command with an active cryptid"),
    RuleInfo("FR302", "macho", 40, "UPX marker (UPX! in header or trailer)"),
    RuleInfo("FR310", "macho", 25, "High-entropy executable segment"),
    RuleInfo("FR320", "macho", 15, "Writable + executable segment"),
    RuleInfo("FR321", "macho", 20, "Executable segment with no file data (unpack target)"),
    RuleInfo("FR330", "macho", 25, "Entry point outside every executable segment"),
    RuleInfo("FR331", "macho", 20, "Entry point in a writable segment"),
    RuleInfo("FR340", "macho", 15, "Executable that names no dynamic linker or library"),
    RuleInfo("FR350", "macho", 5, "Executable segment with a non-standard name"),
    RuleInfo("FR401", "ipa", 35, "Main executable missing or not a valid Mach-O"),
    RuleInfo("FR410", "ipa", 20,
             "Framework, library or extension that the Mach-O rules score as packed"),
    RuleInfo("FR420", "ipa", 15,
             "Encrypted-looking resources (entropy >= 7.9, not a known compressed format)"),
]}


def finding(rule_id: str, title: str, detail: str, *, packer: str | None = None,
            points: int | None = None) -> Finding:
    """Use the catalog weight unless the evidence calls for a reduced score."""
    rule = RULES[rule_id]
    return Finding(rule.id, title, rule.points if points is None else points, detail, packer)
