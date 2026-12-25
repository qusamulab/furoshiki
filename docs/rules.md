# Scoring and rules

[← README](../README.md)

## Scoring

Every rule that fires adds points. The total is capped at 100. Default verdicts follow.

| score | verdict |
|-------|---------|
| 0-29  | `clean` |
| 30-59 | `suspicious` |
| 60-100 | `packed` |

Rules that identify a specific packer or obfuscator also add its name to
`packers`.

## Installers and bundlers

Installers and one-file applications carry a compressed payload, so they can
score like packed files. When the scanner recognizes the tool, the report names it
next to the format and in `details.bundler`:

| format | recognized |
|--------|------------|
| PE | NSIS, Inno Setup, WiX Burn, 7-Zip SFX, WinRAR SFX, PyInstaller, Nuitka |
| ELF | AppImage, PyInstaller, Nuitka |
| Mach-O | PyInstaller, Nuitka |

This never lowers the score. The markers are easy to forge, and malware is
often delivered with the same tools.

## Rules

`furoshiki --list-rules` prints the same list, including custom rules.

### PE (FR0xx)

| ID | check | points |
|----|-------|--------|
| FR001 | Known packer section name (UPX0, .aspack, .vmp0, .MPRESS1, .RLPack, ...) | 40 |
| FR002 | Entry point bytes match a packer stub | 45 |
| FR003 | Packer marker such as `UPX!` in the header | 30 |
| FR010 | High-entropy (>= 7.2) section (8 if only `.rsrc`) | 25 |
| FR020 | Entry point outside every section | 25 |
| FR021 | Entry point in a writable section | 20 |
| FR022 | Entry point in the last section | 10 |
| FR023 | Entry point in a non-executable section | 15 |
| FR030 | Writable + executable section | 15 |
| FR031 | Executable section with no raw data (unpack target) | 20 |
| FR032 | Total virtual size >= 3x total raw size | 10 |
| FR040 | No imports | 15 |
| FR041 | Few imports, including LoadLibrary / GetProcAddress | 20 |
| FR050 | Empty or unprintable section names | 15 |
| FR051 | Non-standard section names | 5 |
| FR060 | High-entropy overlay | 10 |
| FR070 | TLS callbacks present | 5 |
| FR080 | Rich header checksum mismatch (edited or transplanted header) | 15 |
| FR090 | .NET obfuscator marker (ConfuserEx, Dotfuscator, SmartAssembly, Babel, Agile.NET, ...) | 40 |

### ELF (FR1xx)

| ID | check | points |
|----|-------|--------|
| FR101 | UPX marker (`UPX!` in header / trailer, or the UPX info string) | 40 |
| FR102 | No section headers | 20 |
| FR103 | Section header table extends past end of file | 15 |
| FR110 | High-entropy (>= 7.2) LOAD segment | 25 |
| FR120 | Entry point outside every LOAD segment | 25 |
| FR121 | Entry point in a writable segment | 20 |
| FR122 | Entry point in a non-executable segment | 15 |
| FR130 | Writable + executable LOAD segment | 15 |
| FR131 | Total memsz >= 3x total filesz | 15 |
| FR140 | ET_DYN image without PT_DYNAMIC or PT_INTERP | 15 |

### APK (FR2xx)

| ID | check | points |
|----|-------|--------|
| FR201 | Known protector file in `lib/` or `assets/` (360 Jiagu, Bangcle, Tencent Legu, Ijiami, Baidu, Alibaba, DexProtector, ...) | 45 |
| FR202 | Protector stub Application class in DEX or manifest | 45 |
| FR210 | `classes.dex` missing or not a valid DEX (likely encrypted) | 35 |
| FR211 | DEX checksum mismatch (modified after build) | 15 |
| FR212 | Stub-sized `classes.dex` (<= 10 classes) next to >= 100 KiB of opaque payload | 25 |
| FR220 | Encrypted-looking assets (entropy >= 7.9, not a known compressed format) | 15 |
| FR221 | Embedded DEX / APK outside the main code | 15 |
| FR230 | Native library that the ELF rules score as packed | 20 |
| FR240 | ZIP entries flagged as encrypted (fake encryption against analysis tools) | 20 |
| FR241 | Duplicate ZIP entry names | 10 |

APK parsing caps every read (64 MiB per DEX, 32 MiB per native library,
1 MiB for other entries, at most 64 libraries), so zip bombs cannot exhaust memory.

### Mach-O (FR3xx)

| ID | Check | Points |
|----|-------|--------|
| FR301 | Active encryption load command | 30 |
| FR302 | UPX marker (`UPX!` in header or trailer) | 40 |
| FR310 | High-entropy executable segment | 25 |
| FR320 | Writable and executable segment | 15 |
| FR321 | Executable segment with no file data (unpack target) | 20 |
| FR330 | Entry point outside every executable segment | 25 |
| FR331 | Entry point in a writable segment | 20 |
| FR340 | Executable that names no dynamic linker or library | 15 |
| FR350 | Executable segment with a non-standard name | 5 |

Each rule counts once across all slices. Store encryption can be legitimate.
FR330, FR331 and FR340 only apply to executables, not to libraries.

### IPA (FR4xx)

The main executable also goes through the Mach-O rules above, with full points.

| ID | Check | Points |
|----|-------|--------|
| FR401 | Main executable missing or not a valid Mach-O | 35 |
| FR410 | Framework, library or extension that the Mach-O rules score as packed | 20 |
| FR420 | Encrypted-looking resources (entropy >= 7.9, not a known compressed format) | 15 |

App Store packages contain encrypted code. When the package has the matching
`SC_Info` metadata, FR301 and FR310 are not reported for it and
`details.app_store_encryption` is set. Encrypted code cannot be inspected, so a
clean verdict says little about such an app.

IPA parsing reads at most 256 MiB in total, 128 MiB per binary and 1 MiB per
resource. `details.not_read` counts entries over these limits.

## Limitations

- These are static heuristics, so expect some false positives and misses.
  Installers, signed files and files with many compressed resources tend
  to score higher. `sstrip`-ed ELF binaries trigger FR102.
- Mach-O analysis covers load commands, segments and the entry point. UPX is the
  only Mach-O packer identified by name.
- IPA support has only been tested on synthetic packages. No iOS protector is
  identified by name.
- APK protector detection relies on public file and class names plus generic
  shape checks. It has been validated on clean F-Droid apps and synthetic
  protector layouts, not on real protected APKs.
- Code-level obfuscators that only rename symbols (ProGuard / R8) are not
  flagged, because they are normal in release builds.
- Signatures cover common packers only. Extend `signatures.py` to add more.
- .NET obfuscator detection has only been tested on synthetic data.
