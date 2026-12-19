# furoshiki 風呂敷

A *furoshiki* is a Japanese wrapping cloth. Packers wrap an executable the
same way, hiding what is inside. **furoshiki** looks at how a file is wrapped
and tells you whether its contents are being hidden, without ever unwrapping it.

It is a static packer / obfuscation detector for **Windows PE** and
**Linux ELF** files. Files are only read: nothing is executed, loaded or unpacked.

## Usage

```sh
uv sync
uv run furoshiki sample.exe                 # single file
uv run furoshiki -r ./samples -v            # recurse, show section / segment table
uv run furoshiki -r ./samples --json        # JSON Lines output
uv run furoshiki -r ./samples --only-flagged --fail-score 60   # exit 2 if any file scores >= 60
```

Files that are neither PE nor ELF are skipped silently when scanning directories.

Example output:

```
PACKED     100/100  cli-64.upx.exe  [UPX]
    +45  FR002 Entry point matches packer stub: UPX pattern: 53 56 57 55 48 8D 35
    +40  FR001 Known packer section name: UPX section(s): UPX0, UPX1
    +30  FR003 Packer marker in header: found b'UPX!'
    +25  FR010 High-entropy section(s): entropy >= 7.2: UPX1=7.42
    ...
PACKED     100/100  ninja.upx.elf  [UPX]
    +40  FR101 UPX marker: found in header, trailer
    +25  FR110 High-entropy LOAD segment(s): entropy >= 7.2: LOAD0=7.37, LOAD1=7.88
    +20  FR102 No section headers: section header table removed (packers, sstrip)
    ...
```

With `-v`, the output also includes the sha256 and the section (PE) or LOAD
segment (ELF) table. For PE it adds imphash, Rich header validity and whether
the file is a .NET assembly. For ELF it adds the machine, bitness, interpreter
and section header count.

## Scoring

Every rule that fires adds points. The total is capped at 100.

| score | verdict |
|-------|---------|
| 0-29  | `clean` |
| 30-59 | `suspicious` |
| 60-100 | `packed` |

Rules that identify a specific packer or obfuscator also add its name to
`packers`.

## Design

```
file ─┬─ MZ   ─► pe.parse()  ─► PEInfo  ─► rules.py     (FR0xx) ─┐
      └─ ELF  ─► elf.parse() ─► ElfInfo ─► elf_rules.py (FR1xx) ─┴─► Finding[] ─► score / verdict
```

| module | role |
|--------|------|
| `pe.py` | Extracts PE data with pefile into `PEInfo`. The only module that depends on pefile |
| `elf.py` | Dependency-free ELF parser (32/64-bit, little/big endian) |
| `rules.py`, `elf_rules.py` | Pure functions `Info -> list[Finding]`, easy to unit test |
| `signatures.py` | Packer section names, entry-point byte patterns (`??` = wildcard), header markers, .NET obfuscator markers |
| `rich.py` | Decodes the Rich header and recomputes its checksum |
| `analyzer.py` | Picks the format from the magic bytes, runs the rules and scores the results |
| `cli.py` | File and directory scanning, text and JSON output, exit code for CI |

## Rules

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

## Limitations

- These are static heuristics, so expect some false positives and misses.
  Installers, signed files and files with many compressed resources tend
  to score higher. `sstrip`-ed ELF binaries trigger FR102.
- Mach-O is not supported.
- Signatures cover common packers only. Extend `signatures.py` to add more.
- .NET obfuscator detection has only been tested on synthetic data.

## Handling real samples

Analyze live malware only inside an isolated VM with networking disabled.
The test suite only uses harmless files. See `tests/fixtures/README.md`.

## Development

```sh
uv sync
uv run pytest
```

CI runs the tests on Python 3.10, 3.12 and 3.13.
