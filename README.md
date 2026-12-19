# furoshiki 風呂敷

A *furoshiki* is a Japanese wrapping cloth. Packers wrap an executable the
same way, hiding what is inside. **furoshiki** looks at how a file is wrapped
and tells you whether its contents are being hidden, without ever unwrapping it.

It is a static packer / obfuscation detector for **Windows PE**,
**Linux ELF** and **Android APK** files. Files are only read: nothing is
executed, loaded, installed or unpacked.

## Usage

```sh
uv sync
uv run furoshiki sample.exe                 # single file
uv run furoshiki -r ./samples -v            # recurse, show section / segment table
uv run furoshiki -r ./samples --json        # JSON Lines output
uv run furoshiki -r ./samples --only-flagged --fail-score 60   # exit 2 if any file scores >= 60
uv run furoshiki -r ./samples -f html -o report.html          # HTML report
uv run furoshiki -r ./samples -f sarif -o furoshiki.sarif     # SARIF for code scanning
uv run furoshiki -r ./samples -f yara -o hunt.yar             # YARA hunting rules
```

## Output formats

| `-f` | output | notes |
|------|--------|-------|
| `text` (default) | One block per file | `-v` adds details and the section / segment table |
| `json` (`--json`) | JSON Lines, one `Report` per line | Streamed; see [JSON output](#json-output) |
| `html` | A single self-contained page | Summary tiles that filter by verdict, an overview table linking to each file, findings with rule descriptions on hover, and entropy bars with the 7.2 threshold marked. Light / dark / print layouts. No JavaScript (filters are pure CSS), no external resources, and every value from the scanned files is HTML-escaped |
| `sarif` | SARIF 2.1.0 | One result per finding. Level is `error` / `warning` / `note` for packed / suspicious / clean files. Results carry a stable `partialFingerprints` value, because binaries have no lines to hash |
| `yara` | YARA rules for packed / suspicious files | See below |

### YARA hunting rules

`-f yara` writes one rule per flagged file. Each rule matches the exact file
(sha256) **or** files that share its packer shape:

- **PE:** entry-point bytes, plus either the same imphash or the same set of section names
- **ELF:** entry-point bytes, plus the same number of program headers
- **APK:** sha256 only (APK contents are compressed, so byte patterns don't help)

Entry-point operands that change between builds (`call` / `jmp` targets,
immediates, RIP-relative and displacement operands) are replaced with `??`.
For example, a rule generated from one UPX-packed program also matches a
different program packed with the same UPX version. Review hits before acting on them.

### GitHub code scanning

```yaml
- run: uvx --from git+https://github.com/qusamulab/furoshiki furoshiki -r dist/ -f sarif -o furoshiki.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: furoshiki.sarif
```

Files that are not PE, ELF or APK are skipped and counted in the summary.

Example output (colour and score bars appear when writing to a terminal):

```
PACKED     100 ██████████  pe/cli-64.upx.exe  · PE 64-bit · UPX
   +45  FR002  Entry point matches packer stub         UPX pattern: 53 56 57 55 48 8D 35
   +40  FR001  Known packer section name               UPX section(s): UPX0, UPX1
   +30  FR003  Packer marker in header                 found b'UPX!'
   ...
CLEAN        0 ░░░░░░░░░░  pe/cli-64.exe  · PE 64-bit
────────────────────────────────────────────────────────────
9 files in 0.1s · 4 packed · 4 clean · 1 skipped (not PE/ELF/APK)
packers: UPX ×4
```

- On a terminal, long details are shortened to fit; `-v` shows them in full,
  plus the sha256, format details and the section / segment table.
- Large scans show a `scanning 12/340` progress line on stderr. `-q` turns off
  the progress line and the summary.
- `--color auto|always|never` (default `auto`). `NO_COLOR` is honoured.
- `--list-rules` lists every rule; `--explain FR002` describes one.

Exit status: `0` scan finished, `1` a path was missing or a file could not be
read, `2` `--fail-score` was reached (takes precedence over 1).

## Output formats

| `-f` | output | notes |
|------|--------|-------|
| `text` (default) | One block per file | `-v` adds details and the section / segment table |
| `json` (`--json`) | JSON Lines, one `Report` per line | Streamed; see [JSON output](#json-output) |
| `html` | A single self-contained page | Summary tiles that filter by verdict, an overview table linking to each file, findings with rule descriptions on hover, and entropy bars with the 7.2 threshold marked. Light / dark / print layouts. No JavaScript (filters are pure CSS), no external resources, and every value from the scanned files is HTML-escaped |
| `sarif` | SARIF 2.1.0 | One result per finding. Level is `error` / `warning` / `note` for packed / suspicious / clean files. Results carry a stable `partialFingerprints` value, because binaries have no lines to hash |
| `yara` | YARA rules for packed / suspicious files | See below |

### YARA hunting rules

`-f yara` writes one rule per flagged file. Each rule matches the exact file
(sha256) **or** files that share its packer shape:

- **PE:** entry-point bytes, plus either the same imphash or the same set of section names
- **ELF:** entry-point bytes, plus the same number of program headers
- **APK:** sha256 only (APK contents are compressed, so byte patterns don't help)

Entry-point operands that change between builds (`call` / `jmp` targets,
immediates, RIP-relative and displacement operands) are replaced with `??`.
For example, a rule generated from one UPX-packed program also matches a
different program packed with the same UPX version. Review hits before acting on them.

### GitHub code scanning

```yaml
- run: uvx --from git+https://github.com/qusamulab/furoshiki furoshiki -r dist/ -f sarif -o furoshiki.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: furoshiki.sarif
```

Files that are not PE, ELF or APK are skipped silently when scanning directories.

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
and section header count. For APK it adds the entry count, classes per DEX file
and the number of native libraries and assets.

## MCP server

furoshiki can run as an [MCP](https://modelcontextprotocol.io) server, so an
AI assistant can scan files for you ("is anything in ~/Downloads packed?").
It needs Python 3.11+ and the `mcp` extra.

```sh
# Claude Code
claude mcp add furoshiki -- uvx --from "furoshiki[mcp] @ git+https://github.com/qusamulab/furoshiki" \
    furoshiki-mcp --root ~/samples

# from a checkout
uv sync --extra mcp
uv run furoshiki-mcp --root ~/samples
```

Generic MCP client config (`mcpServers` JSON):

```json
{
  "mcpServers": {
    "furoshiki": {
      "command": "uvx",
      "args": ["--from", "furoshiki[mcp] @ git+https://github.com/qusamulab/furoshiki",
               "furoshiki-mcp", "--root", "/path/to/samples"]
    }
  }
}
```

| tool | what it does |
|------|--------------|
| `scan_file(path)` | Full report for one file |
| `scan_directory(path, recursive=false, only_flagged=true, max_files=200)` | Counts per verdict plus reports, highest score first |
| `list_rules(format=null)` | Every rule with its format and points |
| `explain_rule(rule_id)` | What one rule checks |
| `generate_yara(paths, include_clean=false)` | YARA hunting rules for the given files |

Safety:

- All tools are read-only and annotated as such. Files are parsed, never executed.
- Tools can only read paths under `--root` (repeatable; default is the
  directory the server starts in). Paths are resolved first, so `..` and
  symlinks cannot escape a root.
- `scan_directory` reads at most `max_files` files (hard limit 2000).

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
file ─► formats.detect() ─┬─ PE  ─► parser ─► PEInfo  ─► rules (FR0xx) ─┐
       (magic bytes)      ├─ ELF ─► parser ─► ElfInfo ─► rules (FR1xx) ─┼─► FormatResult ─► Report
                          └─ APK ─► parser ─► ApkInfo ─► rules (FR2xx) ─┘    (score, verdict)
                                                  └─ lib/*.so go through the ELF format
```

```
src/furoshiki/
├── cli.py            # file / directory scanning, --format / --output, CI exit code
├── analyzer.py       # detect format, run it, score findings into a Report
├── report.py         # Finding, Region, Report, verdict thresholds
├── catalog.py        # every rule id with format, points and description
├── mcp_server.py     # MCP server (furoshiki-mcp)
├── entropy.py        # Shannon entropy
├── errors.py         # UnsupportedFormatError
├── output/           # text, json, html, sarif, yara writers
└── formats/
    ├── base.py       # Format protocol, FormatResult, shared thresholds
    ├── pe/           # parser (pefile), model, rules, signatures, rich (Rich header)
    ├── elf/          # dependency-free parser (32/64-bit, LE/BE), rules
    └── apk/          # ZIP parser (size-capped), dex (header + checksum), rules, signatures
```

Each format package exposes one object with `matches(data)` and
`analyze(data)`. Rules are pure functions `Info -> list[Finding]`, so every
heuristic can be unit-tested on a hand-built model without real binaries.

### Adding a format

1. Create `formats/<name>/` with a parser, rules and an object that has
   `name`, `matches()` and `analyze()` (see `formats/elf/__init__.py`).
2. Add it to `FORMATS` in `formats/__init__.py`.
3. Add fixtures under `tests/fixtures/<name>/` and a builder under `tests/builders/`.

### JSON output

Each line is one `Report`:

```json
{"path": "...", "format": "pe", "sha256": "...", "score": 100, "verdict": "packed",
 "packers": ["UPX"], "findings": [{"rule_id": "FR002", "title": "...", "score": 45,
 "detail": "...", "packer": "UPX"}], "regions": [{"name": "UPX1", "perms": "RWX", ...}],
 "details": {"bits": 64, "imphash": "...", "rich_valid": true, "dotnet": false},
 "error": null}
```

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

## Limitations

- These are static heuristics, so expect some false positives and misses.
  Installers, signed files and files with many compressed resources tend
  to score higher. `sstrip`-ed ELF binaries trigger FR102.
- Mach-O and iOS IPA are not supported.
- APK protector detection relies on public file and class names plus generic
  shape checks. It has been validated on clean F-Droid apps and synthetic
  protector layouts, not on real protected APKs.
- Code-level obfuscators that only rename symbols (ProGuard / R8) are not
  flagged, because they are normal in release builds.
- Signatures cover common packers only. Extend `signatures.py` to add more.
- .NET obfuscator detection has only been tested on synthetic data.

## Handling real samples

Analyze live malware only inside an isolated VM with networking disabled.
The test suite only uses harmless files. See `tests/fixtures/README.md`.

## Development

```sh
uv sync --all-extras
uv run ruff check src tests
uv run pytest
uv run python -m furoshiki --help
```

Tests live in `tests/`: `builders/` generates inert synthetic PE / ELF / APK
files, `fixtures/<format>/` holds real benign samples, and `helpers.py` has
shared paths and helpers. CI runs ruff and the tests on Python 3.10, 3.12 and 3.13.
