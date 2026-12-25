# furoshiki 風呂敷

A *furoshiki* is a Japanese wrapping cloth. Packers wrap an executable the
same way, hiding what is inside. **furoshiki** looks at how a file is wrapped
and tells you whether its contents are being hidden, without ever unwrapping it.

It is a static packer / obfuscation detector for **Windows PE**,
**Linux ELF**, **macOS Mach-O** (thin and universal), **Android APK**
and **iOS IPA** files. It never executes, loads or installs a sample. Optional archive
scans read members in memory.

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

## Batch scans and comparison

```sh
uv run furoshiki -r dist/ --jobs 4 --cache --json -o before.jsonl
uv run furoshiki -r dist/ --baseline before.jsonl --entropy-map --lang ja
uv run furoshiki --archives bundle.tar.gz -f html --entropy-map -o report.html
uv run furoshiki --web --port 8765 --lang ja --entropy-map
```

- `-j` / `--jobs` starts 1–32 worker processes, default 1. Results preserve input
  order. Each worker can hold a full file in memory. Start small for large files.
- `--cache` stores JSON reports under `~/.cache/furoshiki`. `--cache-dir DIR`
  enables a custom location. Use a private, trusted directory separate from
  samples. Cache keys include SHA-256, scanner version, scoring thresholds,
  custom rules and entropy settings. A hit still reads the file to hash it.
  Delete the directory to clear the cache. Reports may contain sensitive metadata.
- `--baseline FILE` reads a previous JSON Lines scan. Use the same input paths
  and working directory. Capture the baseline without `--only-flagged`.
  A new path is **new**, a flagged file that becomes clean is **resolved**,
  and a change to hash, score or verdict is **changed**. Other files are
  **unchanged**. JSON includes `details.change` with status, previous score and
  delta. Paths absent from this scan are listed separately as `NOT SCANNED`
  because a file can be removed, excluded or unsupported. With non-text output
  the summary goes to stderr. `--quiet` suppresses it.
- `--fail-on-new` with `--baseline` exits 2 only for flagged files that are new or
  score higher than before, so known findings do not fail every build. Add
  `--fail-score N` to ignore new files below N. Paths identify files, so a renamed
  file counts as new.
- `--disable RULE` (repeatable) ignores a rule in every report. See
  [Tuning](#tuning-false-positives) for the configuration file and the allow list.
- `--entropy-map` computes Shannon entropy across up to 64 consecutive ranges
  covering the whole file. Text shows a sparkline, HTML shows a chart with a
  7.2-bit marker, and JSON includes `details.entropy_map`. This does not add points.
- `--lang ja` localizes verdicts, finding titles, headings and summaries in text
  and HTML. Technical evidence, metadata keys, CLI diagnostics and machine-readable
  formats retain their original language. The default is `en`.
- PE reports include `details.authenticode` with embedded PKCS#7 certificate
  subjects, issuers, serial numbers and expiration dates when readable.
  Certificate presence alone establishes neither file integrity nor publisher
  trust. The scanner does not validate signatures, chains or revocation.

### Archives

`--archives` enables one level of ZIP (stored or deflated), TAR and gzip TAR.
Members are analyzed in memory and labeled `archive!/member`. APKs and IPAs are
analyzed as applications first. Embedded archives are not traversed. Links are skipped.
Invalid paths, duplicate names, encrypted ZIP members and exceeded limits
produce an error for the archive. Limits are 512 entries, 32 MiB per member
and 128 MiB in total, including expanded TAR data for gzip. Regular input
files are capped at 256 MiB. APK and IPA parsing use their own entry and read budgets.

### Local web interface

Start `furoshiki --web` and open the printed loopback URL. Choose a file up
to 32 MiB and select English or Japanese. Each upload is analyzed in memory
on the same computer. The server accepts no filesystem paths and disables
the report cache. Use `--archives` for archive uploads. Stop with Ctrl+C.
The server is single-user. Keep it local and use an isolated machine for
untrusted samples.

### Configuration and custom rules

Supply a trusted file explicitly with `--config furoshiki.toml`. CLI options
override TOML values. Repeat `--exclude` to add patterns matched against
relative paths or basenames. Boolean flags also accept their negative form,
for example `--no-cache` and `--no-recursive`.

```toml
[scan]
recursive = true
jobs = 4
exclude = ["node_modules/**", ".git/**", "*.tmp"]
cache = true
archives = false
entropy_map = true
rules = "rules.yml"

[scoring]
suspicious = 30
packed = 60

[output]
format = "html"
lang = "ja"
```

Rules are relative to the TOML file. You can also use `--rules rules.yml`
directly. YAML accepts a list of up to 128 rules. Each rule matches one
literal UTF-8 `text` or `hex` byte pattern (1–4096 bytes) once per file,
and contributes 1–100 points. Use unique uppercase IDs and a format of
`pe`, `elf`, `macho`, `apk` or `ipa`. Configured rules appear in `--list-rules`
and `--explain`. No scripts or expressions are evaluated.

```yaml
- id: LOCAL001
  format: pe
  title: Internal test build marker
  points: 5
  text: "EXAMPLE-TEST-BUILD"
- id: LOCAL002
  format: macho
  title: Internal lab marker
  points: 5
  hex: "4c 41 42 2d 44 45 4d 4f"
```

### Tuning false positives

```toml
[scoring]
disable = ["FR051", "FR070"]

[[allow]]
sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
reason = "In-house installer, reviewed 2026-12"
```

- A disabled rule adds no findings and no points. Unknown IDs are an error.
  FR230 still scores native libraries with every built-in ELF rule.
- An allowed file keeps its score, verdict and findings, plus the reason in
  `details.allowed`. It never triggers `--fail-score` or `--fail-on-new`, is
  hidden by `--only-flagged`, gets no YARA rule, and is marked as suppressed in
  SARIF. The entry matches the exact content, so a modified file is reported again.
- Keep the configuration file out of the scanned directory and review changes to
  it, because an entry can hide a malicious file.

## Output formats

| `-f` | output | notes |
|------|--------|-------|
| `text` (default) | One block per file | `-v` adds details and the section / segment table |
| `json` (`--json`) | JSON Lines, one `Report` per line | Streamed; see [JSON output](#json-output) |
| `html` | A single self-contained page | Summary tiles that filter by verdict, an overview table linking to each file, findings with rule descriptions on hover, and entropy bars with the 7.2 threshold marked. Light / dark / print layouts. No JavaScript (filters are pure CSS), no external resources, and every value from the scanned files is HTML-escaped |
| `sarif` | SARIF 2.1.0 | One result per finding. Level is `error` / `warning` / `note` for packed / suspicious / clean files. Results carry a stable `partialFingerprints` value, because binaries have no lines to hash |
| `yara` | YARA rules for packed / suspicious files | See below |

### YARA hunting rules

`-f yara` writes one rule per distinct flagged file. Each rule matches the exact file
(sha256) **or** files that share its packer shape:

- **PE:** entry-point bytes, plus either the same imphash or the same set of section names
- **ELF:** entry-point bytes, plus the same number of program headers
- **Mach-O:** for a thin binary with an identified packer, the stub's entry-point
  bytes plus the same number and size of load commands. Otherwise exact SHA-256 only
- **APK and IPA:** exact SHA-256 only

Entry-point operands that change between builds (`call` / `jmp` targets,
immediates, RIP-relative and displacement operands) are replaced with `??`.
For example, a rule generated from one UPX-packed program also matches a
different program packed with the same UPX version. Review hits before acting on them.

### GitHub code scanning

Use the bundled composite action on a Linux runner after checkout and build.
The action installs the scanner in a temporary environment with Python 3.12.
Use a trusted revision for the action and its optional `config` input. The
upload step needs `security-events: write`. To fail the scan step at a
threshold, set the optional `fail-score` input. To fail only on regressions,
pass a previous JSON Lines report as `baseline` and set `fail-on-new: 'true'`.

```yaml
- uses: qusamulab/furoshiki@main
  with:
    path: dist/
    jobs: '4'
    format: sarif
    output: furoshiki.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: furoshiki.sarif
```

Files that are not PE, ELF, Mach-O, APK or IPA are skipped and counted in the summary.

Example output (colour and score bars appear when writing to a terminal):

```
PACKED     100 ██████████  pe/cli-64.upx.exe  · PE 64-bit · UPX
   +45  FR002  Entry point matches packer stub         UPX pattern: 53 56 57 55 48 8D 35
   +40  FR001  Known packer section name               UPX section(s): UPX0, UPX1
   +30  FR003  Packer marker in header                 found b'UPX!'
   ...
CLEAN        0 ░░░░░░░░░░  pe/cli-64.exe  · PE 64-bit
────────────────────────────────────────────────────────────
9 files in 0.1s · 4 packed · 4 clean · 1 skipped (not PE/ELF/Mach-O/APK/IPA)
packers: UPX ×4
```

- On a terminal, long details are shortened to fit; `-v` shows them in full,
  plus the sha256, format details and the section / segment table.
- Large scans show a `scanning 12/340` progress line on stderr. `-q` turns off
  the progress line and the summary.
- `--color auto|always|never` (default `auto`). `NO_COLOR` is honoured.
- `--list-rules` lists every rule; `--explain FR002` describes one.

Exit status: `0` scan finished, `1` a path was missing or a file could not be
read, `2` `--fail-score` or `--fail-on-new` was triggered (takes precedence over 1).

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
| `scan_file(path, entropy_map=null, archives=null)` | Full report for one file, or one report per archive member |
| `scan_directory(path, recursive=false, only_flagged=true, max_files=200)` | Counts per verdict plus reports, highest score first |
| `compare_scans(before, after, recursive=true, max_files=200)` | What changed between two files or two directories |
| `list_rules(format=null)` | Every rule with its format and points |
| `explain_rule(rule_id)` | What one rule checks |
| `generate_yara(paths, include_clean=false)` | YARA hunting rules for the given files |

Pass `--config furoshiki.toml` when starting the MCP server to share scoring,
custom rules, entropy, directory recursion, exclusions, archives and jobs
with the CLI. The server ignores CLI output and cache settings. Archive
support applies to directory scans and `scan_file`, which can also turn it on
per call with `archives=true`. The file limit caps both input paths
and returned results, and `files_read` counts top-level inputs.

Safety:

- All tools are read-only and annotated as such. Files are parsed, never executed.
- Tools can only read paths under `--root` (repeatable; default is the
  directory the server starts in). Paths are resolved first, so `..` and
  symlinks cannot escape a root.
- `scan_directory` reads at most `max_files` files (hard limit 2000).
  `compare_scans` applies the same limit to each side.

## Scoring

Every rule that fires adds points. The total is capped at 100. Default verdicts follow.

| score | verdict |
|-------|---------|
| 0-29  | `clean` |
| 30-59 | `suspicious` |
| 60-100 | `packed` |

Rules that identify a specific packer or obfuscator also add its name to
`packers`.

### Installers and bundlers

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

## Design

```
file ─► formats.detect() ─┬─ PE  ─► parser ─► PEInfo  ─► rules (FR0xx) ─┐
       (magic bytes)      ├─ ELF ─► parser ─► ElfInfo ─► rules (FR1xx) ─┼─► FormatResult ─► Report
                          ├─ Mach-O ► parser ► Slice[] ► rules (FR3xx) ─┤
                          ├─ APK ─► parser ─► ApkInfo ─► rules (FR2xx) ─┤    (score, verdict)
                          │                       └─ lib/*.so go through the ELF format
                          └─ IPA ─► parser ─► IpaInfo ─► rules (FR4xx) ─┘
                                                  └─ binaries go through the Mach-O rules
```

```
src/furoshiki/
├── arguments.py      # CLI option definitions
├── config.py         # TOML settings, YAML rules and scoring policy
├── baseline.py       # path-based JSON Lines comparison
├── cache.py          # content-addressed report storage
├── archives.py       # bounded archive member reads
├── web.py            # loopback upload server and upload.html
├── cli.py            # arguments, progress, output selection and CI exit codes
├── scan.py           # file discovery, batch analysis, filtering and counts
├── analyzer.py       # detect format, run it, score findings into a Report
├── report.py         # Finding, Region, Report, scoring and verdict thresholds
├── catalog.py        # rule descriptions and default points used by all detectors
├── mcp_server.py     # MCP server (furoshiki-mcp)
├── entropy.py        # Shannon entropy
├── errors.py         # UnsupportedFormatError
├── output/           # text, json, html (styled by report.css), sarif, yara writers
└── formats/
    ├── base.py       # Format protocol, FormatResult, shared thresholds
    ├── bundlers.py   # installer and application bundler names (not scored)
    ├── pe/           # parser (pefile), model, rules, signatures, rich (Rich header)
    ├── elf/          # dependency-free parser (32/64-bit, LE/BE), model, rules
    ├── macho/        # thin and universal parser, slice model, rules
    ├── zipfiles.py   # bounded ZIP reads shared by apk/ and ipa/
    ├── apk/          # ZIP parser (size-capped), model, dex, rules, signatures
    └── ipa/          # ZIP parser (size-capped), model, rules
```

Each format package exposes one object with `matches(data)` and
`analyze(data)`. Rules are pure functions `Info -> list[Finding]`, so every
heuristic can be unit-tested on a hand-built model without real binaries.

Detectors use `catalog.finding()` to apply the same default points shown by
`--list-rules`. A rule can reduce its score for weaker evidence, such as
high entropy confined to a PE resource section.

The CLI and MCP directory tool share `BatchScan`. It counts files before
applying the clean-file filter. Text and JSON output stream each report
immediately. HTML, SARIF and YARA collect the visible reports first.

### Adding a format

1. Create `formats/<name>/` with a parser, model, rules and an object that has
   `name`, `matches()` and `analyze()` (see `formats/elf/__init__.py`).
2. Add it to `FORMATS` in `formats/__init__.py`.
3. Register the rules in `catalog.py` and document them in the tables below.
4. Add fixtures under `tests/fixtures/<name>/` and a builder under `tests/builders/`.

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
