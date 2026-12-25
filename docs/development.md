# Design and development

[← README](../README.md)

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

## Adding a format

1. Create `formats/<name>/` with a parser, model, rules and an object that has
   `name`, `matches()` and `analyze()` (see `formats/elf/__init__.py`).
2. Add it to `FORMATS` in `formats/__init__.py`.
3. Register the rules in `catalog.py` and document them in [rules.md](rules.md).
4. Add fixtures under `tests/fixtures/<name>/` and a builder under `tests/builders/`.

## Development

```sh
uv sync --all-extras
uv run ruff check src tests
uv run pytest
uv run python -m furoshiki --help
```

Tests live in `tests/`: `builders/` generates inert synthetic files
for every format, `fixtures/<format>/` holds real benign samples, and `helpers.py` has
shared paths and helpers. CI runs ruff and the tests on Python 3.10, 3.12 and 3.13.

## Handling real samples

Analyze live malware only inside an isolated VM with networking disabled.
The test suite only uses harmless files. See
[`tests/fixtures/README.md`](../tests/fixtures/README.md).
