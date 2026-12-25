# Usage guide

See the [README](../README.md) for a quick start.

## Commands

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

## Exit status

| status | meaning |
|--------|---------|
| `0` | The scan finished |
| `1` | A path was missing or a file could not be read |
| `2` | `--fail-score` or `--fail-on-new` was triggered (takes precedence over 1) |

## Archives

`--archives` enables one level of ZIP (stored or deflated), TAR and gzip TAR.
Members are analyzed in memory and labeled `archive!/member`. APKs and IPAs are
analyzed as applications first. Embedded archives are not traversed. Links are skipped.
Invalid paths, duplicate names, encrypted ZIP members and exceeded limits
produce an error for the archive. Limits are 512 entries, 32 MiB per member
and 128 MiB in total, including expanded TAR data for gzip. Regular input
files are capped at 256 MiB. APK and IPA parsing use their own entry and read budgets.

## Local web interface

Start `furoshiki --web` and open the printed loopback URL. Choose a file up
to 32 MiB and select English or Japanese. Each upload is analyzed in memory
on the same computer. The server accepts no filesystem paths and disables
the report cache. Use `--archives` for archive uploads. Stop with Ctrl+C.
The server is single-user. Keep it local and use an isolated machine for
untrusted samples.

## Configuration and custom rules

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

Files that are not PE, ELF, Mach-O, APK or IPA are skipped and counted in the summary.

### Text output

- On a terminal, long details are shortened to fit; `-v` shows them in full,
  plus the sha256, format details and the section / segment table.
- Large scans show a `scanning 12/340` progress line on stderr. `-q` turns off
  the progress line and the summary.
- `--color auto|always|never` (default `auto`). `NO_COLOR` is honoured.
- `--list-rules` lists every rule; `--explain FR002` describes one.

With `-v`, the output also includes the sha256 and the section (PE) or LOAD
segment (ELF) table. For PE it adds imphash, Rich header validity and whether
the file is a .NET assembly. For ELF it adds the machine, bitness, interpreter
and section header count. For APK it adds the entry count, classes per DEX file
and the number of native libraries and assets.

### JSON output

Each line is one `Report`:

```json
{"path": "...", "format": "pe", "sha256": "...", "score": 100, "verdict": "packed",
 "packers": ["UPX"], "findings": [{"rule_id": "FR002", "title": "...", "score": 45,
 "detail": "...", "packer": "UPX"}], "regions": [{"name": "UPX1", "perms": "RWX", ...}],
 "details": {"bits": 64, "imphash": "...", "rich_valid": true, "dotnet": false},
 "error": null}
```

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

## GitHub code scanning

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
