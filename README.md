<p align="center">
  <img src="docs/images/hero.webp" alt="furoshiki in brush lettering beside a wave-patterned indigo bundle and a vermilion sun" width="100%">
</p>

<h1 align="center">furoshiki 風呂敷</h1>

<p align="center">
  <b>See how an executable is wrapped, without unwrapping it.</b><br>
  A static packer and obfuscation detector for Windows, Linux, macOS, Android and iOS files.
</p>

<p align="center">
  <a href="https://github.com/qusamulab/furoshiki/actions/workflows/ci.yml"><img src="https://github.com/qusamulab/furoshiki/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI status"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-3b5bdb" alt="Python 3.10 or later">
</p>

<p align="center">
  <b>English</b> · <a href="README.ja.md">日本語</a>
</p>

A *furoshiki* is a Japanese wrapping cloth. Like a cloth around a parcel, a packer
can hide the contents of an executable. furoshiki checks clues such as section names
and header markers without running or unpacking the executable.

- **Five formats:** PE, ELF, Mach-O (thin and universal), APK and IPA
- **Explained scores:** every point comes from a named rule with its evidence
- **Built for pipelines:** JSON Lines, SARIF, exit codes, baselines and a GitHub Action
- **Useful for hunting:** generates YARA rules for files that share a packer
- **Ready for assistants:** a read-only MCP server restricted to the folders you choose

## Quick start

You need [uv](https://docs.astral.sh/uv/). Run it once without installing:

```sh
uvx --from git+https://github.com/qusamulab/furoshiki furoshiki sample.exe
```

Or install the `furoshiki` command:

```sh
uv tool install git+https://github.com/qusamulab/furoshiki
furoshiki -r ./samples
```

### Compare the same file before and after packing

From the repository root, scan the [test executable](tests/fixtures/README.md) alongside
its UPX-packed copy. Here's an excerpt from the output.

```sh
furoshiki tests/fixtures/pe/cli-64.exe tests/fixtures/pe/cli-64.upx.exe
```

```text
CLEAN        0  tests/fixtures/pe/cli-64.exe  · PE 64-bit
PACKED     100  tests/fixtures/pe/cli-64.upx.exe  · PE 64-bit · UPX
   +45  FR002  Entry point matches packer stub         UPX pattern: 53 56 57 55 48 8D 35
   +40  FR001  Known packer section name               UPX section(s): UPX0, UPX1
```

Packing the same program with UPX takes its score from 0 to 100.
The [score](#reading-the-score) measures evidence of packing. It cannot tell you
whether a file is safe to run.

## Common tasks

| I want to... | Command |
|--------------|---------|
| See sections, hashes and full details | `furoshiki sample.exe -v` |
| Show only suspicious and packed files | `furoshiki -r ./samples --only-flagged` |
| Share a report | `furoshiki -r ./samples -f html -o report.html` |
| Look inside a ZIP or TAR | `furoshiki --archives bundle.zip` |
| Fail a build if a file looks packed | `furoshiki -r dist/ --fail-score 60` |
| Fail only if something got worse | `furoshiki -r dist/ --baseline old.jsonl --fail-on-new` |
| Hunt for similar files | `furoshiki -r ./samples -f yara -o hunt.yar` |
| Understand a rule | `furoshiki --explain FR002` |
| Upload files in a local web page | `furoshiki --web` |

Add `--lang ja` for Japanese text and HTML reports. The [usage guide](docs/usage.md)
covers every option, configuration files, custom rules and the allow list.

### HTML report

One self-contained file with no JavaScript and no external resources.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/report-dark.webp">
  <img src="docs/images/report-light.webp" alt="HTML report with verdict counts and a table of scanned files, scores and packers">
</picture>

## Reading the score

Every rule that fires adds points, up to 100.

| Score | Verdict | Meaning |
|-------|---------|---------|
| 0–29 | `clean` | Little or no sign of packing |
| 30–59 | `suspicious` | Some signs; worth a closer look |
| 60–100 | `packed` | Strong signs that the contents are hidden |

**A high score does not prove malice, and a clean verdict does not prove safety.**
Legitimate software is packed too. Installers and one-file apps often score higher, so
recognized tools such as NSIS and PyInstaller are named in the report.
See [scoring and rules](docs/rules.md) for every check and the known limitations.

## GitHub Actions

Scan build output on a Linux runner and send the results to code scanning. The upload
step needs `security-events: write`.

```yaml
- uses: qusamulab/furoshiki@main
  with:
    path: dist/
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: furoshiki.sarif
```

Pin a trusted revision instead of `@main` for real use. Inputs such as `fail-score`,
`baseline` and `config` are described in the
[usage guide](docs/usage.md#github-code-scanning).

## MCP server

Let an AI assistant answer questions such as "is anything in this folder packed?" or
"what changed between these two builds?". It needs Python 3.11 or later.

```sh
claude mcp add furoshiki -- uvx --from "furoshiki[mcp] @ git+https://github.com/qusamulab/furoshiki" \
    furoshiki-mcp --root ~/samples
```

The tools are read-only and only see files under `--root`.
See the [MCP guide](docs/mcp.md) for other clients and all tools.

## Documentation

- [Usage guide](docs/usage.md): options, configuration, output formats, CI
- [Scoring and rules](docs/rules.md): every rule, points and limitations
- [MCP server](docs/mcp.md): setup, tools and safety
- [Design and development](docs/development.md): architecture, tests, adding a format

## Safety

furoshiki only reads files, but parsing untrusted input always carries some risk. Analyze
live malware inside an isolated VM with networking disabled. The samples in this
repository are harmless.
