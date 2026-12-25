# MCP server

[← README](../README.md)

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
