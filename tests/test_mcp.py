"""MCP server: tools, root sandboxing and a real stdio round trip."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
import zipfile

import pytest

pytest.importorskip("mcp")

from mcp import Client, StdioServerParameters  # noqa: E402

from furoshiki.catalog import RULES  # noqa: E402
from furoshiki.config import Settings  # noqa: E402
from furoshiki.mcp_server import create_server  # noqa: E402

from helpers import FIXTURES, PE_FIXTURES  # noqa: E402


def run(coro):
    return asyncio.run(coro)


async def call(server, tool: str, args: dict):
    async with Client(server) as c:
        return await c.call_tool(tool, args)


def payload(result):
    assert not result.is_error, result.content[0].text
    return json.loads(result.content[0].text)


@pytest.fixture
def server():
    return create_server([FIXTURES])


def test_lists_all_tools_as_read_only(server):
    async def go():
        async with Client(server) as c:
            return (await c.list_tools()).tools

    tools = run(go())
    assert {t.name for t in tools} == {
        "scan_file",
        "scan_directory",
        "compare_scans",
        "list_rules",
        "explain_rule",
        "generate_yara",
    }
    assert all(t.annotations.read_only_hint for t in tools)
    assert all(t.description for t in tools)


def test_scan_file_relative_to_root(server):
    r = payload(run(call(server, "scan_file", {"path": "pe/cli-64.upx.exe"})))
    assert r["verdict"] == "packed" and r["packers"] == ["UPX"]
    assert r["regions"]


def test_scan_file_absolute_path(server):
    r = payload(run(call(server, "scan_file", {"path": str(FIXTURES / "apk" / "shorty.apk")})))
    assert r["format"] == "apk" and r["verdict"] == "clean"


@pytest.mark.parametrize("path", ["/etc/passwd", "../../pyproject.toml", "~/.ssh/id_rsa"])
def test_paths_outside_root_are_rejected(server, path):
    r = run(call(server, "scan_file", {"path": path}))
    assert r.is_error
    assert "outside the allowed roots" in r.content[0].text


def test_symlink_cannot_escape_root(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    secret = tmp_path / "secret.exe"
    shutil.copy(PE_FIXTURES / "cli-64.exe", secret)
    (root / "link.exe").symlink_to(secret)
    r = run(call(create_server([root]), "scan_file", {"path": "link.exe"}))
    assert r.is_error and "outside the allowed roots" in r.content[0].text


def test_unsupported_and_missing_files(server, tmp_path):
    r = run(call(server, "scan_file", {"path": "README.md"}))
    assert r.is_error and "unsupported format" in r.content[0].text
    r = run(call(server, "scan_file", {"path": "nope.exe"}))
    assert r.is_error and "not found" in r.content[0].text


def test_scan_directory_counts_and_filters(server):
    r = payload(run(call(server, "scan_directory", {"path": ".", "recursive": True})))
    assert r["counts"]["packed"] == 4
    assert r["counts"]["clean"] == 4
    assert r["counts"]["unsupported"] == 1  # README.md
    assert {d["verdict"] for d in r["reports"]} == {"packed"}
    assert all("regions" not in d for d in r["reports"])
    scores = [d["score"] for d in r["reports"]]
    assert scores == sorted(scores, reverse=True)


def test_scan_directory_max_files(server):
    r = payload(
        run(call(server, "scan_directory", {"path": "pe", "max_files": 2, "only_flagged": False}))
    )
    assert r["files_read"] == 2 and r["truncated"] is True


def test_list_and_explain_rules(server):
    rules = payload(run(call(server, "list_rules", {"format": "elf"})))["rules"]
    assert rules and all(r["format"] == "elf" for r in rules)
    info = payload(run(call(server, "explain_rule", {"rule_id": "fr002"})))
    assert info["id"] == "FR002" and info["points"] == RULES["FR002"].points
    assert run(call(server, "explain_rule", {"rule_id": "FR999"})).is_error


def test_generate_yara(server):
    r = run(call(server, "generate_yara", {"paths": ["pe/cli-64.upx.exe", "pe/cli-64.exe"]}))
    assert not r.is_error
    text = r.content[0].text
    assert text.count("\nrule ") == 1 and 'import "pe"' in text


def test_stdio_round_trip():
    """Launch the real entry point as a subprocess and talk MCP over stdio."""
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "furoshiki.mcp_server", "--root", str(FIXTURES)],
        env={"PYTHONPATH": os.pathsep.join(sys.path)},
    )

    async def go():
        async with Client(params) as c:
            return await c.call_tool("scan_file", {"path": "elf/ninja.upx.elf"})

    r = payload(run(go()))
    assert r["format"] == "elf" and r["verdict"] == "packed"


def test_directory_limit_counts_hidden_files_and_only_truncates_with_more(tmp_path):
    (tmp_path / "a.txt").touch()
    shutil.copy(PE_FIXTURES / "cli-64.exe", tmp_path / "b.exe")
    server = create_server([tmp_path])
    args = {"path": ".", "max_files": 2}
    result = payload(run(call(server, "scan_directory", args)))
    assert result["files_read"] == 2 and not result["truncated"]
    assert result["reports"] == []
    assert result["counts"] == {
        "packed": 0,
        "suspicious": 0,
        "clean": 1,
        "error": 0,
        "unsupported": 1,
    }
    shutil.copy(PE_FIXTURES / "cli-64.upx.exe", tmp_path / "c.exe")
    limited = payload(run(call(server, "scan_directory", args)))
    assert limited == {**result, "truncated": True}


def test_mcp_config_and_entropy(tmp_path):
    from furoshiki.config import load_config

    (tmp_path / "rules.yml").write_text(
        "- {id: LOCAL, format: pe, title: Header, points: 7, text: MZ}"
    )
    config = tmp_path / "settings.toml"
    config.write_text('[scan]\nrules="rules.yml"\nexclude=["*.upx.exe"]\n[scoring]\nsuspicious=5')
    configured = create_server([PE_FIXTURES], load_config(config))
    result = payload(
        run(call(configured, "scan_file", {"path": "cli-64.exe", "entropy_map": True}))
    )
    assert result["verdict"] == "suspicious" and len(result["details"]["entropy_map"]) == 64
    info = payload(run(call(configured, "explain_rule", {"rule_id": "LOCAL"})))
    assert info["points"] == 7
    directory = payload(run(call(configured, "scan_directory", {"path": "."})))
    assert directory["counts"]["suspicious"] == 2 and directory["files_read"] == 2


def test_scan_file_reads_archive_members(tmp_path):
    archive = tmp_path / "build.zip"
    with zipfile.ZipFile(archive, "w") as z:
        z.write(PE_FIXTURES / "cli-64.exe", "a/plain.exe")
        z.write(PE_FIXTURES / "cli-64.upx.exe", "a/packed.exe")
        z.writestr("notes.txt", "hello")
    shutil.copy(PE_FIXTURES / "cli-64.exe", tmp_path / "plain.exe")
    (tmp_path / "broken.zip").write_bytes(b"PKbroken")
    server = create_server([tmp_path])
    assert run(call(server, "scan_file", {"path": "build.zip"})).is_error
    r = payload(run(call(server, "scan_file", {"path": "build.zip", "archives": True})))
    assert r["counts"] == {"packed": 1, "suspicious": 0, "clean": 1, "error": 0}
    assert [d["path"].split("!/")[1] for d in r["reports"]] == ["a/packed.exe", "a/plain.exe"]
    single = payload(run(call(server, "scan_file", {"path": "plain.exe", "archives": True})))
    assert single["verdict"] == "clean" and "regions" in single
    assert run(call(server, "scan_file", {"path": "broken.zip", "archives": True})).is_error
    apk = create_server([FIXTURES], Settings(archives=True))
    assert payload(run(call(apk, "scan_file", {"path": "apk/shorty.apk"})))["format"] == "apk"


@pytest.fixture
def builds(tmp_path):
    old, new = tmp_path / "old", tmp_path / "new"
    plain, packed = PE_FIXTURES / "cli-64.exe", PE_FIXTURES / "cli-64.upx.exe"
    for root, files in (
        (old, {"same": plain, "worse": plain, "better": packed, "gone": packed}),
        (new, {"same": plain, "worse": packed, "better": plain, "added": plain}),
    ):
        (root / "bin").mkdir(parents=True)
        for name, source in files.items():
            shutil.copy(source, root / "bin" / name)
    return create_server([tmp_path])


def test_compare_directories(builds):
    r = payload(run(call(builds, "compare_scans", {"before": "old", "after": "new"})))
    assert r["counts"] == {"new": 1, "removed": 1, "resolved": 1, "changed": 1, "unchanged": 1}
    assert not r["truncated"]
    changes = {c["path"]: c for c in r["changes"]}
    assert r["changes"][0]["path"] == "bin/worse"
    assert changes["bin/worse"]["delta"] == 100 and "FR002" in changes["bin/worse"]["added_rules"]
    assert changes["bin/worse"]["after"]["packers"] == ["UPX"]
    assert changes["bin/better"]["status"] == "resolved"
    assert changes["bin/gone"]["after"] is None and changes["bin/added"]["before"] is None
    limited = payload(
        run(call(builds, "compare_scans", {"before": "old", "after": "new", "max_files": 1}))
    )
    assert limited["truncated"]


def test_compare_files_and_errors(builds):
    args = {"before": "old/bin/worse", "after": "new/bin/worse"}
    r = payload(run(call(builds, "compare_scans", args)))
    assert [c["status"] for c in r["changes"]] == ["changed"]
    for before, after in (("old", "new/bin/same"), ("old", "/etc"), ("old", "missing")):
        assert run(call(builds, "compare_scans", {"before": before, "after": after})).is_error
