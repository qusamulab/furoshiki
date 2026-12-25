"""Disabled rules, the allow list and failing only on regressions."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from furoshiki import analyze_file
from furoshiki.cli import main
from furoshiki.config import Allowed, Policy, load_config
from furoshiki.output import html, sarif, yara

from helpers import PE_FIXTURES, ids

PLAIN = PE_FIXTURES / "cli-64.exe"
PACKED = PE_FIXTURES / "cli-64.upx.exe"
SHA = analyze_file(PACKED).sha256
ALLOW = Policy(allow=(Allowed(SHA, "our <installer>"),))


def write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def baseline(path: Path, *rows: tuple[Path, int, str]) -> str:
    lines = [
        json.dumps({"path": str(p), "score": s, "verdict": v, "sha256": "0" * 64})
        for p, s, v in rows
    ]
    return str(write(path, "\n".join(lines) + "\n"))


def test_disabled_rule_adds_no_points(tmp_path, capsys):
    full = analyze_file(PACKED)
    policy = Policy(disable=("FR001", "FR002"))
    report = analyze_file(PACKED, policy=policy)
    assert ids(report) == ids(full) - {"FR001", "FR002"}
    assert report.score == min(100, sum(f.score for f in report.findings))
    config = write(tmp_path / "c.toml", '[scoring]\ndisable = ["fr001"]')
    args = ["--config", str(config), "--disable", "FR002"]
    assert main([*args, str(PACKED), "--json"]) == 0
    assert "FR001" not in (out := capsys.readouterr().out) and "FR002" not in out
    assert main([*args, "--list-rules"]) == 0
    assert capsys.readouterr().out.count("(disabled)") == 2


@pytest.mark.parametrize(
    "text",
    [
        '[scoring]\ndisable = ["FR999"]',
        "[scoring]\ndisable = [1]",
        "allow = 1",
        '[[allow]]\nsha256 = "ab"\nreason = "x"',
        f'[[allow]]\nsha256 = "{SHA}"',
        f'[[allow]]\nsha256 = "{SHA}"\nreason = " "',
        f'[[allow]]\nsha256 = "{SHA}"\nreason = "a"\n'
        f'[[allow]]\nsha256 = "{SHA.upper()}"\nreason = "b"',
    ],
)
def test_invalid_policy(tmp_path, text):
    with pytest.raises(ValueError):
        load_config(write(tmp_path / "c.toml", text))


def test_unknown_disabled_rule_is_a_usage_error(capsys):
    with pytest.raises(SystemExit):
        main(["--disable", "FR999", str(PLAIN)])
    assert "FR999" in capsys.readouterr().err


def test_allowed_file_keeps_its_evidence_but_does_not_fail(tmp_path, capsys):
    config = write(
        tmp_path / "c.toml", f'[[allow]]\nsha256 = "{SHA.upper()}"\nreason = "our installer"'
    )
    args = ["--config", str(config), str(PACKED), str(PLAIN), "--fail-score", "60"]
    assert main([*args, "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "PACKED" in out and "allowed: our installer" in out and "1 allowed" in out
    assert main([*args, "--only-flagged", "--json"]) == 0
    assert capsys.readouterr().out == ""
    changed = tmp_path / "changed.exe"
    changed.write_bytes(PACKED.read_bytes() + b"\0")
    assert main([*args, str(changed), "-q"]) == 2


def test_allowed_file_in_documents():
    report = analyze_file(PACKED, policy=ALLOW)
    results = json.loads(sarif.render([report]))["runs"][0]["results"]
    assert all(r["suppressions"][0]["justification"] == "our <installer>" for r in results)
    assert "suppressions" not in sarif.render([analyze_file(PACKED)])
    assert "rule furoshiki" not in yara.render([report])
    assert "rule furoshiki" in yara.render([report], include_clean=True)
    doc = html.render([report], lang="ja")
    assert "許可済み" in doc and "our &lt;installer&gt;" in doc and "<installer>" not in doc


def test_fail_on_new(tmp_path):
    def run(*rows, extra=()):
        old = baseline(tmp_path / "old.jsonl", *rows)
        return main([str(PACKED), str(PLAIN), "-q", "--baseline", old, "--fail-on-new", *extra])

    known = (PLAIN, 0, "clean")
    assert run((PACKED, 100, "packed"), known) == 0
    assert run((PACKED, 40, "suspicious"), known) == 2
    assert run(known) == 2
    assert run((PACKED, 100, "packed")) == 0  # a new clean file is fine
    assert run((PACKED, 40, "suspicious"), known, extra=["--fail-score", "101"]) == 0
    assert run((PACKED, 100, "packed"), known, extra=["--fail-score", "0"]) == 0
    allow = write(tmp_path / "c.toml", f'[[allow]]\nsha256 = "{SHA}"\nreason = "ok"')
    assert run(known, extra=["--config", str(allow)]) == 0


def test_fail_on_new_needs_a_baseline(capsys):
    with pytest.raises(SystemExit):
        main([str(PLAIN), "--fail-on-new"])
    assert "--baseline" in capsys.readouterr().err


def test_action_inputs_are_all_used():
    text = (Path(__file__).parent.parent / "action.yml").read_text()
    inputs = re.findall(r"^  ([a-z-]+):$", text.split("runs:")[0], re.M)
    assert {"baseline", "fail-on-new"} <= set(inputs)
    assert all(f"${{{{ inputs.{name} }}}}" in text for name in inputs)
