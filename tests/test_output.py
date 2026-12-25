"""HTML, SARIF and YARA output."""

from __future__ import annotations

import json
import shutil

import pytest

from furoshiki import analyze_file
from furoshiki.catalog import RuleInfo
from furoshiki.cli import main
from furoshiki.config import CustomRule, Policy
from furoshiki.output import html, sarif, yara
from furoshiki.output.yara import mask_operands
from furoshiki.report import Finding, Region, Report

from helpers import APK_FIXTURES, ELF_FIXTURES, PE_FIXTURES

ALL = [PE_FIXTURES / "cli-64.exe", PE_FIXTURES / "cli-32.upx.exe",
       PE_FIXTURES / "cli-64.upx.exe", ELF_FIXTURES / "ninja.elf",
       ELF_FIXTURES / "ninja.upx.elf", APK_FIXTURES / "shorty.apk"]


@pytest.fixture(scope="module")
def reports() -> list[Report]:
    return [analyze_file(p) for p in ALL]


def hostile_report() -> Report:
    evil = '<script>alert(1)</script>"\'&'
    return Report(path=f"/tmp/{evil}.exe", format="pe", sha256="ab" * 32, score=70,
                  verdict="packed", packers=[evil],
                  findings=[Finding("FR001", evil, 40, evil, packer=evil)],
                  regions=[Region(evil, 0x1000, 0x2000, 0x200, "RWX", 7.9)],
                  details={evil: evil, "entry_bytes": "53565755488d35"})


# --- HTML ------------------------------------------------------------------

def test_html_summary_and_order(reports):
    doc = html.render(reports)
    assert doc.startswith("<!doctype html>")
    assert '<label class="t-packed" for="f-packed"><b>3</b>packed</label>' in doc
    assert '<label class="t-clean" for="f-clean"><b>3</b>clean</label>' in doc
    assert '<label class="t-all" for="f-all"><b>6</b>all files</label>' in doc
    # packed files are listed (and expanded) before clean ones
    assert doc.index("cli-32.upx.exe") < doc.index("cli-64.exe<")
    assert doc.count('<details class="card v v-packed"') == 3
    assert doc.count(" open>") == 3


def test_html_overview_links_to_cards(reports):
    doc = html.render(reports)
    for i in range(len(reports)):
        assert f'href="#file-{i}"' in doc and f'id="file-{i}"' in doc


def test_html_css_only_filters(reports):
    doc = html.render(reports)
    for v in ("all", "packed", "suspicious", "clean", "error"):
        assert f'id="f-{v}"' in doc
    assert "#f-packed:checked ~ .wrap .v:not(.v-packed)" in doc


def test_html_rule_tooltips_and_entropy_threshold(reports):
    doc = html.render(reports)
    assert 'title="Entry point bytes match a packer stub"' in doc
    assert 'title="packed threshold 7.2"' in doc


def test_html_empty_state():
    assert "No files to show." in html.render([])


def test_html_escapes_untrusted_values():
    doc = html.render([hostile_report()])
    assert "<script>" not in doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in doc
    assert "<script" not in doc.lower().replace("&lt;script", "")


def test_html_has_no_external_resources_or_scripts(reports):
    doc = html.render(reports).lower()
    assert "<script" not in doc and "http://" not in doc and "https://" not in doc
    assert "content-security-policy" in doc


# --- SARIF -----------------------------------------------------------------

def test_sarif_structure(reports):
    doc = json.loads(sarif.render(reports))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert len(rule_ids) == len(set(rule_ids))
    assert {"FR001", "FR101"} <= set(rule_ids)
    for res in run["results"]:
        assert rule_ids[res["ruleIndex"]] == res["ruleId"]
        assert res["level"] in ("error", "warning", "note")
        assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert res["partialFingerprints"]["furoshiki/v1"].endswith(res["ruleId"])
    levels = {r["properties"]["verdict"]: r["level"] for r in run["results"]}
    assert levels["packed"] == "error"


def test_sarif_clean_only_has_no_results():
    clean = [analyze_file(PE_FIXTURES / "cli-64.exe")]
    assert json.loads(sarif.render(clean))["runs"][0]["results"] == []


def sarif_run(report: Report, **kwargs) -> dict:
    return json.loads(sarif.render([report], **kwargs))["runs"][0]


def test_sarif_rule_points_come_from_the_catalog():
    """FR010 scores 8 for .rsrc only, but the rule itself is worth 25."""
    local = CustomRule(RuleInfo("LOCAL1", "pe", 7, "Local"), b"MZ")
    report = Report("a.exe", "pe", "ab" * 32, 13, "clean", [],
                    [Finding("FR010", "High entropy", 8, ".rsrc"),
                     Finding("LOCAL1", "Local", 5, "x"), Finding("GONE1", "Unknown", 3, "x")])
    run = sarif_run(report, policy=Policy(rules=(local,)))
    points = {r["id"]: r["properties"]["points"] for r in run["tool"]["driver"]["rules"]}
    assert points == {"FR010": 25, "LOCAL1": 7, "GONE1": 3}
    assert "(+8;" in run["results"][0]["message"]["text"]


@pytest.mark.parametrize("path,uri", [
    ("dist/app.exe", "dist/app.exe"),
    ("my dir/a b#1%.exe", "my%20dir/a%20b%231%25.exe"),
    ("c:x.exe", "c%3Ax.exe"),
    ("日本.exe", "%E6%97%A5%E6%9C%AC.exe"),
    ("b.zip!/pe/a b.exe", "b.zip!/pe/a%20b.exe"),
    ("/tmp/a b.exe", "file:///tmp/a%20b.exe"),
])
def test_sarif_uris_are_escaped(path, uri):
    report = Report(path, "pe", "ab" * 32, 40, "suspicious", [], [Finding("FR001", "t", 40, "d")])
    location = sarif_run(report)["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == uri


# --- YARA ------------------------------------------------------------------

def test_mask_operands():
    # push rbx/rsi/rdi/rbp; lea rsi,[rip+disp32]; lea rdi,[rsi+disp32]
    code = bytes.fromhex("53565755488d3525e7ffff488dbe00800000")
    masked = mask_operands(code)
    assert masked[:7] == list(code[:7])
    assert masked[7:11] == [None] * 4
    assert masked[11:14] == list(code[11:14])
    assert masked[14:18] == [None] * 4
    assert mask_operands(bytes.fromhex("e800000000")) == [0xE8, None, None, None, None]


def test_yara_skips_clean_files(reports):
    out = yara.render(reports)
    assert out.count("\nrule ") == 3
    assert yara.render([r for r in reports if r.verdict == "clean"]).count("rule ") == 0


def test_yara_escapes_strings():
    out = yara.render([hostile_report()])
    assert '\\"' in out and "<script>" in out  # quoted safely inside a YARA string


yara_python = pytest.importorskip("yara")


def test_yara_rules_compile_and_match(reports, tmp_path):
    rules = yara_python.compile(source=yara.render(reports))
    hits = {p.name: [m.rule for m in rules.match(str(p))] for p in ALL}
    assert hits["cli-64.exe"] == [] and hits["ninja.elf"] == [] and hits["shorty.apk"] == []
    assert len(hits["cli-32.upx.exe"]) == 1
    assert len(hits["cli-64.upx.exe"]) == 1
    assert len(hits["ninja.upx.elf"]) == 1


def test_yara_rule_hunts_other_program_with_same_packer(reports):
    """A rule built from cli-64.upx.exe also flags gui-64.upx.exe (same UPX build)."""
    source = yara.render([r for r in reports if r.path.endswith("cli-64.upx.exe")])
    rules = yara_python.compile(source=source)
    assert rules.match(str(PE_FIXTURES / "gui-64.upx.exe"))
    assert not rules.match(str(PE_FIXTURES / "cli-64.exe"))


def test_yara_hostile_input_compiles():
    yara_python.compile(source=yara.render([hostile_report()]))


# --- CLI -------------------------------------------------------------------

@pytest.mark.parametrize("fmt,marker", [("html", "<!doctype html>"), ("sarif", '"2.1.0"'),
                                        ("yara", 'import "pe"')])
def test_cli_document_formats_to_file(tmp_path, fmt, marker):
    for p in ALL:
        shutil.copy(p, tmp_path / p.name)
    out = tmp_path / f"report.{fmt}"
    assert main([str(tmp_path), "-f", fmt, "-o", str(out)]) == 0
    assert marker in out.read_text(encoding="utf-8")


def test_cli_json_alias(capsys):
    main([str(PE_FIXTURES / "cli-64.exe"), "--json"])
    assert json.loads(capsys.readouterr().out)["format"] == "pe"
