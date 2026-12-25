"""Command-line interface, across all formats."""

from __future__ import annotations

import json
import shutil
import weakref

import pytest

from furoshiki import analyze_file
from furoshiki.cli import main

from helpers import APK_FIXTURES, ELF_FIXTURES, PE_FIXTURES


@pytest.fixture
def samples(tmp_path):
    """A directory with one file of every kind, plus a nested folder."""
    shutil.copy(PE_FIXTURES / "cli-64.exe", tmp_path / "plain.exe")
    shutil.copy(PE_FIXTURES / "cli-64.upx.exe", tmp_path / "packed.exe")
    shutil.copy(ELF_FIXTURES / "ninja.upx.elf", tmp_path / "packed.elf")
    shutil.copy(APK_FIXTURES / "shorty.apk", tmp_path / "app.apk")
    (tmp_path / "notes.txt").write_text("not a binary")
    (tmp_path / "sub").mkdir()
    shutil.copy(ELF_FIXTURES / "ninja.elf", tmp_path / "sub" / "plain.elf")
    return tmp_path


def records(capsys) -> list[dict]:
    return [json.loads(line) for line in capsys.readouterr().out.splitlines()]


def test_json_lines_for_mixed_directory(samples, capsys):
    assert main([str(samples), "--json"]) == 0
    got = {(r["format"], r["verdict"]) for r in records(capsys)}
    assert got == {("pe", "clean"), ("pe", "packed"), ("elf", "packed"), ("apk", "clean")}


def test_recursive_includes_subdirectories(samples, capsys):
    main([str(samples), "--json", "-r"])
    paths = {r["path"] for r in records(capsys)}
    assert str(samples / "sub" / "plain.elf") in paths
    assert not any(p.endswith(".txt") for p in paths)


def test_only_flagged_hides_clean(samples, capsys):
    main([str(samples), "--json", "--only-flagged"])
    assert {r["verdict"] for r in records(capsys)} == {"packed"}


@pytest.mark.parametrize("threshold,code", [(60, 2), (101, 0)])
def test_fail_score_exit_code(samples, threshold, code):
    assert main([str(samples), "--json", "--fail-score", str(threshold)]) == code


def test_clean_file_text_output(capsys):
    assert main([str(PE_FIXTURES / "cli-64.exe"), "--no-color", "--fail-score", "60"]) == 0
    assert capsys.readouterr().out.startswith("CLEAN")


def test_verbose_shows_details_and_regions(capsys):
    main([str(PE_FIXTURES / "cli-64.upx.exe"), "-v", "--no-color"])
    out = capsys.readouterr().out
    assert "imphash=" in out and "rich_valid=yes" in out
    assert "sections" in out and "UPX1" in out


def test_unsupported_single_file_reports_error(samples, capsys):
    assert main([str(samples / "notes.txt")]) == 0
    assert "unsupported format" in capsys.readouterr().err


# --- UX ------------------------------------------------------------------------

def test_summary_counts_everything(samples, capsys):
    main([str(samples), "-r", "--no-color", "--only-flagged"])
    out = capsys.readouterr().out
    summary = out.split("─" * 60)[-1] if "─" in out else out.split("-" * 60)[-1]
    assert "2 packed" in summary and "3 clean" in summary
    assert "1 skipped" in summary
    assert "packers: UPX" in summary
    assert "CLEAN" not in out.split(summary)[0]  # clean files hidden, but counted


def test_quiet_has_no_summary(samples, capsys):
    main([str(samples), "--no-color", "-q"])
    assert "files in" not in capsys.readouterr().out


def test_missing_path_exits_1(samples, capsys):
    assert main([str(samples / "plain.exe"), str(samples / "nope.exe"), "--no-color"]) == 1
    captured = capsys.readouterr()
    assert "nope.exe: not found" in captured.err
    assert "1 not found" in captured.out


def test_fail_score_takes_precedence_over_missing(samples):
    assert main([str(samples), "nope", "--fail-score", "60", "-q"]) == 2


def test_no_paths_is_a_usage_error(capsys):
    with pytest.raises(SystemExit) as e:
        main([])
    assert e.value.code == 2
    assert "no files or directories given" in capsys.readouterr().err


def test_explain_rule(capsys):
    assert main(["--explain", "fr002", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("FR002") and "+45 points" in out


def test_explain_unknown_rule_suggests(capsys):
    assert main(["--explain", "FR00", "--no-color"]) == 1
    assert "did you mean" in capsys.readouterr().err


def test_list_rules(capsys):
    assert main(["--list-rules", "--no-color"]) == 0
    out = capsys.readouterr().out
    assert "PE" in out and "ELF" in out and "APK" in out and "FR241" in out


def test_color_always_and_no_color_env(monkeypatch, capsys):
    target = str(PE_FIXTURES / "cli-64.upx.exe")
    main([target, "--color", "always"])
    assert "\033[" in capsys.readouterr().out
    monkeypatch.setenv("NO_COLOR", "1")
    main([target])
    assert "\033[" not in capsys.readouterr().out


def test_output_file_confirmation(samples, tmp_path, capsys):
    out = tmp_path / "r.html"
    main([str(samples), "-f", "html", "-o", str(out)])
    err = capsys.readouterr().err
    assert f"wrote {out}" in err and "(4 of 4 files)" in err


def test_help_has_examples_and_exit_codes(capsys):
    with pytest.raises(SystemExit):
        main(["--help"])
    out = capsys.readouterr().out
    assert "examples:" in out and "exit status:" in out and "60-100 packed" in out


def test_single_missing_file_has_no_summary(capsys):
    assert main(["nope.exe", "--no-color"]) == 1
    captured = capsys.readouterr()
    assert captured.out == "" and "nope.exe: not found" in captured.err


@pytest.mark.parametrize("fmt", ["text", "json"])
def test_streaming_output_releases_previous_reports(monkeypatch, capsys, fmt):
    refs = []

    def track(path, **kwargs):
        # The loop can still hold the immediately preceding result.
        if len(refs) >= 2:
            assert refs[-2]() is None
        report = analyze_file(path, **kwargs)
        refs.append(weakref.ref(report))
        return report

    monkeypatch.setattr("furoshiki.scan.analyze_file", track)
    assert main([str(PE_FIXTURES), "-f", fmt, "--only-flagged"]) == 0
    assert capsys.readouterr().out
    assert len(refs) > 1
    assert all(ref() is None for ref in refs)


def test_options_between_paths(capsys):
    paths = [str(PE_FIXTURES / "cli-64.exe"), str(PE_FIXTURES / "cli-32.exe")]
    assert main([paths[0], "--json", paths[1], "-q"]) == 0
    assert [r["path"] for r in records(capsys)] == paths


@pytest.mark.parametrize("before", [[], ["--json"], ["plain.exe", "--json"]])
def test_double_dash_ends_options(samples, monkeypatch, capsys, before):
    monkeypatch.chdir(samples)
    shutil.copy("plain.exe", "-v")
    assert main([*before, "--", "-v"]) == 0
    out = capsys.readouterr().out
    assert "-v" in out and "sha256 " not in out  # scanned as a file, not read as --verbose
