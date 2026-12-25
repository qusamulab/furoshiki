"""Behavior shared by CLI and MCP batch scans."""

from __future__ import annotations

from furoshiki.baseline import compare_reports
from furoshiki.report import Report
from furoshiki.scan import BatchScan, collect_files, directory_files

from helpers import FIXTURES, PE_FIXTURES


def test_directory_order_and_symlinks(tmp_path):
    sub = tmp_path / "a"
    sub.mkdir()
    nested = sub / "z"
    plain = tmp_path / "a.txt"
    plain.touch()
    nested.touch()
    link = tmp_path / "link"
    link.symlink_to(plain)
    (tmp_path / "loop").symlink_to(tmp_path, target_is_directory=True)

    assert list(directory_files(tmp_path, recursive=False)) == [plain]
    assert list(directory_files(tmp_path, recursive=True)) == [nested, plain]
    paths = [str(link), str(tmp_path), str(tmp_path / "missing")]
    files, missing = collect_files(paths, recursive=True)
    assert files == [link, nested, plain]
    assert missing == [paths[-1]]


def test_batch_counts_hidden_unsupported_and_unreadable_files(tmp_path):
    batch = BatchScan(only_flagged=True)
    assert batch.scan(PE_FIXTURES / "cli-64.exe") is None
    assert batch.scan(FIXTURES / "README.md") is None
    error = batch.scan(tmp_path / "gone")
    assert error.verdict == "error" and error.error
    packed = batch.scan(PE_FIXTURES / "cli-64.upx.exe")
    assert packed.verdict == "packed"
    assert batch.counts == {"clean": 1, "unsupported": 1, "error": 1, "packed": 1}
    assert batch.total == 4 and batch.shown == 2
    assert batch.max_score == packed.score
    assert batch.packers == {"UPX": 1}


def test_directory_walk_does_not_visit_later_subtrees_early(tmp_path, monkeypatch):
    first = tmp_path / "a"
    first.touch()
    later = tmp_path / "b"
    later.mkdir()
    visited = []
    iterdir = type(tmp_path).iterdir

    def track(path):
        visited.append(path)
        return iterdir(path)

    monkeypatch.setattr(type(tmp_path), "iterdir", track)
    files = directory_files(tmp_path, recursive=True)
    assert next(files) == first
    assert visited == [tmp_path]
    assert list(files) == []
    assert visited == [tmp_path, later]


def test_compare_treats_read_errors_as_changes():
    clean = Report("a", "pe", "ab", 0, "clean", [], [])
    error = Report("a", "unknown", "", 0, "error", [], [], error="denied")
    for old, new, status in (
        (error, clean, "changed"),
        (clean, error, "changed"),
        (error, error, "unchanged"),
    ):
        assert compare_reports({"a": old}, {"a": new})["counts"][status] == 1
