import io
import json
import tarfile
import zipfile

import pytest

from furoshiki import archives
from furoshiki.cli import main
from furoshiki.scan import ScanOptions, scan_data

from helpers import APK_FIXTURES, PE_FIXTURES

SAMPLE = (PE_FIXTURES / "cli-64.upx.exe").read_bytes()


def zipped(name, content=SAMPLE):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, content)
    return buf.getvalue()


def test_archive_opt_in_and_apk_priority(tmp_path, capsys):
    path = tmp_path / "a.zip"
    path.write_bytes(zipped("folder/app.exe"))
    assert main([str(path), "--json"]) == 0
    assert not capsys.readouterr().out
    assert main([str(path), "--archives", "--json", "--fail-score", "60"]) == 2
    assert json.loads(capsys.readouterr().out)["path"] == str(path) + "!/folder/app.exe"
    assert not (tmp_path / "folder").exists()
    args = [str(APK_FIXTURES / "shorty.apk"), "--archives", "--json"]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["format"] == "apk"


@pytest.mark.parametrize("mode", ["w", "w:gz"])
def test_tar_ignores_links_and_nested_archives(mode):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as archive:
        for name, content in [("app", SAMPLE), ("nested.zip", zipped("a"))]:
            item = tarfile.TarInfo(name)
            item.size = len(content)
            archive.addfile(item, io.BytesIO(content))
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/elsewhere"
        archive.addfile(link)
    reports = scan_data(buf.getvalue(), "a.tar", ScanOptions(archives=True))
    assert [r.path for r in reports] == ["a.tar!/app"]


@pytest.mark.parametrize("name", ["../app", "/app", "x/../../app", "C:\\app"])
def test_unsafe_names(name):
    with pytest.raises(ValueError):
        list(archives.members(zipped(name)))


def test_limits_and_malformed_input(monkeypatch):
    monkeypatch.setattr(archives, "MAX_MEMBER", 10)
    with pytest.raises(ValueError):
        list(archives.members(zipped("a")))
    with pytest.raises(ValueError):
        list(archives.members(b"PKbroken"))


def test_apk_total_read_budget(monkeypatch):
    from furoshiki import UnsupportedFormatError, analyze_file
    from furoshiki.formats.apk import parser

    monkeypatch.setattr(parser, "MAX_TOTAL_READ", 10)
    with pytest.raises(UnsupportedFormatError, match="budget"):
        analyze_file(APK_FIXTURES / "shorty.apk")
