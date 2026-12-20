import json
from dataclasses import replace

import pytest

from furoshiki import analyze_file
from furoshiki.cli import main
from furoshiki.config import Policy, load_config, load_rules
from furoshiki.entropy import profile
from furoshiki.output import html

from helpers import PE_FIXTURES

PLAIN = PE_FIXTURES / "cli-64.exe"
PACKED = PE_FIXTURES / "cli-64.upx.exe"


def test_parallel_order_and_cache(tmp_path, capsys):
    args = [str(PACKED), str(PLAIN), str(PACKED), "--json"]
    assert main(args) == 0
    serial = capsys.readouterr().out
    assert main([*args, "--jobs", "2", "--cache-dir", str(tmp_path)]) == 0
    assert capsys.readouterr().out == serial
    assert len(list(tmp_path.rglob("*.json"))) == 2


def test_cache_rebinds_paths_and_respects_policy(tmp_path, monkeypatch):
    target = tmp_path / "renamed"
    target.write_bytes(PLAIN.read_bytes())
    cache = tmp_path / "cache"
    first = analyze_file(PLAIN, cache_dir=cache)
    with monkeypatch.context() as patch:
        patch.setattr("furoshiki.analyzer.detect", lambda _: pytest.fail("cache miss"))
        assert analyze_file(target, cache_dir=cache) == replace(first, path=str(target))
    next(cache.rglob("*.json")).write_text("{")
    assert analyze_file(PLAIN, cache_dir=cache) == first
    mapped = analyze_file(PLAIN, cache_dir=cache, policy=Policy(entropy_map=True))
    assert len(mapped.details["entropy_map"]) == 64
    assert len(list(cache.rglob("*.json"))) == 2


def test_settings_and_local_rules(tmp_path, capsys):
    settings = tmp_path / "scan.toml"
    rules = tmp_path / "local.yml"
    rules.write_text("""
- {id: LOCAL1, format: pe, title: Magic, points: 5, hex: '4d 5a'}
- {id: LOCAL2, format: pe, title: Header, points: 7, text: MZ}
- {id: LOCAL3, format: elf, title: Skipped, points: 50, text: MZ}
""")
    settings.write_text("""
[scan]
recursive = true
exclude = ["skip/**", "*.tmp"]
rules = "local.yml"
entropy_map = true
[scoring]
suspicious = 5
packed = 12
[output]
format = "html"
lang = "ja"
""")
    root = tmp_path / "files"
    for sub in ("skip", "ok"):
        (root / sub).mkdir(parents=True)
        (root / sub / "sample").write_bytes(PLAIN.read_bytes())
    (root / "ignored.tmp").write_bytes(PLAIN.read_bytes())
    args = ["--config", str(settings)]
    assert main([*args, str(root)]) == 0
    doc = capsys.readouterr().out
    assert "パック済み 12–100" in doc and "エントロピー分布" in doc
    assert main([*args, str(root), "--json", "--no-entropy-map"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["path"] == str(root / "ok" / "sample")
    assert result["score"] == 12 and result["verdict"] == "packed"
    assert "entropy_map" not in result["details"]
    assert main([*args, "--explain", "local1"]) == 0
    assert "Magic" in capsys.readouterr().out


@pytest.mark.parametrize(
    "config",
    [
        "[scan]\njobs=0",
        "[scan]\nunknown=1",
        "[scoring]\npacked=20",
        "[scan]\nexclude=[42]",
        "[scan]\njobs=true",
    ],
)
def test_invalid_config(tmp_path, config):
    path = tmp_path / "invalid.toml"
    path.write_text(config)
    with pytest.raises(ValueError):
        load_config(path)


@pytest.mark.parametrize(
    "text",
    [
        "!!python/object:example {}",
        "- {id: FR001, format: pe, title: Magic, points: 1, text: MZ}",
        "- {id: TEST1, format: pe, title: Magic, points: 1, hex: ''}",
        "- {id: TEST1, format: pe, title: Magic, points: 1, script: test}",
    ],
)
def test_invalid_rules(tmp_path, text):
    path = tmp_path / "invalid.yml"
    path.write_text(text)
    with pytest.raises(ValueError):
        load_rules(path)


def test_profile_and_ja(capsys):
    assert profile(bytes(256) + bytes(range(256)), bins=2) == [0, 8]
    assert main([str(PACKED), "--lang", "ja", "--entropy-map"]) == 0
    out = capsys.readouterr().out
    assert "パック済み" in out and "エントロピー分布" in out
    assert "エントリポイント" in out
    assert 'lang="ja"' in html.render([], lang="ja")


def test_baseline_status_and_missing(tmp_path, capsys):
    baseline = tmp_path / "before.jsonl"
    old = [analyze_file(PACKED).to_dict(), analyze_file(PLAIN).to_dict()]
    old[0]["path"] = str(PLAIN)
    old[1]["path"] = "missing.exe"
    baseline.write_text("".join(json.dumps(r) + "\n" for r in old))
    args = [str(PLAIN), str(PACKED), "--baseline", str(baseline)]
    assert main([*args, "--json"]) == 0
    output = capsys.readouterr()
    first, second = [json.loads(line)["details"]["change"] for line in output.out.splitlines()]
    assert first == {"status": "resolved", "previous": 100, "delta": -100}
    assert second["status"] == "new"
    assert "NOT SCANNED missing.exe" in output.err
    old[0]["path"] = str(PACKED)
    old[1].update(path=str(PLAIN), sha256="0" * 64)
    baseline.write_text("".join(json.dumps(r) + "\n" for r in old))
    assert main(args) == 0
    output = capsys.readouterr().out
    assert "1 changed" in output and "1 unchanged" in output


def test_output_does_not_overwrite_input(tmp_path):
    target = tmp_path / "sample"
    target.write_bytes(PLAIN.read_bytes())
    with pytest.raises(SystemExit):
        main([str(target), "-o", str(target)])
    assert target.read_bytes() == PLAIN.read_bytes()


def test_repeat_output_in_directory(tmp_path):
    (tmp_path / "sample").write_bytes(PLAIN.read_bytes())
    report = tmp_path / "result.jsonl"
    args = [str(tmp_path), "--json", "-o", str(report)]
    assert main(args) == 0
    first = report.read_text()
    assert main(args) == 0
    assert first == report.read_text()
