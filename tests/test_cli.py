import json
from pathlib import Path

import pytest

from dep_drift.cache import Client, FetchError
from dep_drift.cli import config_ignores, run
from dep_drift.report import exit_code, render, sort_rows


def row(name, behind="none", vulns=0, severity="none"):
    return {"package": name, "ecosystem": "PyPI", "current": "1.0.0",
            "latest": "2.0.0", "behind": behind, "vulns": vulns,
            "severity": severity, "ids": ["OSV-ONE"] if vulns else [],
            "fix": "unknown", "transitive": False}


def test_sort_and_exit_codes():
    rows = [row("minor", "minor"), row("major", "major"),
            row("high", vulns=1, severity="high"), row("critical", vulns=1,
            severity="critical"), row("unpinned", "unpinned")]
    assert [item["package"] for item in sort_rows(rows)] == [
        "critical", "high", "major", "minor", "unpinned"]
    assert exit_code(rows, "vuln") == 1
    assert exit_code([row("major", "major")], "vuln") == 0
    assert exit_code([row("major", "major")], "major") == 1
    assert exit_code([row("minor", "minor")], "major") == 0
    assert exit_code([row("minor", "minor")], "minor") == 1
    assert json.loads(render(rows, "json"))["packages"][0]["package"] == "critical"
    assert "| package |" in render(rows, "markdown")


def test_ignore_reasons(tmp_path):
    config = tmp_path / ".depdrift.toml"
    config.write_text('ignore = [{id = "OSV-ONE", reason = "Accepted for now"}]')
    assert config_ignores(tmp_path) == {"osv-one"}
    config.write_text('ignore = [{id = "OSV-ONE"}]')
    with pytest.raises(ValueError, match="reason"):
        config_ignores(tmp_path)


def test_unpinned_never_queried(tmp_path, capsys, monkeypatch):
    path = tmp_path / "requirements.txt"
    path.write_text("flask>=2.0\n")
    monkeypatch.chdir(tmp_path)
    class Client:
        def json(self, url, payload=None):
            assert "pypi.org" in url and payload is None
            return {"releases": {"2.0.0": []}}

    assert run([str(path)], client=Client()) == 0
    assert "unpinned" in capsys.readouterr().out


def test_offline_cache_miss(tmp_path):
    with pytest.raises(FetchError, match="No cached response"):
        Client(tmp_path, offline=True).json("https://example.invalid/test")


def test_cache_hit_avoids_http(tmp_path, monkeypatch):
    def fake_open(request, timeout):
        class Response:
            def __enter__(self):
                return self

            def __exit__(self, *_):
                pass

            def read(self):
                return b'{"ok": true}'
        return Response()

    monkeypatch.setattr("dep_drift.cache.urlopen", fake_open)
    client = Client(tmp_path)
    assert client.json("https://example.invalid/test") == {"ok": True}
    monkeypatch.setattr("dep_drift.cache.urlopen", lambda *_a, **_k: pytest.fail("HTTP called"))
    assert client.json("https://example.invalid/test") == {"ok": True}


def test_main_offline_error(tmp_path, monkeypatch, capsys):
    from dep_drift.cli import main

    (tmp_path / "requirements.txt").write_text("requests==2.19.0\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.setattr("sys.argv", ["dep-drift", "--offline"])
    assert main() == 2
    assert "No cached response" in capsys.readouterr().err


def test_run_uses_osv_and_registry(tmp_path, monkeypatch, capsys):
    path = tmp_path / "requirements.txt"
    path.write_text("demo==1.0.0\nloose>=1\n")
    monkeypatch.chdir(tmp_path)

    class Client:
        def json(self, url, payload=None):
            if url.endswith("querybatch"):
                assert len(payload["queries"]) == 1
                return {"results": [{"vulns": [{"id": "OSV-ONE"}]}]}
            if url.endswith("OSV-ONE"):
                return {"id": "OSV-ONE", "affected": [{"package": {
                    "ecosystem": "PyPI", "name": "demo"}, "ranges": [{"events": [
                    {"introduced": "0"}, {"fixed": "1.1.0"}]}]}]}
            return {"releases": {"1.0.0": [], "1.1.0rc1": [], "1.1.0": []}}

    assert run([str(path)], client=Client()) == 1
    output = capsys.readouterr().out
    assert "OSV-ONE" in output
    assert "1.1.0" in output
    assert "loose" in output and "unpinned" in output


def test_same_package_in_manifest_and_lock_is_listed_once(tmp_path, monkeypatch, capsys):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "fixture"\nversion = "0.1.0"\ndependencies = ["demo>=1"]\n')
    (tmp_path / "uv.lock").write_text('[[package]]\nname = "demo"\nversion = "1.0.0"\n')
    monkeypatch.chdir(tmp_path)

    class Client:
        def json(self, url, payload=None):
            if url.endswith("querybatch"):
                assert len(payload["queries"]) == 1
                return {"results": [{}]}
            return {"releases": {"1.0.0": []}}

    assert run([], client=Client()) == 0
    assert "1 packages checked" in capsys.readouterr().out
