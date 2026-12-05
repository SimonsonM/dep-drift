from dep_drift.report import unique_ids


def test_aliased_records_count_once():
    details = {
        "GHSA-aaaa": {"aliases": ["CVE-2023-1", "PYSEC-1"]},
        "PYSEC-1": {"aliases": ["CVE-2023-1", "GHSA-aaaa"]},
        "GHSA-bbbb": {"aliases": ["CVE-2023-2"]},
    }
    assert unique_ids(["GHSA-aaaa", "PYSEC-1", "GHSA-bbbb"], details) == ["GHSA-aaaa", "GHSA-bbbb"]


def test_directory_argument_finds_files(tmp_path, monkeypatch, capsys):
    from dep_drift import cli
    (tmp_path / "requirements.txt").write_text("flask>=2.0\n")
    monkeypatch.setattr(cli, "all_latest", lambda client, deps: {})
    assert cli.run([str(tmp_path), "--format", "json"], client=object()) == 0
    assert '"package": "flask"' in capsys.readouterr().out
