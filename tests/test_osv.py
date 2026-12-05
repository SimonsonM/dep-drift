import json
from pathlib import Path

from dep_drift.osv import fixed_version, query, severity
from dep_drift.parsers import Dependency

FIXTURES = Path(__file__).parent / "fixtures"


class FakeClient:
    def json(self, url, payload=None):
        if url.endswith("querybatch"):
            assert len(payload["queries"]) == 1
            return json.loads((FIXTURES / "osv-batch.json").read_text())
        name = "osv-one.json" if url.endswith("OSV-ONE") else "osv-two.json"
        return json.loads((FIXTURES / name).read_text())


def test_batch_and_fix():
    dep = Dependency("requests", "PyPI", "2.19.0")
    hits, details = query(FakeClient(), [dep])
    assert hits[dep] == ["OSV-ONE", "OSV-TWO"]
    assert severity(details["OSV-ONE"]) == "critical"
    assert fixed_version(list(details.values()), "PyPI", "requests") == "2.21.0"


def test_fix_skips_a_later_affected_range():
    vuln = {"affected": [{"package": {"ecosystem": "PyPI", "name": "demo"},
                           "ranges": [{"events": [{"introduced": "0"},
                                                  {"fixed": "1.2.0"},
                                                  {"introduced": "1.3.0"},
                                                  {"fixed": "1.4.0"}]}]}]}
    assert fixed_version([vuln], "PyPI", "demo", "1.0.0") == "1.2.0"
    assert fixed_version([vuln], "PyPI", "demo", "1.3.1") == "1.4.0"


def test_fix_ignores_git_hashes():
    vuln = {"affected": [{"package": {"ecosystem": "PyPI", "name": "demo"},
                           "ranges": [{"type": "GIT", "events": [{"fixed": "deadbeef"}]},
                                      {"type": "ECOSYSTEM", "events": [
                                          {"introduced": "0"}, {"fixed": "1.2.0"}]}]}]}
    assert fixed_version([vuln], "PyPI", "demo", "1.0.0") == "1.2.0"
