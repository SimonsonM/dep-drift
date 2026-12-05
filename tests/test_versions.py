from dep_drift.versions import behind, compare, is_prerelease


def test_version_order_and_behind():
    assert compare("1.10", "1.9") > 0
    assert compare("1.0rc1", "1.0") < 0
    assert compare("1.0.0", "1.0") == 0
    assert compare("1.0.0+local", "1.0.0") == 0
    assert behind("1.9", "2.0.0") == "major"
    assert behind("1.9", "1.10") == "minor"
    assert is_prerelease("2.0.0-rc.1")
