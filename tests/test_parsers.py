from pathlib import Path

from dep_drift.parsers import (
    package_json,
    package_lock,
    pyproject,
    python_lock,
    requirements,
)

FIXTURES = Path(__file__).parent / "fixtures"


def test_requirements_includes_extras_and_markers():
    deps = requirements(FIXTURES / "requirements.txt")
    assert [(dep.name, dep.current) for dep in deps] == [
        ("urllib3", "1.26.0"), ("requests", "2.19.0"), ("flask", None)]


def test_pyproject_groups():
    deps = pyproject(FIXTURES / "pyproject.toml")
    assert [(dep.name, dep.current) for dep in deps] == [
        ("requests", "2.19.0"), ("flask", None), ("pytest", "8.0.0")]


def test_lockfiles(tmp_path):
    node = package_lock(FIXTURES / "package-lock.json")
    assert [(dep.name, dep.current, dep.transitive) for dep in node] == [
        ("left-pad", "1.0.0", False), ("child", "2.0.0", True)]
    lock = tmp_path / "uv.lock"
    lock.write_text('[[package]]\nname = "demo"\nversion = "1.2.3"\n')
    assert python_lock(lock)[0].current == "1.2.3"
    lock.rename(tmp_path / "poetry.lock")
    assert python_lock(tmp_path / "poetry.lock")[0].name == "demo"


def test_package_json_ranges(tmp_path):
    path = tmp_path / "package.json"
    path.write_text('{"dependencies":{"a":"^1.0.0","b":"1.2.3"}}')
    assert [(dep.name, dep.current) for dep in package_json(path)] == [
        ("a", None), ("b", "1.2.3")]
