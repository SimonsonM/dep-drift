"""Read dependency files without installing their packages."""

import json
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Dependency:
    name: str
    ecosystem: str
    current: str | None
    transitive: bool = False
    source: str = ""


def _python_spec(spec, source):
    value = spec.split(";", 1)[0].strip()
    match = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^]]+\])?\s*(.*)$", value)
    if not match:
        return None
    name, constraint = match.groups()
    pin = re.fullmatch(r"==\s*([A-Za-z0-9_.+!-]+)", constraint)
    return Dependency(name, "PyPI", pin[1] if pin and "*" not in pin[1] else None,
                      source=source)


def requirements(path, seen=None):
    path = Path(path).resolve()
    seen = seen if seen is not None else set()
    if path in seen:
        return []
    seen.add(path)
    result = []
    for line in path.read_text().splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-r") and not line.startswith("--"):
            result.extend(requirements(path.parent / line[2:].strip(), seen))
        elif line.startswith("--requirement"):
            result.extend(requirements(path.parent / line[len("--requirement"):].lstrip(" ="), seen))
        elif not line.startswith("-"):
            dep = _python_spec(line, str(path))
            if dep:
                result.append(dep)
    return result


def pyproject(path):
    data = tomllib.loads(Path(path).read_text())
    project = data.get("project", {})
    specs = list(project.get("dependencies", []))
    for group in project.get("optional-dependencies", {}).values():
        specs.extend(group)
    return [dep for spec in specs if (dep := _python_spec(spec, str(path)))]


def python_lock(path):
    data = tomllib.loads(Path(path).read_text())
    result = []
    for package in data.get("package", []):
        name, version = package.get("name"), package.get("version")
        if name and version:
            result.append(Dependency(name, "PyPI", version, source=str(path)))
    return result


def package_lock(path):
    data = json.loads(Path(path).read_text())
    result = []
    packages = data.get("packages", {})
    if packages:
        root = packages.get("", {})
        direct = set(root.get("dependencies", {})) | set(root.get("devDependencies", {}))
        direct |= set(root.get("optionalDependencies", {}))
        for location, package in packages.items():
            if not location or not package.get("version"):
                continue
            name = location.rsplit("node_modules/", 1)[-1]
            result.append(Dependency(name, "npm", package["version"],
                                     name not in direct or location != f"node_modules/{name}",
                                     str(path)))
    else:
        def visit(packages, transitive=False):
            for name, package in packages.items():
                if package.get("version"):
                    result.append(Dependency(name, "npm", package["version"], transitive,
                                             str(path)))
                visit(package.get("dependencies", {}), True)
        visit(data.get("dependencies", {}))
    return result


def package_json(path):
    data = json.loads(Path(path).read_text())
    result = []
    for group in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, value in data.get(group, {}).items():
            pin = value if re.fullmatch(r"\d+\.\d+\.\d+(?:-[\w.]+)?", value) else None
            result.append(Dependency(name, "npm", pin, source=str(path)))
    return result


def parse(path):
    path = Path(path)
    if path.name.startswith("requirements") and path.suffix == ".txt":
        return requirements(path)
    if path.name == "pyproject.toml":
        return pyproject(path)
    if path.name in ("uv.lock", "poetry.lock"):
        return python_lock(path)
    if path.name == "package-lock.json":
        return package_lock(path)
    if path.name == "package.json":
        return package_json(path)
    raise ValueError(f"Unsupported dependency file: {path}")


def discover(directory):
    directory = Path(directory)
    files = sorted(directory.glob("requirements*.txt"))
    files += [directory / name for name in ("pyproject.toml", "uv.lock", "poetry.lock")
              if (directory / name).exists()]
    node_lock = directory / "package-lock.json"
    node_package = directory / "package.json"
    if node_lock.exists():
        files.append(node_lock)
    elif node_package.exists():
        files.append(node_package)
    return files
