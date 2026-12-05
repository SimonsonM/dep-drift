"""Look up current releases in package registries."""

from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote

from .versions import is_prerelease, key


def latest(client, dependency):
    name = quote(dependency.name, safe="")
    if dependency.ecosystem == "PyPI":
        data = client.json(f"https://pypi.org/pypi/{name}/json")
        versions = data.get("releases", {})
        if not versions:
            versions = {data.get("info", {}).get("version", ""): []}
    else:
        data = client.json(f"https://registry.npmjs.org/{name}/latest")
        version = data.get("version", "")
        if version and not is_prerelease(version):
            return version
        data = client.json(f"https://registry.npmjs.org/{name}")
        versions = data.get("versions", {})
    stable = [version for version in versions if version and not is_prerelease(version)]
    return max(stable, key=key) if stable else None


def all_latest(client, dependencies):
    unique = {(dep.ecosystem, dep.name.lower()): dep for dep in dependencies}
    with ThreadPoolExecutor(max_workers=8) as pool:
        values = list(pool.map(lambda dep: latest(client, dep), unique.values()))
    return dict(zip(unique, values, strict=True))
