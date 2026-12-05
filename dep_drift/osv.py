"""Get vulnerability details from OSV."""

import math
from urllib.parse import quote

from .versions import compare

BASE = "https://api.osv.dev/v1"


def query(client, dependencies):
    found = {}
    for start in range(0, len(dependencies), 1000):
        group = dependencies[start:start + 1000]
        payload = {"queries": [{"package": {"name": dep.name,
                                             "ecosystem": dep.ecosystem},
                                 "version": dep.current} for dep in group]}
        response = client.json(f"{BASE}/querybatch", payload)
        for dep, entry in zip(group, response.get("results", []), strict=False):
            found[dep] = [vuln["id"] for vuln in entry.get("vulns", [])]
    ids = {id for hits in found.values() for id in hits}
    details = {id: client.json(f"{BASE}/vulns/{quote(id)}") for id in ids}
    return found, details


def severity(vuln):
    scores = []
    for item in vuln.get("severity", []):
        score = item.get("score", "")
        try:
            scores.append(cvss3(score) if score.startswith("CVSS:3.") else float(score))
        except (KeyError, TypeError, ValueError):
            pass
    if not scores:
        # GitHub advisories with only a CVSS v4 vector still carry a label here.
        label = str(vuln.get("database_specific", {}).get("severity", "")).lower()
        label = {"moderate": "medium"}.get(label, label)
        return label if label in ("critical", "high", "medium", "low") else "unknown"
    score = max(scores)
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def cvss3(vector):
    fields = dict(part.split(":", 1) for part in vector.split("/")[1:])
    scope = fields["S"]
    av = {"N": .85, "A": .62, "L": .55, "P": .2}[fields["AV"]]
    ac = {"L": .77, "H": .44}[fields["AC"]]
    pr = ({"N": .85, "L": .62, "H": .27} if scope == "U" else
          {"N": .85, "L": .68, "H": .5})[fields["PR"]]
    ui = {"N": .85, "R": .62}[fields["UI"]]
    cia = [{"N": 0, "L": .22, "H": .56}[fields[field]] for field in ("C", "I", "A")]
    impact = 1 - math.prod(1 - value for value in cia)
    impact = 6.42 * impact if scope == "U" else 7.52 * (impact - .029) - 3.25 * (impact - .02) ** 15
    exploit = 8.22 * av * ac * pr * ui
    score = min(impact + exploit, 10) * (1.08 if scope == "C" else 1)
    return math.ceil(min(score, 10) * 10) / 10 if impact > 0 else 0


def fixed_version(vulns, ecosystem, name, current=None):
    fixes = set()
    for vuln in vulns:
        found = False
        for affected in vuln.get("affected", []):
            package = affected.get("package", {})
            if package.get("ecosystem", "").lower() != ecosystem.lower() or (
                package.get("name", "").lower() != name.lower()
            ):
                continue
            for range_ in affected.get("ranges", []):
                if range_.get("type", "ECOSYSTEM") not in ("ECOSYSTEM", "SEMVER"):
                    continue
                for event in range_.get("events", []):
                    if "fixed" in event:
                        fixes.add(event["fixed"])
                        found = True
        if not found:
            return None
    for candidate in sorted(fixes, key=VersionOrder):
        if current and compare(candidate, current) <= 0:
            continue
        if all(not _affected(vuln, ecosystem, name, candidate) for vuln in vulns):
            return candidate
    return None


def _affected(vuln, ecosystem, name, version):
    for affected in vuln.get("affected", []):
        package = affected.get("package", {})
        if (package.get("ecosystem", "").lower() != ecosystem.lower()
                or package.get("name", "").lower() != name.lower()):
            continue
        if version in affected.get("versions", []):
            return True
        for range_ in affected.get("ranges", []):
            if range_.get("type", "ECOSYSTEM") not in ("ECOSYSTEM", "SEMVER"):
                continue
            active = False
            for event in range_.get("events", []):
                if "introduced" in event and compare(event["introduced"], version) <= 0:
                    active = True
                if "fixed" in event and compare(event["fixed"], version) <= 0:
                    active = False
            if active:
                return True
    return False


class VersionOrder:
    def __init__(self, value):
        self.value = value

    def __lt__(self, other):
        return compare(self.value, other.value) < 0
