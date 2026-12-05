"""Sort and print dependency findings."""

import json

from .versions import behind

SEVERITY = {"critical": 5, "high": 4, "medium": 3, "low": 2, "unknown": 1}
BEHIND = {"major": 3, "minor": 2, "patch": 1, "none": 0, "unpinned": -1}


def unique_ids(vuln_ids, details):
    """OSV often returns the same issue twice (a GHSA and a PYSEC record that
    alias each other). Count each issue once, keeping the first ID seen."""
    seen, out = set(), []
    for id in vuln_ids:
        names = {id, *details.get(id, {}).get("aliases", [])}
        if names & seen:
            seen |= names
            continue
        seen |= names
        out.append(id)
    return out


def make_row(dep, latest, vuln_ids, details):
    vuln_ids = unique_ids(vuln_ids, details)
    vulns = [details[id] for id in vuln_ids]
    from .osv import fixed_version, severity
    severities = [severity(vuln) for vuln in vulns]
    highest = max(severities, key=SEVERITY.get) if severities else "none"
    return {"package": dep.name, "ecosystem": dep.ecosystem,
            "current": dep.current or "unpinned", "latest": latest or "unknown",
            "behind": behind(dep.current, latest) if dep.current else "unpinned",
            "vulns": len(vuln_ids), "severity": highest, "ids": vuln_ids,
            "fix": (fixed_version(vulns, dep.ecosystem, dep.name, dep.current) or "unknown") if vulns else "-",
            "transitive": dep.transitive}


def sort_rows(rows):
    return sorted(rows, key=lambda row: (
        0 if row["vulns"] else 1,
        -SEVERITY.get(row["severity"], 0) if row["vulns"] else -BEHIND[row["behind"]],
        row["package"].lower()))


def exit_code(rows, fail_on):
    if any(row["vulns"] for row in rows):
        return 1
    cutoff = {"vuln": 4, "major": 3, "minor": 2}[fail_on]
    return int(any(BEHIND[row["behind"]] >= cutoff for row in rows))


def render(rows, format_):
    rows = sort_rows(rows)
    count = sum(bool(row["vulns"]) for row in rows)
    summary = f"{len(rows)} packages checked; {count} vulnerable package{'s' if count != 1 else ''}."
    unpinned = sum(row["behind"] == "unpinned" for row in rows)
    if unpinned:
        summary += f" Pin {unpinned} unpinned package{'s' if unpinned != 1 else ''} for vulnerability checks."
    if format_ == "json":
        return json.dumps({"packages": rows, "summary": summary}, indent=2)
    headers = ("package", "ecosystem", "current", "latest", "behind", "vulns", "fix")
    values = []
    for row in rows:
        name = row["package"] + (" (transitive)" if row["transitive"] else "")
        vuln = f"{row['vulns']} {row['severity']}" if row["vulns"] else "-"
        if row["ids"]:
            # Full list is in --format json; keep the table readable.
            shown = ", ".join(row["ids"][:3])
            more = len(row["ids"]) - 3
            vuln += f" ({shown}{f', +{more} more' if more > 0 else ''})"
        values.append((name, row["ecosystem"], row["current"], row["latest"],
                       row["behind"], vuln, row["fix"]))
    if format_ == "markdown":
        lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
        lines += ["| " + " | ".join(str(cell).replace("|", "\\|") for cell in row) + " |"
                  for row in values]
    else:
        widths = [max(len(headers[i]), *(len(str(row[i])) for row in values))
                  for i in range(len(headers))]
        lines = ["  ".join(headers[i].ljust(widths[i]) for i in range(len(headers)))]
        lines += ["  ".join(str(row[i]).ljust(widths[i]) for i in range(len(headers)))
                  for row in values]
    return "\n".join(lines + [summary])
