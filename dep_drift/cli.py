"""Run dependency checks from the terminal."""

import argparse
import sys
import tomllib
from pathlib import Path

from .cache import Client, FetchError
from .osv import query
from .parsers import discover, parse
from .registry import all_latest
from .report import exit_code, make_row, render


def config_ignores(directory):
    path = Path(directory) / ".depdrift.toml"
    if not path.exists():
        return set()
    data = tomllib.loads(path.read_text())
    result = set()
    for entry in data.get("ignore", []):
        if (not isinstance(entry, dict) or not isinstance(entry.get("reason"), str)
                or not entry["reason"].strip() or not isinstance(entry.get("id"), str)
                or not entry["id"].strip()):
            raise ValueError("Each .depdrift.toml ignore entry needs an id and a reason.")
        result.add(entry["id"].lower())
    return result


def run(argv=None, client=None):
    parser = argparse.ArgumentParser(description="Check pinned dependencies for known issues and newer releases.")
    parser.add_argument("files", nargs="*", type=Path, help="Dependency files to check")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    parser.add_argument("--fail-on", choices=("vuln", "major", "minor"), default="vuln")
    parser.add_argument("--ignore", action="append", default=[], metavar="ID_OR_PACKAGE")
    parser.add_argument("--offline", action="store_true", help="Use cached responses only")
    parser.add_argument("--no-cache", action="store_true", help="Skip the response cache")
    args = parser.parse_args(argv)
    if args.offline and args.no_cache:
        raise ValueError("--offline and --no-cache cannot be used together.")
    directory = Path.cwd()
    ignored = config_ignores(directory) | {item.lower() for item in args.ignore}
    files = []
    for item in args.files or [directory]:
        # A directory means "find the dependency files in it"
        files.extend(discover(item) if item.is_dir() else [item])
        if item.is_dir():
            ignored |= config_ignores(item)
    if not files:
        raise ValueError("No dependency files found. Pass a file or run in a project directory.")
    dependencies = []
    for file in files:
        dependencies.extend(parse(file))
    dependencies = list({(dep.ecosystem, dep.name.lower(), dep.current, dep.transitive): dep
                         for dep in dependencies}.values())
    pinned_names = {(dep.ecosystem, dep.name.lower()) for dep in dependencies if dep.current}
    dependencies = [dep for dep in dependencies if dep.current or
                    (dep.ecosystem, dep.name.lower()) not in pinned_names]
    dependencies = [dep for dep in dependencies if dep.name.lower() not in ignored]
    pinned = [dep for dep in dependencies if dep.current]
    client = client or Client(offline=args.offline, no_cache=args.no_cache)
    hits, details = query(client, pinned) if pinned else ({}, {})
    latest = all_latest(client, dependencies) if dependencies else {}
    rows = []
    for dep in dependencies:
        ids = [id for id in hits.get(dep, [])
               if not ({id.lower()} | {a.lower() for a in details.get(id, {}).get("aliases", [])}) & ignored]
        rows.append(make_row(dep, latest.get((dep.ecosystem, dep.name.lower())), ids, details))
    print(render(rows, args.format))
    return exit_code(rows, args.fail_on)


def main():
    try:
        return run()
    except (FetchError, ValueError, OSError, tomllib.TOMLDecodeError) as error:
        print(f"dep-drift: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
