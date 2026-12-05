# dep-drift

`dep-drift` reads dependency files in the current directory (or one you name), checks exact versions against OSV, and looks up current releases on PyPI and npm. It prints one list with vulnerable packages first. It runs locally and needs no account. Dependabot opens update pull requests; this tool gives you a list to review or paste into a pull request comment.

## Install and run

Python 3.11 or newer is required. Runtime code uses the standard library.

```sh
python -m pip install -e .
dep-drift
dep-drift path/to/project
dep-drift requirements.txt package-lock.json --format markdown
```

The first command checks supported files in the current directory. You can pass file paths instead. It reads `requirements*.txt` and their `-r` includes, `pyproject.toml`, `uv.lock`, `poetry.lock`, and npm lockfiles. It reads `package.json` when there is no npm lockfile. A range appears as `unpinned`; it is not sent to OSV because the installed version is unknown. Npm lockfile rows mark transitive packages.

The fixture includes `requests==2.19.0`, a version with known vulnerabilities. This is a sample from a run on December 5, 2026; registry data and vulnerability counts will change:

```sh
dep-drift tests/fixtures/requirements.txt
```

```text
package   ecosystem  current   latest  behind    vulns                                                                             fix
requests  PyPI       2.19.0    2.34.2  minor     5 high (GHSA-9hjg-9r4m-mvj7, GHSA-9wx4-h78v-vm56, GHSA-gc5v-m9x4-r6x2, +2 more)   2.33.0
urllib3   PyPI       1.26.0    2.8.0   major     12 high (GHSA-2xpw-w6gg-jr37, GHSA-34jh-p97f-mpxf, GHSA-38jv-5279-wg99, +9 more)  2.8.0
flask     PyPI       unpinned  3.1.3   unpinned  -                                                                                 -
3 packages checked; 2 vulnerable packages. Pin 1 unpinned package for vulnerability checks.
```

`fix` is the lowest version that clears every known issue, which isn't always the latest. OSV often lists the same issue under a GHSA ID and a PYSEC ID; those count once. The table shows the first three IDs and `--format json` has them all.

The command exits `1` because vulnerable packages were found. It exits `0` when the selected failure condition is absent, and `2` for an input or fetch error. `--fail-on major` also fails for major updates; `--fail-on minor` also fails for minor and major updates. Vulnerabilities always fail. `--format json` produces structured output.

Responses are cached for six hours in `~/.cache/dep-drift/` or under `XDG_CACHE_HOME` when set. Use `--offline` to read only cached responses, or `--no-cache` to bypass the cache.

Use `--ignore ID_OR_PACKAGE` more than once if needed. For checked-in exceptions, create `.depdrift.toml` with a reason for every entry:

```toml
ignore = [
  { id = "OSV-123", reason = "This code path is not used" },
  { id = "old-package", reason = "Replacement is in progress" },
]
```

For CI, install the package and run `dep-drift --fail-on vuln`. The included workflow runs Ruff and pytest on Python 3.11 through 3.13.
