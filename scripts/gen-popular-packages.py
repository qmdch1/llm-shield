#!/usr/bin/env python3
"""Regenerate the popular-package lists of the tool guard (D97).

The tool guard compares the names of packages a model installs with the
popular packages of the same ecosystem (`toolguard.package_typosquat`) and,
in strict mode, takes these as the known packages (`toolguard.package_unknown`).
This script writes the lists it reads:

    crates/shield-proxy/data/popular_pypi.txt
    crates/shield-proxy/data/popular_npm.txt
    crates/shield-proxy/data/popular_crates.txt

Sources, all redistributable, each recorded in the header of its file:

* PyPI: hugovk/top-pypi-packages, a monthly release of the 15,000 most
  downloaded projects (data from the public ClickHouse PyPI dataset),
  archived on Zenodo under CC-BY-4.0. The release is pinned by its tag and
  the SHA-256 of the file.
* npm: the npm package `npm-high-impact` by Titus Wormer (MIT): the packages
  npm calls high-impact (1,000,000+ weekly downloads, or 500+ dependents).
  The version is pinned by its tarball's SHA-256. Kept: the first
  NPM_BY_DOWNLOADS by downloads, and every one by dependents.
* crates.io: the public crates.io API, sorted by recent downloads (90 days).
  Crate names are public facts; crates.io states no licence for its API
  data, and asks for at most one request a second and a User-Agent that
  names the client and a way to contact whoever runs it: the script asks
  the API only with --user-agent. The API answers differently from day to
  day, so the list is pinned by its date and the SHA-256 of its names
  (CRATES_DATE, CRATES_SHA256).

Go, RubyGems, Packagist and NuGet have no list: the operator's allowlist
(`tool_guard.packages.allowed`) covers them.

A name on these lists is popular, not vetted: the lists say which names are
worth comparing others with, never which packages are safe.

Every list records in its header the SHA-256 of its names (`Names
SHA-256:`), and the lists from a pinned file the SHA-256 of that file
(`Source SHA-256:`). The script pins both (PYPI_NAMES_SHA256,
NPM_NAMES_SHA256, CRATES_SHA256); `--check` verifies the lists against
their headers and the pins, without the network (the tests of
shield-proxy verify the names against the headers too).

An upstream file or crates list whose SHA-256 is not the pinned one is
refused. To take a new one, review it, pass its SHA-256 with
`--accept-sha256 NAME=HEX` (NAME: pypi, npm or crates), and update the pins
the run prints. A crates list fetched for review can be saved with
`--crates-save FILE` and written later from that file with `--crates-from
FILE`, without asking the API again.

Standard library only. Downloads are read in memory and only well-formed
names are kept.

    python3 scripts/gen-popular-packages.py [--only pypi,npm,crates]
    python3 scripts/gen-popular-packages.py --check
    python3 scripts/gen-popular-packages.py --only crates \\
        --user-agent "list-refresh/1.0 (ops@example.com)" --crates-save /tmp/crates.txt
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import re
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "crates" / "shield-proxy" / "data"

PYPI_RELEASE = "2026.12"
PYPI_URL = (
    "https://raw.githubusercontent.com/hugovk/top-pypi-packages/"
    f"{PYPI_RELEASE}/top-pypi-packages.min.json"
)
PYPI_DOI = "10.5281/zenodo.24709135"
PYPI_SHA256 = "d502e930718526669932733ad284d921e2bcd6b315148c810382a9d20113c9e0"
PYPI_COUNT = 15000
# The SHA-256 of the names of the list the pinned file gives.
PYPI_NAMES_SHA256 = "94a9f54070df14ba61ae078bef9fe318839a7e37cb43d5e9997d62ec608edabf"

NPM_VERSION = "1.14.0"
NPM_URL = (
    "https://registry.npmjs.org/npm-high-impact/-/"
    f"npm-high-impact-{NPM_VERSION}.tgz"
)
NPM_SHA256 = "c1430f49ef92ae6d27e991acde707f90f20a6ea4b764429918d8d645ce7b0ee9"
NPM_BY_DOWNLOADS = 12000
NPM_NAMES_SHA256 = "2cfe65508f9d2bec5ceea58de104c059558a79795fbb28a03cc8c25d5c73532f"

CRATES_API = "https://crates.io/api/v1/crates?sort=recent-downloads"
CRATES_URL = CRATES_API + "&per_page=100&page={}"
CRATES_COUNT = 10000
# The crates list in the repository: the day it was fetched, and the
# SHA-256 of its names (one per line, each ended by a newline).
CRATES_DATE = "2026-12-21"
CRATES_SHA256 = "259830d814b70fb3ea42ed2a93cbd3549ed2c6aa58fa720aa9dee82874065410"

# For the files of GitHub and the npm registry. No contact, no personal
# data: crates.io needs --user-agent.
DEFAULT_AGENT = "popular-package-list-generator/1.0"
MAX_DOWNLOAD = 32 * 1024 * 1024

PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,212}[A-Za-z0-9])?$")
NPM_PART = r"[a-z0-9~-][a-z0-9._~-]{0,213}"
NPM_NAME = re.compile(rf"^(?:@{NPM_PART}/)?{NPM_PART}$")
CRATE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

FILES = {
    "pypi": "popular_pypi.txt",
    "npm": "popular_npm.txt",
    "crates": "popular_crates.txt",
}
NAMES_LINE = "Names SHA-256: "
SOURCE_LINE = "Source SHA-256: "
FETCHED_LINE = "Fetched from "


def fetch(url: str, agent: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": agent})
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 (https only)
        data = r.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        sys.exit(f"{url}: larger than {MAX_DOWNLOAD} bytes")
    return data


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def names_sha256(names: list[str]) -> str:
    """The SHA-256 of names as a list writes them: one per line."""
    return sha256(("\n".join(names) + "\n").encode("utf-8"))


def accepted(got: str, pinned: str, what: str, accept: dict[str, str]) -> bool:
    """Whether `got` may be used: it is the pinned SHA-256 (False), or the
    one passed with --accept-sha256 (True). Exits otherwise."""
    if got == pinned:
        return False
    if accept.get(what) == got:
        print(f"{what}: taking SHA-256 {got} (pinned: {pinned})", file=sys.stderr)
        return True
    sys.exit(
        f"{what}: SHA-256 {got}, pinned {pinned}. Review it, then pass "
        f"--accept-sha256 {what}={got} and update the pins."
    )


def names_pin(names: list[str], pinned: str, pin: str) -> None:
    """Tells the pin to update when the names of a list from a pinned file
    changed (another file was taken, or the script changed)."""
    got = names_sha256(names)
    if got != pinned:
        print(f'the names changed; update the pin: {pin} = "{got}"')


def unique(names):
    seen, out = set(), []
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def write(out: Path, name: str, header: list[str], names: list[str]) -> None:
    path = out / name
    header = header + [f"{NAMES_LINE}{names_sha256(names)}", ""]
    lines = [f"# {h}" if h else "#" for h in header]
    path.write_text("\n".join(lines + names) + "\n", encoding="utf-8")
    try:
        shown = path.relative_to(ROOT)
    except ValueError:
        shown = path
    print(f"{shown}: {len(names)} names, {path.stat().st_size} bytes")


def pypi(out: Path, agent: str, accept: dict[str, str], today: str) -> None:
    raw = fetch(PYPI_URL, agent)
    got = sha256(raw)
    if accepted(got, PYPI_SHA256, "pypi", accept):
        print(f'update the pin: PYPI_SHA256 = "{got}"')
    doc = json.loads(raw)
    rows = doc["rows"]
    names = unique(
        r["project"]
        for r in rows
        if isinstance(r.get("project"), str) and PYPI_NAME.match(r["project"])
    )[:PYPI_COUNT]
    names_pin(names, PYPI_NAMES_SHA256, "PYPI_NAMES_SHA256")
    write(
        out,
        FILES["pypi"],
        [
            "Popular PyPI projects, most downloaded first (D97: tool_guard.packages).",
            f"Source: hugovk/top-pypi-packages, release {PYPI_RELEASE}",
            f"  (https://doi.org/{PYPI_DOI}), the {PYPI_COUNT} most downloaded",
            f"  projects of the month to {doc.get('last_update', '?')} (ClickHouse PyPI dataset).",
            "Licence: CC-BY-4.0. Creators: Hugo van Kemenade and the contributors",
            "  named in the Zenodo record.",
            f"Generated by scripts/gen-popular-packages.py on {today}.",
            "Popular is not vetted.",
            f"{SOURCE_LINE}{got}",
        ],
        names,
    )


def npm(out: Path, agent: str, accept: dict[str, str], today: str) -> None:
    raw = fetch(NPM_URL, agent)
    got = sha256(raw)
    if accepted(got, NPM_SHA256, "npm", accept):
        print(f'update the pin: NPM_SHA256 = "{got}"')

    def member(tar: tarfile.TarFile, name: str) -> str:
        info = tar.getmember(name)
        if not info.isfile() or info.size > MAX_DOWNLOAD:
            sys.exit(f"npm-high-impact: unexpected member {name}")
        f = tar.extractfile(info)
        return f.read().decode("utf-8") if f else ""

    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        downloads = member(tar, "package/lib/top-download.js")
        dependents = member(tar, "package/lib/top-dependent.js")

    def names_of(js: str) -> list[str]:
        out = []
        for n in re.findall(r"'([^'\n]{1,214})'", js):
            n = n.lower()
            if NPM_NAME.match(n):
                out.append(n)
        return out

    by_downloads = names_of(downloads)
    by_dependents = names_of(dependents)
    names = unique(by_downloads[:NPM_BY_DOWNLOADS] + by_dependents)
    names_pin(names, NPM_NAMES_SHA256, "NPM_NAMES_SHA256")
    write(
        out,
        FILES["npm"],
        [
            "Popular npm packages (D97: tool_guard.packages): the high-impact",
            f"  packages of npm-high-impact {NPM_VERSION}, the first {NPM_BY_DOWNLOADS} by weekly",
            "  downloads, then the others with 500 or more dependents.",
            f"Source: {NPM_URL}",
            "Licence: MIT, Copyright (c) Titus Wormer.",
            f"Generated by scripts/gen-popular-packages.py on {today}.",
            "Popular is not vetted.",
            f"{SOURCE_LINE}{got}",
        ],
        names,
    )


def contact_in(agent: str) -> bool:
    """Whether a User-Agent gives a way to reach whoever runs it."""
    return "@" in agent or "://" in agent


def crates_fetched(agent: str | None, today: str) -> tuple[list[str], str]:
    """The names crates.io lists today, and the day."""
    if agent is None:
        sys.exit(
            "crates: crates.io asks API clients for a User-Agent that names the client "
            "and a way to contact whoever runs it (https://crates.io/data-access): pass "
            '--user-agent "name/version (you@example.com)", or write the list from a '
            "saved one with --crates-from FILE."
        )
    if not contact_in(agent):
        print(
            "warning: the --user-agent holds no e-mail address or URL; crates.io may "
            "refuse clients it cannot contact",
            file=sys.stderr,
        )
    names: list[str] = []
    page = 1
    while len(names) < CRATES_COUNT:
        doc = json.loads(fetch(CRATES_URL.format(page), agent))
        batch = [c.get("name") for c in doc.get("crates", [])]
        if not batch:
            break
        names.extend(n for n in batch if isinstance(n, str) and CRATE_NAME.match(n))
        page += 1
        time.sleep(1.0)
    return unique(names)[:CRATES_COUNT], today


def crates_saved(path: Path) -> tuple[list[str], str]:
    """A crates list saved with --crates-save: its names and the day they
    were fetched."""
    names, day = [], None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            m = re.search(rf"{FETCHED_LINE}\S+ on (\d{{4}}-\d{{2}}-\d{{2}})", line)
            day = m.group(1) if m else day
        elif line:
            if not CRATE_NAME.match(line):
                sys.exit(f"{path}: not a crate name: {line[:80]!r}")
            names.append(line)
    if day is None:
        sys.exit(f"{path}: no '# {FETCHED_LINE}... on YYYY-MM-DD' line")
    if len(names) != len(set(names)) or len(names) > CRATES_COUNT:
        sys.exit(f"{path}: names repeat, or more than {CRATES_COUNT}")
    return names, day


def crates(out: Path, a: argparse.Namespace, accept: dict[str, str]) -> None:
    if a.crates_from:
        names, day = crates_saved(Path(a.crates_from))
    else:
        names, day = crates_fetched(a.user_agent, a.date)
    if a.crates_save:
        save = Path(a.crates_save)
        lines = [f"# {FETCHED_LINE}{CRATES_API} on {day}.", f"# {NAMES_LINE}{names_sha256(names)}"]
        save.write_text("\n".join(lines + names) + "\n", encoding="utf-8")
        print(f"{save}: {len(names)} names fetched on {day}")
    got = names_sha256(names)
    if got != CRATES_SHA256 and accept.get("crates") != got:
        old = set(read_list(out / FILES["crates"])[1])
        new = set(names)
        added = [n for n in names if n not in old]
        print(
            f"crates: {len(added)} names not on the list, {len(old - new)} gone;"
            f" first new: {', '.join(added[:20]) or '-'}",
            file=sys.stderr,
        )
    if accepted(got, CRATES_SHA256, "crates", accept):
        print(f'update the pins: CRATES_DATE = "{day}"; CRATES_SHA256 = "{got}"')
    else:
        day = CRATES_DATE
    write(
        out,
        FILES["crates"],
        [
            "Popular crates, most downloaded in the last 90 days first (D97:",
            "  tool_guard.packages).",
            f"Source: the crates.io API, the first {CRATES_COUNT} crates of",
            f"  {CRATES_API} on {day}.",
            "Licence: crates.io states none for its API data; the list holds crate",
            "  names only, which are public facts.",
            f"Generated by scripts/gen-popular-packages.py on {a.date}.",
            "Popular is not vetted.",
        ],
        names,
    )


def read_list(path: Path) -> tuple[list[str], list[str]]:
    """The header lines (without `# `) and the names of a list."""
    header, names = [], []
    if not path.exists():
        return header, names
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("#"):
            header.append(line[1:].strip())
        elif line:
            names.append(line)
    return header, names


def recorded(header: list[str], prefix: str) -> str | None:
    found = [h[len(prefix) :] for h in header if h.startswith(prefix)]
    return found[0] if len(found) == 1 else None


def check(out: Path) -> None:
    """Verifies the lists in `out` against what their headers and the pins
    record. Exits with the problems."""
    problems = []
    for what, name in FILES.items():
        path = out / name
        header, names = read_list(path)
        if not names:
            problems.append(f"{name}: missing or empty")
            continue
        got = names_sha256(names)
        if recorded(header, NAMES_LINE) != got:
            problems.append(f"{name}: names SHA-256 {got}, the header records another or none")
        text = "\n".join(header)
        if what == "pypi":
            pins = [(SOURCE_LINE, PYPI_SHA256), (NAMES_LINE, PYPI_NAMES_SHA256)]
            if f"release {PYPI_RELEASE}" not in text:
                problems.append(f"{name}: not release {PYPI_RELEASE}")
        elif what == "npm":
            pins = [(SOURCE_LINE, NPM_SHA256), (NAMES_LINE, NPM_NAMES_SHA256)]
            if f"npm-high-impact {NPM_VERSION}" not in text:
                problems.append(f"{name}: not npm-high-impact {NPM_VERSION}")
        else:
            pins = [(NAMES_LINE, CRATES_SHA256)]
            if f"{CRATES_API} on {CRATES_DATE}." not in text:
                problems.append(f"{name}: not the list of {CRATES_DATE}")
        for prefix, pin in pins:
            if recorded(header, prefix) != pin:
                problems.append(f"{name}: {prefix.strip()} is not the pinned {pin}")
        print(f"{name}: {len(names)} names, names SHA-256 {got}")
    if problems:
        sys.exit("\n".join(problems))


def accepts(values: list[str]) -> dict[str, str]:
    out = {}
    for v in values:
        what, _, hexed = v.partition("=")
        if what not in FILES or not SHA256.match(hexed):
            sys.exit(f"--accept-sha256 {v}: expected NAME=HEX, NAME one of {', '.join(FILES)}")
        out[what] = hexed
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--only", default="pypi,npm,crates", help="comma-separated lists to write")
    ap.add_argument(
        "--user-agent",
        help="User-Agent of the requests: a name and a way to contact you, required to ask "
        f"crates.io (default for the other sources: {DEFAULT_AGENT})",
    )
    ap.add_argument(
        "--accept-sha256",
        action="append",
        default=[],
        metavar="NAME=HEX",
        help="take a reviewed upstream file (pypi, npm) or crates list whose SHA-256 is HEX "
        "in place of the pinned one; repeat for each",
    )
    ap.add_argument(
        "--no-verify", action="store_true", help=argparse.SUPPRESS
    )  # removed: see --accept-sha256
    ap.add_argument("--crates-save", metavar="FILE", help="also write the crates list to FILE")
    ap.add_argument(
        "--crates-from", metavar="FILE", help="take the crates list from FILE (--crates-save)"
    )
    ap.add_argument("--check", action="store_true", help="verify the lists; no network")
    ap.add_argument("--out", default=str(OUT), help="directory of the lists")
    ap.add_argument("--date", default=dt.date.today().isoformat(), help="date for the headers")
    a = ap.parse_args()
    if a.no_verify:
        sys.exit(
            "--no-verify was removed: review the new file, then pass --accept-sha256 NAME=HEX "
            "with its SHA-256"
        )
    if not DATE.match(a.date):
        sys.exit(f"--date {a.date}: expected YYYY-MM-DD")
    out = Path(a.out)
    if a.check:
        check(out)
        return
    accept = accepts(a.accept_sha256)
    only = {x.strip() for x in a.only.split(",") if x.strip()}
    if only - set(FILES):
        sys.exit(f"--only: unknown {', '.join(sorted(only - set(FILES)))}")
    out.mkdir(parents=True, exist_ok=True)
    agent = a.user_agent or DEFAULT_AGENT
    if "pypi" in only:
        pypi(out, agent, accept, a.date)
    if "npm" in only:
        npm(out, agent, accept, a.date)
    if "crates" in only:
        crates(out, a, accept)


if __name__ == "__main__":
    main()
