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
  names the client (pass your own contact with --user-agent).

Go, RubyGems, Packagist and NuGet have no list: the operator's allowlist
(`tool_guard.packages.allowed`) covers them.

Download counts can be inflated by automated downloads, so a name on these
lists is popular, not vetted: the lists say which names are worth comparing
others with, never which packages are safe.

Standard library only. Downloads are read in memory and only well-formed
names are kept.

    python3 scripts/gen-popular-packages.py [--only pypi,npm,crates]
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

NPM_VERSION = "1.14.0"
NPM_URL = (
    "https://registry.npmjs.org/npm-high-impact/-/"
    f"npm-high-impact-{NPM_VERSION}.tgz"
)
NPM_SHA256 = "c1430f49ef92ae6d27e991acde707f90f20a6ea4b764429918d8d645ce7b0ee9"
NPM_BY_DOWNLOADS = 12000

CRATES_URL = "https://crates.io/api/v1/crates?sort=recent-downloads&per_page=100&page={}"
CRATES_COUNT = 10000

DEFAULT_AGENT = "popular-package-list-generator/1.0"
MAX_DOWNLOAD = 32 * 1024 * 1024

PYPI_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,212}[A-Za-z0-9])?$")
NPM_PART = r"[a-z0-9~-][a-z0-9._~-]{0,213}"
NPM_NAME = re.compile(rf"^(?:@{NPM_PART}/)?{NPM_PART}$")
CRATE_NAME = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")


def fetch(url: str, agent: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": agent})
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 (https only)
        data = r.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        sys.exit(f"{url}: larger than {MAX_DOWNLOAD} bytes")
    return data


def check(data: bytes, want: str, what: str, verify: bool) -> None:
    got = hashlib.sha256(data).hexdigest()
    if got != want:
        msg = f"{what}: SHA-256 {got}, expected {want}"
        if verify:
            sys.exit(msg + " (pass --no-verify after reviewing a new release)")
        print("warning: " + msg, file=sys.stderr)


def unique(names):
    seen, out = set(), []
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def write(name: str, header: list[str], names: list[str]) -> None:
    path = OUT / name
    lines = [f"# {h}" if h else "#" for h in header]
    path.write_text("\n".join(lines + names) + "\n", encoding="utf-8")
    print(f"{path.relative_to(ROOT)}: {len(names)} names, {path.stat().st_size} bytes")


def pypi(agent: str, verify: bool, today: str) -> None:
    raw = fetch(PYPI_URL, agent)
    check(raw, PYPI_SHA256, "top-pypi-packages", verify)
    doc = json.loads(raw)
    rows = doc["rows"]
    names = unique(
        r["project"]
        for r in rows
        if isinstance(r.get("project"), str) and PYPI_NAME.match(r["project"])
    )[:PYPI_COUNT]
    write(
        "popular_pypi.txt",
        [
            "Popular PyPI projects, most downloaded first (D97: tool_guard.packages).",
            f"Source: hugovk/top-pypi-packages, release {PYPI_RELEASE}",
            f"  (https://doi.org/{PYPI_DOI}), the {PYPI_COUNT} most downloaded",
            f"  projects of the month to {doc.get('last_update', '?')} (ClickHouse PyPI dataset).",
            "Licence: CC-BY-4.0. Creators: Hugo van Kemenade and the contributors",
            "  named in the Zenodo record.",
            f"Generated by scripts/gen-popular-packages.py on {today}.",
            "Popular is not vetted: download counts can be inflated.",
            "",
        ],
        names,
    )


def npm(agent: str, verify: bool, today: str) -> None:
    raw = fetch(NPM_URL, agent)
    check(raw, NPM_SHA256, "npm-high-impact", verify)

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
    write(
        "popular_npm.txt",
        [
            "Popular npm packages (D97: tool_guard.packages): the high-impact",
            f"  packages of npm-high-impact {NPM_VERSION}, the first {NPM_BY_DOWNLOADS} by weekly",
            "  downloads, then the others with 500 or more dependents.",
            f"Source: {NPM_URL}",
            "Licence: MIT, Copyright (c) Titus Wormer.",
            f"Generated by scripts/gen-popular-packages.py on {today}.",
            "Popular is not vetted: download counts can be inflated.",
            "",
        ],
        names,
    )


def crates(agent: str, today: str) -> None:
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
    names = unique(names)[:CRATES_COUNT]
    write(
        "popular_crates.txt",
        [
            "Popular crates, most downloaded in the last 90 days first (D97:",
            "  tool_guard.packages).",
            f"Source: the crates.io API, the first {CRATES_COUNT} crates of",
            f"  https://crates.io/api/v1/crates?sort=recent-downloads on {today}.",
            "Licence: crates.io states none for its API data; the list holds crate",
            "  names only, which are public facts.",
            f"Generated by scripts/gen-popular-packages.py on {today}.",
            "Popular is not vetted: download counts can be inflated.",
            "",
        ],
        names,
    )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--only", default="pypi,npm,crates", help="comma-separated lists to write")
    ap.add_argument("--user-agent", default=DEFAULT_AGENT, help="User-Agent of the requests")
    ap.add_argument(
        "--no-verify", action="store_true", help="accept a pinned file whose SHA-256 changed"
    )
    ap.add_argument("--date", default=dt.date.today().isoformat(), help="date for the headers")
    a = ap.parse_args()
    only = {x.strip() for x in a.only.split(",") if x.strip()}
    OUT.mkdir(parents=True, exist_ok=True)
    if "pypi" in only:
        pypi(a.user_agent, not a.no_verify, a.date)
    if "npm" in only:
        npm(a.user_agent, not a.no_verify, a.date)
    if "crates" in only:
        crates(a.user_agent, a.date)


if __name__ == "__main__":
    main()
