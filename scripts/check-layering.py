#!/usr/bin/env python3
"""Checks which workspace crates depend on which.

    python3 scripts/check-layering.py

The table below is the architecture (docs/08-implementation.md, "Layering"):
for every crate, the workspace crates it may depend on in a normal build.
A dependency that is not in the table fails the check, and so does a table
entry that no longer exists (remove it). Adding a line here is a design
decision: say in the pull request why the new coupling is needed.

Dev-dependencies (tests, benches) are not restricted. Needs `cargo` (it
reads `cargo metadata`); exits 0 when the workspace matches the table.
"""
import json
import subprocess
import sys

# crate -> workspace crates it may depend on (normal and build dependencies)
ALLOWED = {
    # Foundations: no workspace dependency.
    "shield-core": [],
    "shield-tls": [],
    # Configuration: the schema only knows the core types.
    "shield-config": ["shield-core"],
    # Engines: never the proxy, the history, or each other.
    "shield-policy": ["shield-core", "shield-config"],
    "shield-detect": ["shield-core", "shield-config"],
    "shield-dlp": ["shield-core", "shield-config"],
    "shield-guard": ["shield-core", "shield-config", "shield-tls"],
    "shield-media": ["shield-tls"],
    "shield-egress": ["shield-core", "shield-config"],
    "shield-siem": ["shield-core", "shield-config", "shield-tls"],
    # Storage: the only crate that owns the database.
    "shield-history": ["shield-core", "shield-config"],
    # Recording and delivery: may use the history store.
    "shield-block": ["shield-core", "shield-config", "shield-history"],
    "shield-notify": ["shield-core", "shield-config", "shield-history", "shield-tls"],
    "shield-cluster": [
        "shield-core",
        "shield-config",
        "shield-block",
        "shield-history",
        "shield-tls",
    ],
    "shield-admin": [
        "shield-core",
        "shield-config",
        "shield-history",
        "shield-block",
        "shield-notify",
    ],
    # The proxy: the request neutraliser (detect), the media inspection
    # service (media) and key files (history). Not the DLP, policy, block
    # or notify crates: those reach it through the traits of shield-core.
    "shield-proxy": [
        "shield-core",
        "shield-config",
        "shield-detect",
        "shield-media",
        "shield-history",
        "shield-tls",
    ],
    # Not shipped: the load-test harness assembles a proxy of its own.
    "shield-bench": [
        "shield-core",
        "shield-config",
        "shield-proxy",
        "shield-detect",
        "shield-policy",
        "shield-history",
        "shield-dlp",
        "shield-block",
    ],
}
# The binary assembles everything.
ASSEMBLY = "shield"


def main() -> int:
    out = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    meta = json.loads(out)
    members = {p["name"] for p in meta["packages"]}
    problems = []
    for pkg in sorted(meta["packages"], key=lambda p: p["name"]):
        name = pkg["name"]
        used = sorted(
            {
                d["name"]
                for d in pkg["dependencies"]
                if d["name"] in members and d.get("kind") in (None, "build")
            }
        )
        if name == ASSEMBLY:
            continue
        if name not in ALLOWED:
            problems.append(f"{name}: a new crate; add it to ALLOWED in scripts/check-layering.py")
            continue
        allowed = set(ALLOWED[name])
        for dep in used:
            if dep not in allowed:
                problems.append(f"{name} depends on {dep}: not allowed by the layering table")
        for dep in sorted(allowed - set(used)):
            problems.append(f"{name} no longer depends on {dep}: remove it from the table")
    for name in sorted(set(ALLOWED) - members):
        problems.append(f"{name} is in the table but not in the workspace")
    if problems:
        for p in problems:
            print(f"check-layering: {p}", file=sys.stderr)
        return 1
    print(f"check-layering: {len(members)} crates match the layering table")
    return 0


if __name__ == "__main__":
    sys.exit(main())
