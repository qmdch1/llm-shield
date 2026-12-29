#!/bin/sh
# Compares the tools the workflows download by version and SHA-256 with the
# latest release of each. Dependabot tracks the actions (by commit) and the
# Docker base images, not these. Used weekly by
# .github/workflows/tool-pins.yml and runnable by hand:
#
#   GH_TOKEN=... sh scripts/check-tool-pins.sh
#
# Prints one Markdown table row per pin that is not the latest release (or
# that differs between two workflows) and exits 1; exits 0 when every pin is
# the latest release, 2 when a pin or a latest release cannot be read.
# Needs gh (authenticated) for the GitHub API.
#
# Updating a pin: take the new version AND its SHA-256 from the checksum file
# of that release (never from a download alone), change both in every
# workflow that pins the tool, and check the tool's release notes.

set -eu
cd "$(dirname "$0")/.."

# VARIABLE PREFIX:GITHUB REPOSITORY of every tool pinned as
# <PREFIX>_VERSION / <PREFIX>_SHA256 in .github/workflows.
TOOLS="ZIZMOR:zizmorcore/zizmor NFPM:goreleaser/nfpm SYFT:anchore/syft"

status=0
for spec in $TOOLS; do
  var=${spec%%:*}
  repo=${spec#*:}
  pinned=$(grep -rhoE "${var}_VERSION: \"[^\"]+\"" .github/workflows \
    | sed -E 's/.*"([^"]+)"/\1/' | sort -u)
  if [ -z "$pinned" ]; then
    echo "error: no ${var}_VERSION in .github/workflows" >&2
    exit 2
  fi
  if ! latest=$(gh api "repos/$repo/releases/latest" --jq .tag_name); then
    echo "error: cannot read the latest release of $repo" >&2
    exit 2
  fi
  latest=${latest#v}
  if [ -z "$latest" ]; then
    echo "error: the latest release of $repo has no tag" >&2
    exit 2
  fi
  count=$(printf '%s\n' "$pinned" | wc -l | tr -d ' ')
  for p in $pinned; do
    if [ "$p" != "$latest" ] || [ "$count" -gt 1 ]; then
      files=$(grep -rlE "${var}_VERSION: \"$p\"" .github/workflows | tr '\n' ' ')
      echo "| ${var} | [$repo](https://github.com/$repo/releases) | $p | $latest | ${files% } |"
      status=1
    fi
  done
done
exit "$status"
