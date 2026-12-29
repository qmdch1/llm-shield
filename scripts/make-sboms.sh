#!/bin/sh
# One CycloneDX SBOM per release binary archive, made from the binary itself.
# Used by .github/workflows/release.yml (also in its dry run) and runnable by
# hand:
#
#   sh scripts/make-sboms.sh --artifacts DIR --out DIR [--syft PATH]
#
#   --artifacts  shield-<target>.tar.gz and .sha256 of every build (the
#                output of the release build jobs); each archive is checked
#                against its .sha256 first
#   --out        directory to write to (must not exist): shield-<target>.cdx.json
#                for every archive, CycloneDX 1.6 JSON
#   --syft       the syft executable (default: syft in PATH)
#
# The release binaries are built with cargo-auditable, which embeds the exact
# list of crates the binary was compiled from (names and versions, with their
# dependency edges). syft reads that list back out of the binary: the SBOM is
# the dependency graph of the file that ships, for the target and the
# features that were built, not of the workspace. The SBOM names the binary
# by its SHA-256 (the version of its top-level component).
#
# Fails when a binary carries no such list or an implausibly short one (an
# SBOM that silently lists nothing is worse than none), when the digest of
# the binary is not in its SBOM, and when an archive does not match its
# .sha256.
set -eu

log() { printf '%s\n' "make-sboms.sh: $*" >&2; }
die() {
    log "error: $*"
    exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }

ART=""
OUT=""
SYFT=syft
while [ $# -gt 0 ]; do
    case "$1" in
    --artifacts | --out | --syft)
        [ $# -ge 2 ] || die "$1 needs a value"
        case "$1" in
        --artifacts) ART=$2 ;;
        --out) OUT=$2 ;;
        --syft) SYFT=$2 ;;
        esac
        shift 2
        ;;
    -h | --help)
        sed -n '2,/^set -eu$/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
        exit 0
        ;;
    *) die "unknown argument: $1" ;;
    esac
done
[ -n "$ART" ] && [ -n "$OUT" ] || die "missing argument (see --help)"
[ -d "$ART" ] || die "no such directory: $ART"
[ ! -e "$OUT" ] || die "$OUT exists already"
have "$SYFT" || die "syft not found: $SYFT"
have sha256sum || die "sha256sum is needed"

# The fewest crates a plausible shield binary lists (it has several hundred).
MIN_CRATES=100

ART=$(CDPATH='' cd -- "$ART" && pwd)
mkdir -p "$OUT"
OUT=$(CDPATH='' cd -- "$OUT" && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/shield-sbom.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
trap 'exit 1' INT TERM HUP

# syft neither checks for a newer version nor reads a configuration from here.
SYFT_CHECK_FOR_APP_UPDATE=false
export SYFT_CHECK_FOR_APP_UPDATE
cd "$WORK"

found=0
for f in "$ART"/shield-*.tar.gz; do
    [ -f "$f" ] || continue
    name=$(basename -- "$f")
    case "$name" in
    shield-offline-*) continue ;;
    esac
    target=${name#shield-}
    target=${target%.tar.gz}
    [ -f "$f.sha256" ] || die "$name has no .sha256"
    (cd "$ART" && sha256sum -c "$name.sha256" >/dev/null) || die "$name does not match its .sha256"

    dir="$WORK/$target"
    mkdir "$dir"
    tar -xzf "$f" -C "$dir" ./shield
    bin="$dir/shield"
    [ -f "$bin" ] && [ ! -L "$bin" ] || die "$name holds no regular file ./shield"
    digest=$(sha256sum "$bin" | cut -d ' ' -f 1)

    sbom="$OUT/shield-$target.cdx.json"
    # Only the cargo-auditable data of the binary (tag "rust"); the name of the
    # top-level component says which archive it belongs to.
    "$SYFT" scan "file:$bin" --select-catalogers rust --source-name "shield-$target" \
        -o "cyclonedx-json@1.6=$sbom" || die "syft failed on $name"
    [ -s "$sbom" ] || die "no SBOM was written for $name"

    crates=$(grep -o '"purl":"pkg:cargo/[^"?]*' "$sbom" | sort -u | wc -l | tr -d ' ')
    [ "$crates" -ge "$MIN_CRATES" ] ||
        die "$name: only $crates crates in its SBOM (at least $MIN_CRATES expected): is the binary built with cargo auditable?"
    for want in 'pkg:cargo/shield-core@' 'pkg:cargo/rustls@' 'pkg:cargo/tokio@'; do
        grep -q "\"purl\":\"$want" "$sbom" || die "$name: its SBOM lists no $want"
    done
    grep -q "sha256:$digest" "$sbom" || die "$name: the SHA-256 of the binary ($digest) is not in its SBOM"
    log "shield-$target.cdx.json: $crates crates, binary sha256:$digest"
    rm -rf "$dir"
    found=$((found + 1))
done
[ "$found" -gt 0 ] || die "no shield-*.tar.gz in $ART"
log "$found SBOMs in $OUT"
