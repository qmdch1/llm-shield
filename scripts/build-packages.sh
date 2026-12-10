#!/bin/sh
# Builds the llm-shield rpm and deb from an already built `shield` binary.
#
#   sh scripts/build-packages.sh --binary PATH --version X.Y.Z \
#       --arch amd64|arm64 --out DIR [--release N]
#
# Needs nfpm (https://nfpm.goreleaser.com). Writes the two packages and
# SHA256SUMS to DIR. No network access.
#
# Use the static (musl) binary for packages that must install on RHEL 8 / 9.
# A dynamically linked glibc binary gets a dependency on glibc 2.35 or later
# (the release build host), or newer if the binary needs it.
#
# SOURCE_DATE_EPOCH sets the file times (default: the time of the last commit).
set -eu

NFPM_TESTED=2.49.1
GLIBC_FLOOR=2.35

usage() {
    cat <<USAGE
Usage: build-packages.sh --binary PATH --version X.Y.Z --arch amd64|arm64 --out DIR [--release N]
USAGE
}

log() { printf '%s\n' "build-packages.sh: $*" >&2; }
die() { log "error: $*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

BINARY=""
VERSION=""
ARCH=""
OUT=""
RELEASE=1

while [ $# -gt 0 ]; do
    case "$1" in
        --binary | --version | --arch | --out | --release)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in
                --binary) BINARY=$2 ;;
                --version) VERSION=$2 ;;
                --arch) ARCH=$2 ;;
                --out) OUT=$2 ;;
                --release) RELEASE=$2 ;;
            esac
            shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; die "unknown argument: $1" ;;
    esac
done

[ -n "$BINARY" ] && [ -n "$VERSION" ] && [ -n "$ARCH" ] && [ -n "$OUT" ] || { usage >&2; die "missing argument"; }
[ -f "$BINARY" ] || die "no such binary: $BINARY"
case "$VERSION" in
    *[!A-Za-z0-9.+-]*) die "--version contains unexpected characters: $VERSION" ;;
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) die "--version must look like X.Y.Z (no leading v): $VERSION" ;;
esac
case "$RELEASE" in
    '' | *[!0-9]*) die "--release must be a number: $RELEASE" ;;
esac
case "$ARCH" in
    amd64) want_machine=62 ;;
    arm64) want_machine=183 ;;
    *) die "--arch must be amd64 or arm64: $ARCH" ;;
esac

have nfpm || die "nfpm is not installed (https://nfpm.goreleaser.com/docs/install/; tested with $NFPM_TESTED)"
nfpm_version=$(nfpm --version 2>&1 | sed -n 's/^GitVersion:[[:space:]]*//p')
log "nfpm ${nfpm_version:-unknown version} (tested with $NFPM_TESTED)"

# ---- inspect the ELF header (no readelf / file needed)

# le OFFSET LENGTH: unsigned little-endian integer at OFFSET of the binary.
le() {
    od -An -v -tu1 -j"$1" -N"$2" "$BINARY" |
        awk '{ for (i = 1; i <= NF; i++) b[++n] = $i } END { v = 0; for (i = n; i > 0; i--) v = v * 256 + b[i]; printf "%.0f\n", v }'
}

magic=$(od -An -tx1 -N6 "$BINARY" | tr -d ' \n')
[ "$magic" = 7f454c460201 ] || die "$BINARY is not a 64-bit little-endian Linux (ELF) binary"
machine=$(le 18 2)
[ "$machine" = "$want_machine" ] || die "$BINARY is not an $ARCH binary (ELF machine $machine)"

interp=""
phoff=$(le 32 8)
phentsize=$(le 54 2)
phnum=$(le 56 2)
i=0
while [ "$i" -lt "$phnum" ]; do
    hdr=$((phoff + i * phentsize))
    if [ "$(le "$hdr" 4)" = 3 ]; then # PT_INTERP: dynamically linked
        interp=$(dd if="$BINARY" bs=1 skip="$(le $((hdr + 8)) 8)" count="$(le $((hdr + 32)) 8)" 2>/dev/null | tr -d '\000')
        break
    fi
    i=$((i + 1))
done

LIBC_NOTE="Statically linked: runs on any $ARCH Linux, whatever its C library."
GLIBC_MIN=""
case "$interp" in
    '') ;;
    */ld-linux*)
        GLIBC_MIN=$({
            echo "$GLIBC_FLOOR"
            LC_ALL=C grep -ao 'GLIBC_2\.[0-9][0-9]*' "$BINARY" | sed 's/^GLIBC_//' || true
        } | awk -F. '$2 + 0 > max { max = $2 + 0; v = $0 } END { print v }')
        LIBC_NOTE="Requires glibc $GLIBC_MIN or later (not installable on RHEL 8 / 9)."
        log "dynamically linked binary: the packages depend on glibc >= $GLIBC_MIN" ;;
    *) die "$BINARY needs the loader $interp: only static or glibc binaries can be packaged" ;;
esac

# ---- staging directory

SRC=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
UNIT_SRC="$SRC/deploy/systemd/shield.service"
for f in "$UNIT_SRC" "$SRC/LICENSE" "$SRC/NOTICE" "$SRC/THIRD-PARTY-LICENSES.md" \
    "$SRC/config/shield.example.yaml" "$SRC/deploy/packaging/nfpm.yaml"; do
    [ -f "$f" ] || die "missing file in the source tree: $f"
done

if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git -C "$SRC" log -1 --format=%ct 2>/dev/null || date +%s)
fi
export SOURCE_DATE_EPOCH

STAGE=$(mktemp -d "${TMPDIR:-/tmp}/shield-pkg.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
trap 'exit 1' INT TERM HUP

umask 022
DOC="$STAGE/root/usr/share/doc/llm-shield"
mkdir -p "$STAGE/root/usr/bin" "$STAGE/root/usr/lib/systemd/system" "$DOC/docs" "$DOC/config" "$STAGE/scripts" "$STAGE/pkg"
cp "$BINARY" "$STAGE/root/usr/bin/shield"
cp "$SRC/LICENSE" "$SRC/NOTICE" "$SRC/THIRD-PARTY-LICENSES.md" "$DOC/"
for f in "$SRC/README.md" "$SRC/SECURITY.md" "$SRC/CHANGELOG.md"; do
    [ ! -f "$f" ] || cp "$f" "$DOC/"
done
cp "$SRC"/docs/*.md "$DOC/docs/"
# The Korean operator guides, when the tree has them.
if [ -d "$SRC/docs/ko" ]; then
    mkdir "$DOC/docs/ko"
    cp "$SRC"/docs/ko/*.md "$DOC/docs/ko/"
fi
cp "$SRC/config/shield.example.yaml" "$DOC/config/"
cp "$SRC"/deploy/packaging/scripts/*.sh "$STAGE/scripts/"
find "$STAGE/root" -type d -exec chmod 755 {} +
find "$STAGE/root" -type f -exec chmod 644 {} +
chmod 755 "$STAGE/root/usr/bin/shield"
# The packaged unit is the shipped unit with only the binary path changed.
[ "$(grep -c '^ExecStart=/usr/local/bin/shield ' "$UNIT_SRC")" = 1 ] ||
    die "$UNIT_SRC: expected exactly one 'ExecStart=/usr/local/bin/shield ...' line"
sed 's|^ExecStart=/usr/local/bin/shield |ExecStart=/usr/bin/shield |' "$UNIT_SRC" \
    >"$STAGE/root/usr/lib/systemd/system/shield.service"

# One timestamp for every file, so that the same inputs give the same packages.
stamp=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S 2>/dev/null ||
    date -u -r "$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S) || die "cannot format SOURCE_DATE_EPOCH"
TZ=UTC0 find "$STAGE/root" "$STAGE/scripts" -exec touch -t "$stamp" {} +

if [ -n "$GLIBC_MIN" ]; then
    rpm_dep="- \"glibc >= $GLIBC_MIN\""
    deb_dep="- \"libc6 (>= $GLIBC_MIN)\""
else
    rpm_dep=""
    deb_dep=""
fi
sed -e "s|@ARCH@|$ARCH|" \
    -e "s|@VERSION@|$VERSION|" \
    -e "s|@RELEASE@|$RELEASE|" \
    -e "s|@LIBC_NOTE@|$LIBC_NOTE|" \
    -e "s|@GLIBC_DEPENDS_RPM@|$rpm_dep|" \
    -e "s|@GLIBC_DEPENDS_DEB@|$deb_dep|" \
    "$SRC/deploy/packaging/nfpm.yaml" >"$STAGE/nfpm.yaml"

# ---- build

for packager in rpm deb; do
    (cd "$STAGE" && nfpm package --config nfpm.yaml --packager "$packager" --target pkg/) >&2 ||
        die "nfpm failed for $packager"
done

mkdir -p "$OUT"
sums="$STAGE/SHA256SUMS"
: >"$sums"
for f in "$STAGE"/pkg/*; do
    name=$(basename "$f")
    cp "$f" "$OUT/$name"
    if have sha256sum; then
        (cd "$OUT" && sha256sum "$name") >>"$sums"
    else
        (cd "$OUT" && shasum -a 256 "$name") >>"$sums"
    fi
    log "wrote $OUT/$name"
done
cp "$sums" "$OUT/SHA256SUMS"
log "wrote $OUT/SHA256SUMS"
