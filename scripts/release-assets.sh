#!/bin/sh
# Assembles every asset of a release from the outputs of the build jobs: the
# binary archives, the rpm and deb and the offline bundle of each Linux
# architecture (all with the static binary), the public key, and one
# checksum list over everything, signed. Used by .github/workflows/release.yml
# (also in its dry run) and runnable by hand:
#
#   sh scripts/release-assets.sh --artifacts DIR --models DIR --version X.Y.Z \
#       --out DIR [--arches "amd64 arm64"] [--sign-key FILE] [--extra DIR]
#
#   --artifacts  shield-<target>.tar.gz and .sha256 of every build; the
#                static builds shield-x86_64-unknown-linux-musl (amd64) and
#                shield-aarch64-unknown-linux-musl (arm64) are required for
#                the architectures of --arches
#   --models     a models directory (shield models fetch --all --dir DIR),
#                already verified: it goes into every offline bundle
#   --arches     the Linux architectures to package (default: amd64 arm64)
#   --sign-key   sign the packages, the bundles and SHA256SUMS with this
#                ASCII-armored private key (passphrase: SHIELD_SIGN_PASSPHRASE)
#   --extra      a directory of further files (the SBOMs of
#                scripts/make-sboms.sh): each is copied unchanged into DIR and
#                listed in SHA256SUMS, so the signature covers it; a name
#                that DIR holds already is refused
#
# Writes to DIR (which must not exist): the archives and their .sha256, the
# packages and the bundles with a .sha256 each, RPM-GPG-KEY-llm-shield (when
# signed), SHA256SUMS over every other file and SHA256SUMS.asc. Each bundle
# is installed once with install-offline.sh --root (no root needed) before
# it is accepted. Fails when a required piece is missing or an asset is too
# large for a GitHub release (2 GiB).
set -eu

log() { printf '%s\n' "release-assets.sh: $*" >&2; }
die() {
    log "error: $*"
    exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }

passphrase=${SHIELD_SIGN_PASSPHRASE:-}
unset SHIELD_SIGN_PASSPHRASE

ART=""
MODELS=""
VERSION=""
OUT=""
ARCHES="amd64 arm64"
SIGN_KEY=""
EXTRA=""
while [ $# -gt 0 ]; do
    case "$1" in
    --artifacts | --models | --version | --out | --arches | --sign-key | --extra)
        [ $# -ge 2 ] || die "$1 needs a value"
        case "$1" in
        --artifacts) ART=$2 ;;
        --models) MODELS=$2 ;;
        --version) VERSION=$2 ;;
        --out) OUT=$2 ;;
        --arches) ARCHES=$2 ;;
        --sign-key)
            [ -n "$2" ] || die "--sign-key needs a file name"
            SIGN_KEY=$2
            ;;
        --extra) EXTRA=$2 ;;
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
[ -n "$ART" ] && [ -n "$MODELS" ] && [ -n "$VERSION" ] && [ -n "$OUT" ] || die "missing argument (see --help)"
[ -d "$ART" ] || die "no such directory: $ART"
[ -d "$MODELS" ] || die "no such directory: $MODELS"
[ ! -e "$OUT" ] || die "$OUT exists already"
case "$VERSION" in
*[!A-Za-z0-9.+-]* | '') die "--version contains unexpected characters: $VERSION" ;;
esac
[ -z "$SIGN_KEY" ] || [ -f "$SIGN_KEY" ] || die "no such key file: $SIGN_KEY"
[ -z "$EXTRA" ] || [ -d "$EXTRA" ] || die "no such directory: $EXTRA"

SRC=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
ART=$(CDPATH='' cd -- "$ART" && pwd)
MODELS=$(CDPATH='' cd -- "$MODELS" && pwd)
case "$SIGN_KEY" in
'' | /*) ;;
*) SIGN_KEY="$(pwd)/$SIGN_KEY" ;;
esac
mkdir -p "$OUT"
OUT=$(CDPATH='' cd -- "$OUT" && pwd)
WORK=$(mktemp -d "${TMPDIR:-/tmp}/shield-release.XXXXXX")
GPG_DIR=""
cleanup() {
    if [ -n "$GPG_DIR" ]; then
        GNUPGHOME="$GPG_DIR" gpgconf --kill all >/dev/null 2>&1 || true
        rm -rf "$GPG_DIR"
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

sum() { (cd "$(dirname -- "$1")" && sha256sum "$(basename -- "$1")"); }

# ---- 1. the archives of the build jobs, checked
found=0
for f in "$ART"/shield-*.tar.gz; do
    [ -f "$f" ] || continue
    name=$(basename -- "$f")
    [ -f "$f.sha256" ] || die "$name has no .sha256"
    (cd "$ART" && sha256sum -c "$name.sha256" >/dev/null) || die "$name does not match its .sha256"
    cp "$f" "$f.sha256" "$OUT/"
    found=$((found + 1))
done
[ "$found" -gt 0 ] || die "no shield-*.tar.gz in $ART"
log "$found binary archives checked"

KEY_NAME=RPM-GPG-KEY-llm-shield

# ---- 1b. further files (the SBOMs), unchanged
if [ -n "$EXTRA" ]; then
    extras=0
    for f in "$EXTRA"/*; do
        [ -f "$f" ] && [ ! -L "$f" ] || die "$f is not a regular file (--extra)"
        name=$(basename -- "$f")
        case "$name" in
        SHA256SUMS | SHA256SUMS.asc | "$KEY_NAME") die "--extra: $name is written by this script" ;;
        esac
        [ ! -e "$OUT/$name" ] || die "--extra: $name exists already"
        cp "$f" "$OUT/$name"
        extras=$((extras + 1))
    done
    log "$extras further files from $EXTRA"
fi

# ---- 2. per architecture: packages and the offline bundle, static binary
for arch in $ARCHES; do
    case "$arch" in
    amd64) target=x86_64-unknown-linux-musl ;;
    arm64) target=aarch64-unknown-linux-musl ;;
    *) die "unknown architecture: $arch" ;;
    esac
    tgz="$ART/shield-$target.tar.gz"
    [ -f "$tgz" ] || die "the static build shield-$target.tar.gz is missing: no $arch packages or bundle without it"
    mkdir -p "$WORK/bin-$arch"
    tar -xzf "$tgz" -C "$WORK/bin-$arch" ./shield
    bin="$WORK/bin-$arch/shield"
    [ -f "$bin" ] && [ ! -L "$bin" ] || die "shield-$target.tar.gz holds no regular file ./shield"

    set --
    [ -z "$SIGN_KEY" ] || set -- --sign-key "$SIGN_KEY"
    SHIELD_SIGN_PASSPHRASE="$passphrase" sh "$SRC/scripts/build-packages.sh" --binary "$bin" \
        --version "$VERSION" --arch "$arch" --out "$WORK/pkg-$arch" "$@" ||
        die "build-packages.sh failed for $arch"
    if [ -n "$SIGN_KEY" ]; then
        if [ -f "$OUT/$KEY_NAME" ]; then
            cmp -s "$OUT/$KEY_NAME" "$WORK/pkg-$arch/$KEY_NAME" || die "the packages of $arch carry another key"
        else
            cp "$WORK/pkg-$arch/$KEY_NAME" "$OUT/"
        fi
    fi

    SHIELD_SIGN_PASSPHRASE="$passphrase" sh "$SRC/scripts/make-offline-bundle.sh" --binary "$bin" \
        --models "$MODELS" --version "$VERSION" --target "$target" --out "$WORK/bundle-$arch" \
        --packages "$WORK/pkg-$arch" "$@" || die "make-offline-bundle.sh failed for $arch"
    bundle="shield-offline-$VERSION-$target"
    rm -rf "${WORK:?}/bundle-$arch/$bundle"

    # The bundle installs: its checksums, its signature (with the public
    # key only) and the installer, into a scratch root.
    mkdir "$WORK/try-$arch" "$WORK/root-$arch"
    tar -xzf "$WORK/bundle-$arch/$bundle.tar.gz" -C "$WORK/try-$arch"
    set --
    if [ -n "$SIGN_KEY" ]; then
        mkdir -m 700 "$WORK/gnupg-$arch"
        GNUPGHOME="$WORK/gnupg-$arch" gpg --batch --quiet --import "$OUT/$KEY_NAME"
        set -- --require-signature
    fi
    GNUPGHOME="$WORK/gnupg-$arch" sh "$WORK/try-$arch/$bundle/install-offline.sh" --root "$WORK/root-$arch" "$@" \
        >"$WORK/install-$arch.log" 2>&1 || {
        cat "$WORK/install-$arch.log" >&2
        die "the $arch bundle does not install"
    }
    [ -f "$WORK/root-$arch/usr/local/bin/shield" ] || die "the $arch bundle installed no binary"
    GNUPGHOME="$WORK/gnupg-$arch" gpgconf --kill all >/dev/null 2>&1 || true
    rm -rf "${WORK:?}/try-$arch" "${WORK:?}/root-$arch"
    log "$arch: the bundle installs (install-offline.sh --root $*)"

    for f in "$WORK/pkg-$arch"/*.rpm "$WORK/pkg-$arch"/*.deb "$WORK/bundle-$arch/$bundle.tar.gz"; do
        name=$(basename -- "$f")
        # GitHub renames an asset with "~" (a pre-release version); the
        # checksum files would then name a file that does not exist.
        asset=$(printf '%s' "$name" | tr '~' '-')
        cp "$f" "$OUT/$asset"
        sum "$OUT/$asset" >"$OUT/$asset.sha256"
    done
    rm -rf "${WORK:?}/pkg-$arch" "${WORK:?}/bundle-$arch" "${WORK:?}/bin-$arch"
done

# ---- 3. size limit of a release asset
for f in "$OUT"/*; do
    size=$(wc -c <"$f" | tr -d ' ')
    [ "$size" -lt 2147483648 ] || die "$(basename -- "$f") is $size bytes: GitHub refuses release assets of 2 GiB or more"
done

# ---- 4. one checksum list over every asset, signed
(cd "$OUT" && find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name SHA256SUMS.asc | sed 's|^\./||' |
    LC_ALL=C sort | while IFS= read -r f; do sha256sum "$f"; done) >"$WORK/SHA256SUMS"
cp "$WORK/SHA256SUMS" "$OUT/SHA256SUMS"
if [ -n "$SIGN_KEY" ]; then
    have gpg || die "gpg is needed to sign"
    base=${TMPDIR:-/tmp}
    [ ${#base} -le 60 ] || base=/tmp
    GPG_DIR=$(mktemp -d "$base/shield-gpg.XXXXXX")
    gpg --homedir "$GPG_DIR" --batch --no-tty --quiet --import "$SIGN_KEY" || die "gpg could not read $SIGN_KEY"
    printf '%s\n' "$passphrase" | gpg --homedir "$GPG_DIR" --batch --no-tty --quiet --pinentry-mode loopback \
        --passphrase-fd 0 --armor --output "$OUT/SHA256SUMS.asc" --detach-sign "$OUT/SHA256SUMS" ||
        die "gpg could not sign SHA256SUMS"
    # Checked as the receiving side does: the public key only.
    mkdir -m 700 "$WORK/verify"
    gpg --homedir "$WORK/verify" --batch --quiet --import "$OUT/$KEY_NAME"
    gpg --homedir "$WORK/verify" --batch --quiet --verify "$OUT/SHA256SUMS.asc" "$OUT/SHA256SUMS" 2>/dev/null ||
        die "SHA256SUMS.asc does not verify with $KEY_NAME"
    GNUPGHOME="$WORK/verify" gpgconf --kill all >/dev/null 2>&1 || true
    log "SHA256SUMS signed and checked with $KEY_NAME"
else
    log "NOTE: nothing is signed (no --sign-key)"
fi
(cd "$OUT" && sha256sum -c --quiet SHA256SUMS) || die "SHA256SUMS does not match"
log "$(wc -l <"$OUT/SHA256SUMS" | tr -d ' ') assets in $OUT/SHA256SUMS"
ls -l "$OUT" >&2
