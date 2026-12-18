#!/bin/sh
# Builds the llm-shield rpm and deb from an already built `shield` binary.
#
#   sh scripts/build-packages.sh --binary PATH --version X.Y.Z \
#       --arch amd64|arm64 --out DIR [--release N] [--sign-key FILE]
#
# Needs nfpm (https://nfpm.goreleaser.com). Writes the two packages and
# SHA256SUMS to DIR. No network access.
#
# --sign-key FILE signs the rpm, the deb (debsign "origin") and SHA256SUMS
# (SHA256SUMS.asc) with the ASCII-armored OpenPGP private key in FILE (RSA,
# 2048 bits or more), and writes its public key to DIR/RPM-GPG-KEY-llm-shield.
# The passphrase is read from SHIELD_SIGN_PASSPHRASE, never from an argument.
# Needs gpg. Without --sign-key the packages are not signed. See
# deploy/packaging/README.md.
#
# Use the static (musl) binary for packages that must install on RHEL 8 / 9.
# A dynamically linked glibc binary gets a dependency on glibc 2.35 or later
# (the release build host), or newer if the binary needs it.
#
# SOURCE_DATE_EPOCH sets the file times (default: the time of the last commit).
set -eu

NFPM_TESTED=2.49.1
GLIBC_FLOOR=2.35
PUBKEY_NAME=RPM-GPG-KEY-llm-shield

usage() {
    cat <<USAGE
Usage: build-packages.sh --binary PATH --version X.Y.Z --arch amd64|arm64 --out DIR [--release N] [--sign-key FILE]
(passphrase of the signing key: environment variable SHIELD_SIGN_PASSPHRASE)
USAGE
}

log() { printf '%s\n' "build-packages.sh: $*" >&2; }
die() { log "error: $*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# Kept in a shell variable only: no child process inherits it unasked.
passphrase=${SHIELD_SIGN_PASSPHRASE:-}
unset SHIELD_SIGN_PASSPHRASE

BINARY=""
VERSION=""
ARCH=""
OUT=""
RELEASE=1
SIGN_KEY=""

while [ $# -gt 0 ]; do
    case "$1" in
        --binary | --version | --arch | --out | --release | --sign-key)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in
                --binary) BINARY=$2 ;;
                --version) VERSION=$2 ;;
                --arch) ARCH=$2 ;;
                --out) OUT=$2 ;;
                --release) RELEASE=$2 ;;
                --sign-key)
                    # An empty value must not silently give unsigned packages.
                    [ -n "$2" ] || die "--sign-key needs a file name"
                    SIGN_KEY=$2 ;;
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
if [ -n "$SIGN_KEY" ]; then
    [ -f "$SIGN_KEY" ] || die "no such key file: $SIGN_KEY"
    grep -q -e '-----BEGIN PGP PRIVATE KEY BLOCK-----' "$SIGN_KEY" ||
        die "$SIGN_KEY is not an ASCII-armored OpenPGP private key"
    have gpg || die "--sign-key needs gpg, which is not installed"
fi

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
GPG_DIR=""
cleanup() {
    if [ -n "$GPG_DIR" ]; then
        GNUPGHOME="$GPG_DIR" gpgconf --kill all >/dev/null 2>&1 || true
        rm -rf "$GPG_DIR"
    fi
    rm -rf "$STAGE"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# ---- signing key: checked before anything is built

# gpg_tmp ARG...: gpg with its own keyring, removed when the script ends.
gpg_tmp() { gpg --homedir "$GPG_DIR" --batch --no-tty --quiet "$@"; }
# gpg_sign KEY FILE SIGNATURE: armored detached signature. The passphrase goes
# through a pipe from a shell builtin, so it is in no argument list and no file.
gpg_sign() {
    printf '%s\n' "$passphrase" | gpg_tmp --pinentry-mode loopback --passphrase-fd 0 \
        --local-user "$1" --armor --output "$3" --detach-sign "$2"
}
# valid_sig SIGNATURE FILE: "signing-fingerprint algorithm primary-fingerprint"
# of a good signature, nothing otherwise.
valid_sig() {
    gpg_tmp --status-fd 1 --verify "$1" "$2" 2>/dev/null |
        awk '$2 == "VALIDSIG" { print $3, $9, $NF }'
}

SIGN_FPR=""
PRIMARY_FPR=""
KEY_FILE=""
KEY_ID=""
if [ -n "$SIGN_KEY" ]; then
    # gpg-agent's socket path is limited to about 100 bytes.
    base=${TMPDIR:-/tmp}
    [ ${#base} -le 60 ] || base=/tmp
    GPG_DIR=$(mktemp -d "$base/shield-gpg.XXXXXX")
    gpg_tmp --import "$SIGN_KEY" || die "gpg could not read the private key in $SIGN_KEY"
    listing=$(gpg_tmp --with-colons --list-secret-keys)
    [ "$(printf '%s\n' "$listing" | grep -c '^sec:')" = 1 ] ||
        die "$SIGN_KEY must contain exactly one private key"
    [ "$(printf '%s\n' "$listing" | awk -F: '$1 == "sec" { print $15 }')" != "#" ] ||
        die "$SIGN_KEY lacks the primary private key (--export-secret-subkeys), which nfpm cannot use; see deploy/packaging/README.md"
    PRIMARY_FPR=$(printf '%s\n' "$listing" | awk -F: '$1 == "fpr" { print $10; exit }')

    # A trial signature checks the passphrase and the expiry, and shows which
    # (sub)key signs, so that nfpm is told to use the same one.
    : >"$STAGE/probe"
    gpg_sign "$PRIMARY_FPR" "$STAGE/probe" "$STAGE/probe.asc" ||
        die "gpg cannot sign with the key in $SIGN_KEY (wrong or missing SHIELD_SIGN_PASSPHRASE, or an expired or revoked key)"
    sig=$(valid_sig "$STAGE/probe.asc" "$STAGE/probe")
    [ -n "$sig" ] || die "the trial signature of the key in $SIGN_KEY does not verify (expired or revoked key?)"
    SIGN_FPR=${sig%% *}
    algo=${sig#* }
    algo=${algo%% *}
    KEY_ID=$(printf '%s' "$SIGN_FPR" | tail -c 16)
    bits=$(printf '%s\n' "$listing" | awk -F: -v id="$KEY_ID" '($1 == "sec" || $1 == "ssb") && $5 == id { print $3 }')
    # RHEL 8 rpm cannot verify EdDSA; small RSA keys are refused by RHEL 9.
    [ "$algo" = 1 ] && [ "${bits:-0}" -ge 2048 ] ||
        die "the signing key must be RSA with 2048 bits or more (RHEL 8 / 9 cannot verify other packages)"

    # A link, so that nfpm needs no copy of the key and no escaping of its path.
    key_dir=$(CDPATH='' cd -- "$(dirname -- "$SIGN_KEY")" && pwd)
    ln -s "$key_dir/$(basename -- "$SIGN_KEY")" "$STAGE/sign-key.asc"
    KEY_FILE=./sign-key.asc
    unset NFPM_PASSPHRASE NFPM_RPM_PASSPHRASE NFPM_DEB_PASSPHRASE
fi

umask 022
DOC="$STAGE/root/usr/share/doc/llm-shield"
# The kernel drop's nftables file is data, not documentation: minimised
# images leave /usr/share/doc out, and a drop-in of the unit may load it.
KDROP="$STAGE/root/usr/share/llm-shield/kernel-drop"
mkdir -p "$STAGE/root/usr/bin" "$STAGE/root/usr/lib/systemd/system" "$DOC/docs" "$DOC/config" "$DOC/kernel-drop" \
    "$KDROP" "$STAGE/scripts" "$STAGE/pkg"
cp "$BINARY" "$STAGE/root/usr/bin/shield"
cp "$SRC/deploy/kernel-drop/shield-block.nft" "$KDROP/"
cp "$SRC/deploy/kernel-drop/README.md" "$DOC/kernel-drop/"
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
    -e "s|@SIGN_KEY_FILE@|$KEY_FILE|" \
    -e "s|@SIGN_KEY_ID@|$KEY_ID|" \
    "$SRC/deploy/packaging/nfpm.yaml" >"$STAGE/nfpm.yaml"

# ---- build

for packager in rpm deb; do
    (cd "$STAGE" && NFPM_PASSPHRASE="$passphrase" nfpm package --config nfpm.yaml --packager "$packager" --target pkg/) >&2 ||
        die "nfpm failed for $packager"
done

if [ -n "$SIGN_KEY" ]; then
    # Never report "signed" for a deb whose signature does not verify.
    if have ar; then
        for deb in "$STAGE"/pkg/*.deb; do
            mkdir "$STAGE/debcheck"
            (cd "$STAGE/debcheck" && ar x "$deb") || die "cannot unpack $(basename "$deb")"
            (cd "$STAGE/debcheck" && cat debian-binary control.tar.* data.tar.* >../signed-data) ||
                die "unexpected members in $(basename "$deb")"
            sig=$(valid_sig "$STAGE/debcheck/_gpgorigin" "$STAGE/signed-data")
            [ "${sig%% *}" = "$SIGN_FPR" ] || die "the signature of $(basename "$deb") does not verify"
            rm -rf "$STAGE/debcheck" "$STAGE/signed-data"
        done
        log "checked the signature of the deb"
    else
        log "NOTE: ar is not installed, so the signature of the deb was not checked here"
    fi
    gpg_tmp --armor --export-options export-minimal --export "$PRIMARY_FPR" >"$STAGE/pkg/$PUBKEY_NAME"
    [ -s "$STAGE/pkg/$PUBKEY_NAME" ] || die "gpg could not export the public key"
fi

mkdir -p "$OUT"
# A signature or key left by an earlier signed build would not match these files.
for f in "$OUT/SHA256SUMS.asc" "$OUT/$PUBKEY_NAME"; do
    [ ! -e "$f" ] || { rm -f "$f"; log "removed $f of an earlier build"; }
done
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

if [ -n "$SIGN_KEY" ]; then
    gpg_sign "$SIGN_FPR!" "$OUT/SHA256SUMS" "$STAGE/SHA256SUMS.asc" || die "gpg could not sign SHA256SUMS"
    cp "$STAGE/SHA256SUMS.asc" "$OUT/SHA256SUMS.asc"
    log "wrote $OUT/SHA256SUMS.asc"
    log "SIGNED: rpm, deb and SHA256SUMS, with GPG key $SIGN_FPR"
    [ "$SIGN_FPR" = "$PRIMARY_FPR" ] || log "        (a signing subkey of $PRIMARY_FPR)"
    log "        Give the fingerprint to the installing side by another channel than the packages."
else
    log "NOTE: the packages are NOT signed (no --sign-key): they install, but their origin cannot be verified."
fi
