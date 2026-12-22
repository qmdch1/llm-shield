#!/bin/sh
# Assembles the offline (air-gapped) installation bundle of LLM Shield.
#
#   sh scripts/make-offline-bundle.sh --binary PATH --models DIR --version X.Y.Z \
#       --target TRIPLE --out DIR [--packages DIR] [--sign KEYID | --sign-key FILE]
#
# Writes DIR/shield-offline-<version>-<target>/, the same as a .tar.gz and its
# .sha256. No network access. See deploy/offline/README.md.
#
#   --binary    the Linux `shield` binary (x86_64: use the static musl build)
#   --models    a models directory made by `shield models fetch --dir DIR`
#   --packages  also include the *.rpm / *.deb of this directory and, for signed
#               packages (build-packages.sh --sign-key), their public key
#               RPM-GPG-KEY-llm-shield, SHA256SUMS and SHA256SUMS.asc
#   --with-classifier-model DIR
#               also include the prompt-injection classifier model (about 300 MB;
#               not in a default bundle) from DIR, which holds the files of
#               `shield models fetch --classifier --dir DIR` (prompt-injection-
#               guard-small.onnx and .tokenizer.json) or the upstream repository
#               layout (DIR/prompt-injection-guard-small/onnx/model_quantized.onnx,
#               tokenizer.json). Size and SHA-256 of each file are checked against
#               the values Shield pins (deploy/offline/classifier-model.pins);
#               the files go to models/ of the bundle, where install-offline.sh
#               puts them next to the media models. Needs no network access.
#   --sign      add SHA256SUMS.asc, a detached GPG signature of SHA256SUMS
#               made with KEYID of the caller's keyring
#   --sign-key  the same with the ASCII-armored private key in FILE, in a
#               temporary keyring (the key of build-packages.sh --sign-key);
#               its passphrase is read from SHIELD_SIGN_PASSPHRASE
#
# SOURCE_DATE_EPOCH sets the file times (default: the time of the last commit).
# SHIELD_BUNDLE_ALLOW_ANY_BINARY=1 skips the Linux binary check (tests only).
# SHIELD_BUNDLE_CLASSIFIER_PINS=FILE reads the classifier pins from FILE (tests only).
set -eu

usage() {
    cat <<USAGE
Usage: make-offline-bundle.sh --binary PATH --models DIR --version X.Y.Z --target TRIPLE --out DIR
                              [--packages DIR] [--with-classifier-model DIR]
                              [--sign KEYID | --sign-key FILE]
USAGE
}

log() { printf '%s\n' "make-offline-bundle.sh: $*" >&2; }
die() { log "error: $*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# Kept in a shell variable only: no child process inherits it unasked.
passphrase=${SHIELD_SIGN_PASSPHRASE:-}
unset SHIELD_SIGN_PASSPHRASE

BINARY=""
MODELS=""
VERSION=""
TARGET=""
OUT=""
PACKAGES=""
SIGN=""
SIGN_KEY=""
CLASSIFIER=""

while [ $# -gt 0 ]; do
    case "$1" in
        --binary | --models | --version | --target | --out | --packages | --with-classifier-model | --sign | --sign-key)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in
                --binary) BINARY=$2 ;;
                --models) MODELS=$2 ;;
                --version) VERSION=$2 ;;
                --target) TARGET=$2 ;;
                --out) OUT=$2 ;;
                --packages) PACKAGES=$2 ;;
                --with-classifier-model)
                    # An empty value must not silently give a bundle without it.
                    [ -n "$2" ] || die "--with-classifier-model needs a directory"
                    CLASSIFIER=$2 ;;
                --sign) SIGN=$2 ;;
                --sign-key)
                    # An empty value must not silently give an unsigned bundle.
                    [ -n "$2" ] || die "--sign-key needs a file name"
                    SIGN_KEY=$2 ;;
            esac
            shift 2 ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; die "unknown argument: $1" ;;
    esac
done

[ -n "$BINARY" ] && [ -n "$MODELS" ] && [ -n "$VERSION" ] && [ -n "$TARGET" ] && [ -n "$OUT" ] ||
    { usage >&2; die "missing argument"; }
[ -f "$BINARY" ] || die "no such binary: $BINARY"
[ -d "$MODELS" ] || die "no such models directory: $MODELS"
[ -z "$PACKAGES" ] || [ -d "$PACKAGES" ] || die "no such packages directory: $PACKAGES"
[ -z "$CLASSIFIER" ] || [ -d "$CLASSIFIER" ] || die "no such classifier model directory: $CLASSIFIER"
case "$VERSION" in
    *[!A-Za-z0-9.+-]*) die "--version contains unexpected characters: $VERSION" ;;
esac
case "$TARGET" in
    *[!A-Za-z0-9_-]*) die "--target contains unexpected characters: $TARGET" ;;
    x86_64-*linux*) want_machine=3e00 ;;
    aarch64-*linux*) want_machine=b700 ;;
    *) die "--target must be an x86_64 or aarch64 Linux target: $TARGET" ;;
esac
if [ "${SHIELD_BUNDLE_ALLOW_ANY_BINARY:-0}" != 1 ]; then
    magic=$(od -An -tx1 -N4 "$BINARY" | tr -d ' \n')
    machine=$(od -An -tx1 -j18 -N2 "$BINARY" | tr -d ' \n')
    [ "$magic" = 7f454c46 ] && [ "$machine" = "$want_machine" ] || die "$BINARY is not a Linux binary for $TARGET"
fi
[ -z "$SIGN" ] || [ -z "$SIGN_KEY" ] || die "--sign and --sign-key exclude each other"
if [ -n "$SIGN" ] || [ -n "$SIGN_KEY" ]; then
    have gpg || die "signing needs gpg, which is not installed"
fi
if [ -n "$SIGN_KEY" ]; then
    [ -f "$SIGN_KEY" ] || die "no such key file: $SIGN_KEY"
    grep -q -e '-----BEGIN PGP PRIVATE KEY BLOCK-----' "$SIGN_KEY" ||
        die "$SIGN_KEY is not an ASCII-armored OpenPGP private key"
fi

sha256_file() {
    if have sha256sum; then
        sha256sum "$1"
    elif have shasum; then
        shasum -a 256 "$1"
    else
        die "sha256sum or shasum is required"
    fi
}

SRC=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
PINS=${SHIELD_BUNDLE_CLASSIFIER_PINS:-$SRC/deploy/offline/classifier-model.pins}
if [ -n "$CLASSIFIER" ]; then
    [ -f "$PINS" ] || die "missing file in the source tree: $PINS"
fi
for f in LICENSE NOTICE THIRD-PARTY-LICENSES.md config/shield.example.yaml \
    deploy/systemd/shield.service deploy/offline/install-offline.sh deploy/offline/README.md \
    deploy/packaging/README.md deploy/kernel-drop/shield-block.nft deploy/kernel-drop/README.md; do
    [ -f "$SRC/$f" ] || die "missing file in the source tree: $f"
done

NAME="shield-offline-$VERSION-$TARGET"
umask 022
mkdir -p "$OUT"
OUT=$(CDPATH='' cd -- "$OUT" && pwd)
B="$OUT/$NAME"
[ ! -e "$B" ] && [ ! -e "$B.tar.gz" ] || die "$B or $B.tar.gz exists already; remove it or choose another --out"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/shield-bundle.XXXXXX")
done_ok=0
GPG_DIR=""
cleanup() {
    if [ -n "$GPG_DIR" ]; then
        GNUPGHOME="$GPG_DIR" gpgconf --kill all >/dev/null 2>&1 || true
        rm -rf "$GPG_DIR"
    fi
    rm -rf "$WORK"
    # Never leave a half-made bundle that looks complete.
    [ "$done_ok" = 1 ] || rm -rf "$B" "$B.tar.gz" "$B.tar.gz.sha256"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# The signing key is tried before anything is built: a wrong passphrase or
# an expired key must not cost a 1 GB bundle.
gpg_tmp() { gpg --homedir "$GPG_DIR" --batch --no-tty --quiet "$@"; }
sign_tmp() { # sign_tmp FILE SIGNATURE: passphrase through a pipe, never an argument
    printf '%s\n' "$passphrase" | gpg_tmp --pinentry-mode loopback --passphrase-fd 0 \
        --local-user "$SIGN_FPR!" --armor --output "$2" --detach-sign "$1"
}
SIGN_FPR=""
if [ -n "$SIGN_KEY" ]; then
    base=${TMPDIR:-/tmp}
    [ ${#base} -le 60 ] || base=/tmp # gpg-agent's socket path is limited
    GPG_DIR=$(mktemp -d "$base/shield-gpg.XXXXXX")
    gpg_tmp --import "$SIGN_KEY" || die "gpg could not read the private key in $SIGN_KEY"
    SIGN_FPR=$(gpg_tmp --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')
    [ -n "$SIGN_FPR" ] || die "$SIGN_KEY holds no private key"
    : >"$WORK/probe"
    sign_tmp "$WORK/probe" "$WORK/probe.asc" ||
        die "gpg cannot sign with the key in $SIGN_KEY (wrong or missing SHIELD_SIGN_PASSPHRASE, or an expired or revoked key)"
    gpg_tmp --verify "$WORK/probe.asc" "$WORK/probe" 2>/dev/null ||
        die "the trial signature of the key in $SIGN_KEY does not verify"
fi

mkdir "$B" "$B/models" "$B/systemd" "$B/config" "$B/docs" "$B/kernel-drop"
cp "$BINARY" "$B/shield"
chmod 755 "$B/shield"
cp "$SRC/deploy/offline/install-offline.sh" "$B/"
cp "$SRC/deploy/packaging/README.md" "$B/PACKAGES.md"
cp "$SRC/deploy/offline/README.md" "$SRC/LICENSE" "$SRC/NOTICE" "$SRC/THIRD-PARTY-LICENSES.md" "$B/"
# What changed in this release, with the upgrade notes, when the tree has it.
[ ! -f "$SRC/CHANGELOG.md" ] || cp "$SRC/CHANGELOG.md" "$B/"
cp "$SRC/deploy/systemd/shield.service" "$B/systemd/"
cp "$SRC/deploy/kernel-drop/shield-block.nft" "$SRC/deploy/kernel-drop/README.md" "$B/kernel-drop/"
cp "$SRC/config/shield.example.yaml" "$B/config/"
cp "$SRC"/docs/*.md "$B/docs/"
# The Korean operator guides, when the tree has them.
if [ -d "$SRC/docs/ko" ]; then
    mkdir "$B/docs/ko"
    cp "$SRC"/docs/ko/*.md "$B/docs/ko/"
fi

# plain_name NAME: only names that are safe in SHA256SUMS and in the installer.
plain_name() {
    case "$1" in
        *[!A-Za-z0-9._+~-]*) die "unexpected characters in the file name: $1" ;;
    esac
}

count=0
for f in "$MODELS"/*; do
    [ ! -d "$f" ] || die "$MODELS has a subdirectory ($f). Pass a directory in the installed layout: shield models fetch --from $MODELS --dir NEW_DIR"
    [ -f "$f" ] || continue
    plain_name "$(basename "$f")"
    cp "$f" "$B/models/"
    count=$((count + 1))
done
[ "$count" -gt 0 ] || die "no model files in $MODELS"
log "copied $count model files"

# The classifier model: only what the pins name, only when its size and
# SHA-256 are the pinned ones (a file Shield would refuse to load is not
# worth 300 MB of bundle).
if [ -n "$CLASSIFIER" ]; then
    count=0
    while read -r want_sha want_size name alt; do
        case "$want_sha" in '' | '#'*) continue ;; esac
        [ -n "$name" ] && [ -n "$alt" ] || die "$PINS: malformed line: $want_sha"
        plain_name "$name"
        src=""
        for cand in "$CLASSIFIER/$name" "$CLASSIFIER/$alt"; do
            [ ! -L "$cand" ] || die "$cand is a symbolic link; pass regular files"
            if [ -f "$cand" ]; then src=$cand; break; fi
        done
        [ -n "$src" ] || die "$name is not in $CLASSIFIER (expected $name or $alt; shield models fetch --classifier --dir DIR makes it)"
        got_size=$(wc -c <"$src" | tr -d ' ')
        [ "$got_size" = "$want_size" ] || die "$src: size $got_size, expected $want_size"
        got_sha=$(sha256_file "$src" | awk '{ print $1 }')
        [ "$got_sha" = "$want_sha" ] || die "$src: SHA-256 $got_sha is not the one Shield pins ($want_sha)"
        if [ -e "$B/models/$name" ]; then
            [ "$(sha256_file "$B/models/$name" | awk '{ print $1 }')" = "$want_sha" ] ||
                die "models/$name from --models differs from the classifier model in $CLASSIFIER"
        else
            cp "$src" "$B/models/$name"
        fi
        count=$((count + 1))
    done <"$PINS"
    [ "$count" -gt 0 ] || die "$PINS names no classifier model file"
    log "copied the classifier model ($count files, verified against the pins of Shield)"
fi

if [ -n "$PACKAGES" ]; then
    mkdir "$B/packages"
    count=0
    for f in "$PACKAGES"/*.rpm "$PACKAGES"/*.deb; do
        [ -f "$f" ] || continue
        plain_name "$(basename "$f")"
        cp "$f" "$B/packages/"
        count=$((count + 1))
    done
    [ "$count" -gt 0 ] || die "no *.rpm or *.deb in $PACKAGES"
    log "copied $count packages"

    # The public key of signed packages travels with them.
    key=RPM-GPG-KEY-llm-shield
    if [ -f "$PACKAGES/$key" ]; then
        grep -q -e '-----BEGIN PGP PUBLIC KEY BLOCK-----' "$PACKAGES/$key" ||
            die "$PACKAGES/$key is not an ASCII-armored public key"
        ! grep -q 'PRIVATE KEY' "$PACKAGES/$key" || die "$PACKAGES/$key holds a private key; not bundled"
        cp "$PACKAGES/$key" "$B/packages/"
        log "copied the public key of the packages ($key)"
    else
        log "NOTE: no $key in $PACKAGES: the packages are taken to be unsigned"
    fi
    # The signed checksums of build-packages.sh, only if they describe exactly
    # these files (they do not after two builds into one directory).
    if [ -f "$PACKAGES/SHA256SUMS" ] && [ -f "$PACKAGES/SHA256SUMS.asc" ]; then
        matches=1
        while IFS= read -r line; do
            file=${line#*  }
            case "$file" in
                '' | */*) matches=0 ;;
                *) [ -f "$B/packages/$file" ] && [ "$(cd "$B/packages" && sha256_file "$file")" = "$line" ] ||
                    matches=0 ;;
            esac
        done <"$PACKAGES/SHA256SUMS"
        for f in "$B"/packages/*; do
            grep -qF "  $(basename "$f")" "$PACKAGES/SHA256SUMS" || matches=0
        done
        if [ "$matches" = 1 ]; then
            cp "$PACKAGES/SHA256SUMS" "$PACKAGES/SHA256SUMS.asc" "$B/packages/"
            log "copied the signed checksums of the packages"
        else
            log "NOTE: $PACKAGES/SHA256SUMS does not describe these packages; not copied"
        fi
    fi
fi

# Verify the copied models with the bundled binary, when it runs here.
if "$B/shield" --version >/dev/null 2>&1; then
    log "verifying the models with $("$B/shield" --version)"
    (
        unset SHIELD_CONFIG
        cd "$WORK"
        "$B/shield" models verify --dir "$B/models"
    ) >&2 || die "the models in $MODELS did not verify"
    if [ -n "$CLASSIFIER" ]; then
        (
            unset SHIELD_CONFIG
            cd "$WORK"
            "$B/shield" models verify --classifier --dir "$B/models"
        ) >&2 || die "the classifier model in $CLASSIFIER did not verify"
    fi
else
    log "NOTE: the binary cannot run on this host, so the models were NOT verified here."
    log "      Run 'shield models verify --dir DIR' on a host that can run it."
fi

# Fixed modes and times, so that the same inputs give the same archive.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH=$(git -C "$SRC" log -1 --format=%ct 2>/dev/null || date +%s)
fi
stamp=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S 2>/dev/null ||
    date -u -r "$SOURCE_DATE_EPOCH" +%Y%m%d%H%M.%S) || die "cannot format SOURCE_DATE_EPOCH"
find "$B" -type d -exec chmod 755 {} +
find "$B" -type f -exec chmod 644 {} +
chmod 755 "$B/shield" "$B/install-offline.sh"

(cd "$B" && find . -type f | sed 's|^\./||' | LC_ALL=C sort) >"$WORK/files"
while IFS= read -r f; do
    (cd "$B" && sha256_file "$f")
done <"$WORK/files" >"$B/SHA256SUMS"
chmod 644 "$B/SHA256SUMS"

if [ -n "$SIGN" ]; then
    gpg --armor --local-user "$SIGN" --output "$B/SHA256SUMS.asc" --detach-sign "$B/SHA256SUMS" ||
        die "gpg could not sign SHA256SUMS with $SIGN"
    chmod 644 "$B/SHA256SUMS.asc"
    log "signed SHA256SUMS with $SIGN"
elif [ -n "$SIGN_KEY" ]; then
    sign_tmp "$B/SHA256SUMS" "$B/SHA256SUMS.asc" || die "gpg could not sign SHA256SUMS"
    gpg_tmp --verify "$B/SHA256SUMS.asc" "$B/SHA256SUMS" 2>/dev/null || die "the signature of SHA256SUMS does not verify"
    chmod 644 "$B/SHA256SUMS.asc"
    log "signed SHA256SUMS with the key $SIGN_FPR"
else
    log "NOTE: the bundle is NOT signed (no --sign / --sign-key): install-offline.sh --require-signature refuses it"
fi

TZ=UTC0 find "$B" -exec touch -t "$stamp" {} +

# Sorted entries, relative to OUT, owned by root:root.
(cd "$OUT" && find "$NAME" | LC_ALL=C sort) >"$WORK/entries"
if tar --version 2>/dev/null | grep -q 'GNU tar'; then
    (cd "$OUT" && tar --format=ustar --owner=0 --group=0 --numeric-owner --no-recursion \
        -cf "$WORK/bundle.tar" -T "$WORK/entries")
else
    (cd "$OUT" && COPYFILE_DISABLE=1 tar --format ustar --uid 0 --gid 0 --uname root --gname root -n \
        -cf "$WORK/bundle.tar" -T "$WORK/entries")
fi
gzip -n -c "$WORK/bundle.tar" >"$B.tar.gz"
(cd "$OUT" && sha256_file "$NAME.tar.gz") >"$B.tar.gz.sha256"

done_ok=1
log "wrote $B/"
log "wrote $B.tar.gz"
log "wrote $B.tar.gz.sha256 (send it to the receiving side by a separate channel)"
