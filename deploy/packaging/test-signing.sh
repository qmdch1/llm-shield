#!/bin/sh
# Tests package signing end to end with a throwaway key:
#
#   sh deploy/packaging/test-signing.sh
#
# Needs nfpm, gpg and ar. The rpm signature is checked with `rpm -K` when rpm
# is installed (CI), and reported as NOT CHECKED otherwise. Everything,
# including the key, lives in a temporary directory that is removed. The
# "binary" is a bare ELF header: the packages are never installed or run.
set -eu

SRC=$(CDPATH='' cd -- "$(dirname -- "$0")/../.." && pwd)
BUILD="$SRC/scripts/build-packages.sh"
BUNDLE="$SRC/scripts/make-offline-bundle.sh"
KEY_NAME=RPM-GPG-KEY-llm-shield

ok() { printf '%s\n' "ok: $*"; }
fail() { printf '%s\n' "test-signing.sh: FAILED: $*" >&2; exit 1; }

base=${TMPDIR:-/tmp}
[ ${#base} -le 60 ] || base=/tmp # gpg-agent's socket path is limited
W=$(mktemp -d "$base/shield-sigtest.XXXXXX")
cleanup() {
    for home in "$W/maker" "$W/host"; do
        [ ! -d "$home" ] || GNUPGHOME="$home" gpgconf --kill all >/dev/null 2>&1 || true
    done
    rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# maker: the supplier's keyring. host: the installing side, public key only.
mkdir -m 700 "$W/maker" "$W/host"
maker() { gpg --homedir "$W/maker" --batch --no-tty --quiet --pinentry-mode loopback --passphrase-fd 0 "$@"; }
host() { gpg --homedir "$W/host" --batch --no-tty --quiet "$@"; }

# new_key USER-ID ALGORITHM FILE
new_key() {
    printf '%s\n' "$PASS" | maker --quick-generate-key "$1" "$2" sign 1d
    printf '%s\n' "$PASS" | maker --armor --output "$3" --export-secret-keys "$1"
}
# build OUT [ARG...]
build() {
    out=$1
    shift
    sh "$BUILD" --binary "$W/shield" --version 0.0.1 --arch amd64 --out "$out" "$@" >"$W/log" 2>&1
}
# refused DESCRIPTION ARG...: the build must fail and write no package.
refused() {
    what=$1
    shift
    if build "$W/refused" "$@"; then fail "$what was accepted"; fi
    [ ! -e "$W/refused" ] || fail "$what: output was written"
    ok "$what is refused: $(sed -n 's/^build-packages.sh: error: //p' "$W/log")"
}

# ELF64, little-endian, x86-64, no program headers: counts as static.
{
    printf '\177ELF\002\001\001'
    dd if=/dev/zero bs=1 count=11 2>/dev/null
    printf '\076\000'
    dd if=/dev/zero bs=1 count=44 2>/dev/null
} >"$W/shield"

PASS=$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')
unset SHIELD_SIGN_PASSPHRASE
new_key "Throwaway test key <test@example.invalid>" rsa3072 "$W/key.asc"

# ---- unsigned

build "$W/unsigned" || { cat "$W/log" >&2; fail "unsigned build"; }
grep -q 'NOT signed' "$W/log" || fail "the unsigned build does not say so"
[ ! -e "$W/unsigned/$KEY_NAME" ] && [ ! -e "$W/unsigned/SHA256SUMS.asc" ] || fail "unsigned build wrote key or signature"
[ "$(ar t "$W"/unsigned/*.deb | grep -c '^_gpg')" = 0 ] || fail "the unsigned deb has a signature member"
ok "unsigned build says the packages are NOT signed"

# ---- refusals

SHIELD_SIGN_PASSPHRASE=wrong
export SHIELD_SIGN_PASSPHRASE
refused "a wrong passphrase" --sign-key "$W/key.asc"
unset SHIELD_SIGN_PASSPHRASE
refused "a missing passphrase" --sign-key "$W/key.asc"
refused "an empty --sign-key" --sign-key ""
new_key "Throwaway EdDSA key <ed@example.invalid>" ed25519 "$W/ed.asc"
SHIELD_SIGN_PASSPHRASE=$PASS
export SHIELD_SIGN_PASSPHRASE
refused "an Ed25519 key" --sign-key "$W/ed.asc"

# ---- signed

build "$W/signed" --sign-key "$W/key.asc" || { cat "$W/log" >&2; fail "signed build"; }
unset SHIELD_SIGN_PASSPHRASE
! grep -q "$PASS" "$W/log" || fail "the passphrase is in the output"
grep -E 'SIGNED:|a signing subkey' "$W/log"
[ -f "$W/signed/$KEY_NAME" ] || fail "no public key written"
! grep -q 'PRIVATE KEY' "$W/signed/$KEY_NAME" || fail "the public key file holds a private key"
grep -q "  $KEY_NAME\$" "$W/signed/SHA256SUMS" || fail "SHA256SUMS does not cover the public key"
if command -v sha256sum >/dev/null 2>&1; then
    (cd "$W/signed" && sha256sum -c SHA256SUMS)
else
    (cd "$W/signed" && shasum -a 256 -c SHA256SUMS)
fi

host --import "$W/signed/$KEY_NAME"
host --verify "$W/signed/SHA256SUMS.asc" "$W/signed/SHA256SUMS" 2>/dev/null || fail "SHA256SUMS.asc does not verify"
ok "SHA256SUMS.asc verifies with the shipped public key"

deb=$(echo "$W"/signed/*.deb)
members=$(ar t "$deb" | tr '\n' ' ')
case "$members" in
    "debian-binary control.tar.gz data.tar.gz _gpgorigin ") ;;
    *) fail "unexpected deb members: $members" ;;
esac
mkdir "$W/deb"
(cd "$W/deb" && ar x "$deb")
(cd "$W/deb" && cat debian-binary control.tar.gz data.tar.gz) >"$W/deb.signed"
host --verify "$W/deb/_gpgorigin" "$W/deb.signed" 2>/dev/null || fail "the deb signature does not verify"
printf x >>"$W/deb.signed"
! host --verify "$W/deb/_gpgorigin" "$W/deb.signed" 2>/dev/null || fail "an altered deb still verifies"
ok "deb: _gpgorigin verifies over debian-binary + control + data, and fails when altered"

rpm_file=$(echo "$W"/signed/*.rpm)
if command -v rpm >/dev/null 2>&1; then
    mkdir "$W/rpmdb" "$W/rpmdb-empty"
    rpm --dbpath "$W/rpmdb" --import "$W/signed/$KEY_NAME"
    result=$(LC_ALL=C rpm --dbpath "$W/rpmdb" -K "$rpm_file" 2>&1) || fail "rpm -K: $result"
    printf '%s\n' "$result"
    case "$result" in
        *"NOT OK"*) fail "rpm does not accept the signature" ;;
        *"signatures OK"*) ;;
        *) fail "rpm -K reports no signature" ;;
    esac
    if result=$(LC_ALL=C rpm --dbpath "$W/rpmdb-empty" -K "$rpm_file" 2>&1); then
        fail "rpm -K succeeds without the public key: $result"
    fi
    printf 'without the key: %s\n' "$result"
    ok "rpm: rpm -K accepts the signature only with the public key"
else
    echo "NOT CHECKED: rpm is not installed, so the rpm signature was not verified"
fi

# ---- the offline bundle carries the key and the signed checksums

mkdir "$W/models"
echo model >"$W/models/model.bin"
SHIELD_BUNDLE_ALLOW_ANY_BINARY=1 sh "$BUNDLE" --binary "$W/shield" --models "$W/models" \
    --version 0.0.1 --target x86_64-unknown-linux-musl --out "$W/bundle" --packages "$W/signed" >"$W/log" 2>&1 ||
    { cat "$W/log" >&2; fail "offline bundle"; }
B="$W/bundle/shield-offline-0.0.1-x86_64-unknown-linux-musl"
for f in "$KEY_NAME" SHA256SUMS SHA256SUMS.asc; do
    cmp -s "$W/signed/$f" "$B/packages/$f" || fail "the bundle lacks packages/$f"
    grep -q "  packages/$f\$" "$B/SHA256SUMS" || fail "the bundle checksums do not cover packages/$f"
done
mkdir "$W/root"
sh "$B/install-offline.sh" --dry-run --root "$W/root" >"$W/log" 2>&1 || { cat "$W/log" >&2; fail "install-offline.sh --dry-run"; }
ok "offline bundle carries the public key; its checksums pass the installer"

# ---- the offline bundle signed with the key file (the release workflow's way)

SHIELD_SIGN_PASSPHRASE="$PASS" SHIELD_BUNDLE_ALLOW_ANY_BINARY=1 sh "$BUNDLE" --binary "$W/shield" \
    --models "$W/models" --version 0.0.1 --target x86_64-unknown-linux-musl --out "$W/bundle-signed" \
    --sign-key "$W/key.asc" >"$W/log" 2>&1 || { cat "$W/log" >&2; fail "signed offline bundle"; }
B="$W/bundle-signed/shield-offline-0.0.1-x86_64-unknown-linux-musl"
host --verify "$B/SHA256SUMS.asc" "$B/SHA256SUMS" 2>/dev/null || fail "the bundle signature does not verify"
mkdir "$W/root2"
GNUPGHOME="$W/host" sh "$B/install-offline.sh" --require-signature --root "$W/root2" >"$W/log" 2>&1 ||
    { cat "$W/log" >&2; fail "install-offline.sh --require-signature"; }
grep -q 'good signature from key' "$W/log" || fail "the installer did not check the signature"
ok "offline bundle signed with --sign-key: the installer accepts it with --require-signature"
if SHIELD_SIGN_PASSPHRASE=wrong SHIELD_BUNDLE_ALLOW_ANY_BINARY=1 sh "$BUNDLE" --binary "$W/shield" \
    --models "$W/models" --version 0.0.1 --target x86_64-unknown-linux-musl --out "$W/bundle-bad" \
    --sign-key "$W/key.asc" >"$W/log" 2>&1; then
    fail "a wrong passphrase gave a bundle"
fi
[ -z "$(ls -A "$W/bundle-bad" 2>/dev/null)" ] || fail "a wrong passphrase left a bundle"
ok "a wrong passphrase is refused before the bundle is made"
