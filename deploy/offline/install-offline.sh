#!/bin/sh
# LLM Shield offline installer. Run as root from the unpacked bundle:
#
#   sh install-offline.sh [--prefix DIR] [--models-dir DIR] [--enable]
#                         [--require-signature] [--dry-run] [--root DIR]
#
#   --prefix DIR         install the binary to DIR/bin (default /usr/local)
#   --models-dir DIR     media inspection models (default /var/lib/shield/models)
#   --enable             enable and start the service, only if a configuration exists
#   --require-signature  stop unless SHA256SUMS.asc has a good GPG signature
#   --dry-run            print what would be done, change nothing
#   --root DIR           testing: apply the file changes below DIR; no users,
#                        ownership, SELinux or systemd changes, no root needed
#
# Without --prefix / --models-dir an upgrade keeps the paths of the installed
# unit. No network access. It never writes a configuration, a secret or a
# history database, and never restarts a running service. Safe to run again.
set -eu
umask 022

usage() {
    cat <<USAGE
Usage: install-offline.sh [--prefix DIR] [--models-dir DIR] [--enable] [--require-signature]
                          [--dry-run] [--root DIR]
USAGE
}

say() { printf '%s\n' "install-offline: $*"; }
warn() { printf '%s\n' "install-offline: WARNING: $*" >&2; }
die() { printf '%s\n' "install-offline: error: $*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

PREFIX=""
MODELS_DIR=""
ENABLE=0
REQUIRE_SIG=0
DRY=0
ROOT=""

while [ $# -gt 0 ]; do
    case "$1" in
        --prefix | --models-dir | --root)
            [ $# -ge 2 ] || die "$1 needs a value"
            case "$1" in
                --prefix) PREFIX=$2 ;;
                --models-dir) MODELS_DIR=$2 ;;
                --root) ROOT=$2 ;;
            esac
            shift 2 ;;
        --enable) ENABLE=1; shift ;;
        --require-signature) REQUIRE_SIG=1; shift ;;
        --dry-run) DRY=1; shift ;;
        -h | --help) usage; exit 0 ;;
        *) usage >&2; die "unknown argument: $1" ;;
    esac
done

BUNDLE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

if [ -n "$ROOT" ]; then
    [ -d "$ROOT" ] || die "--root: no such directory: $ROOT"
    ROOT=$(CDPATH='' cd -- "$ROOT" && pwd)
    [ "$ROOT" != / ] || die "--root / is not a test directory; leave --root out"
else
    # Running as root: system tools only.
    PATH=/usr/sbin:/usr/bin:/sbin:/bin
    export PATH
    if [ "$DRY" = 0 ]; then
        [ "$(uname -s)" = Linux ] || die "this installer is for Linux"
        [ "$(id -u)" = 0 ] || die "run as root (or use --dry-run)"
    fi
fi

sha256_of() {
    if have sha256sum; then
        sha256sum "$1" | cut -d' ' -f1
    elif have shasum; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        die "sha256sum is required"
    fi
}

# ---- 1. verify the bundle before anything else

cd "$BUNDLE"
[ -f SHA256SUMS ] || die "no SHA256SUMS next to this script: not a complete bundle"
bad=0
checked=0
while IFS= read -r line; do
    sum=${line%%  *}
    file=${line#*  }
    case "$file" in
        '' | /* | ../* | */../* | */..) die "SHA256SUMS lists an unsafe path: $file" ;;
    esac
    if [ ! -f "$file" ] || [ -L "$file" ]; then
        warn "missing, or not a regular file: $file"
        bad=1
    elif [ "$(sha256_of "$file")" != "$sum" ]; then
        warn "checksum mismatch: $file"
        bad=1
    fi
    checked=$((checked + 1))
done <SHA256SUMS
[ "$bad" = 0 ] || die "the bundle does not match SHA256SUMS; nothing was changed. Copy it again and compare the archive checksum."
[ "$checked" -gt 0 ] || die "SHA256SUMS is empty"

# listed PATH: PATH was just verified. Nothing else is ever installed.
listed() {
    while IFS= read -r line; do
        [ "${line#*  }" = "$1" ] && return 0
    done <"$BUNDLE/SHA256SUMS"
    return 1
}
sum_of() {
    while IFS= read -r line; do
        [ "${line#*  }" != "$1" ] || { printf '%s\n' "${line%%  *}"; return 0; }
    done <"$BUNDLE/SHA256SUMS"
}
for f in shield systemd/shield.service; do
    listed "$f" || die "SHA256SUMS does not cover $f"
done
say "checksums OK ($checked files)"

unsigned() {
    [ "$REQUIRE_SIG" = 0 ] || die "$1 (--require-signature)"
    warn "$1"
}
if [ ! -f SHA256SUMS.asc ]; then
    unsigned "the bundle is not signed: its checksums only detect accidental damage"
elif ! have gpg; then
    unsigned "gpg is not installed, so the signature in SHA256SUMS.asc could NOT be verified"
else
    status=$(gpg --batch --status-fd 1 --verify SHA256SUMS.asc SHA256SUMS 2>/dev/null) || true
    case "$status" in
        *"[GNUPG:] BADSIG"* | *"[GNUPG:] EXPKEYSIG"* | *"[GNUPG:] REVKEYSIG"* | *"[GNUPG:] EXPSIG"*)
            die "bad, expired or revoked signature on SHA256SUMS; nothing was changed" ;;
        *"[GNUPG:] VALIDSIG "*)
            fpr=${status#*"[GNUPG:] VALIDSIG "}
            say "good signature from key ${fpr%% *} (check that this is the supplier's key)" ;;
        *"[GNUPG:] NO_PUBKEY"*)
            unsigned "the signature could NOT be verified: the signing key is not in root's keyring (gpg --import KEY.asc)" ;;
        *) die "gpg could not read the signature in SHA256SUMS.asc; nothing was changed" ;;
    esac
fi

# ---- 2. paths and pre-checks

UNIT="$ROOT/etc/systemd/system/shield.service"
if [ -e "$ROOT/usr/lib/systemd/system/shield.service" ]; then
    die "LLM Shield is installed from an rpm / deb here; upgrade it with the package in packages/ (rpm -U / dpkg -i)"
fi

# Keep the paths of an installed (root-owned) unit unless told otherwise.
if [ -f "$UNIT" ]; then
    if [ -z "$PREFIX" ]; then
        old=$(sed -n 's/^ExecStart=\([^ ]*\) .*/\1/p' "$UNIT" | tail -n 1)
        case "$old" in
            /*/bin/shield) PREFIX=${old%/bin/shield} ;;
        esac
    fi
    if [ -z "$MODELS_DIR" ]; then
        MODELS_DIR=$(sed -n 's/^Environment=SHIELD_MODELS_DIR=//p' "$UNIT" | tail -n 1)
    fi
fi
PREFIX=${PREFIX:-/usr/local}
MODELS_DIR=${MODELS_DIR:-/var/lib/shield/models}
PREFIX=${PREFIX%/}
MODELS_DIR=${MODELS_DIR%/}

check_path() { # check_path OPTION VALUE
    case "$2" in
        *[!A-Za-z0-9/._+@:,=~-]* | */../* | */..) die "$1: unexpected characters in '$2'" ;;
        /home/* | /root | /root/* | /tmp | /tmp/* | /var/tmp/* | /run/user/*)
            die "$1: $2 is hidden from the service by its unit; choose another directory" ;;
        /?*) ;;
        *) die "$1 must be an absolute directory other than /: '$2'" ;;
    esac
}
check_path --prefix "$PREFIX"
check_path --models-dir "$MODELS_DIR"

BIN="$ROOT$PREFIX/bin/shield"
M="$ROOT$MODELS_DIR"
ETC="$ROOT/etc/shield"
DATA="$ROOT/var/lib/shield"

if [ -z "$ROOT" ]; then
    case "$(uname -m)" in
        x86_64) want_machine=3e00 ;;
        aarch64) want_machine=b700 ;;
        *) want_machine=unknown ;;
    esac
    machine=$(od -An -tx1 -j18 -N2 "$BUNDLE/shield" | tr -d ' \n')
    [ "$machine" = "$want_machine" ] || die "the bundled binary is not built for $(uname -m)"
fi
for f in "$ETC" "$DATA" "$M"; do
    [ ! -L "$f" ] || die "$f is a symbolic link; install into a real directory"
done

TMP=$(mktemp -d "${TMPDIR:-/tmp}/shield-install.XXXXXX")
NEWBIN=""
cleanup() {
    rm -rf "$TMP"
    [ -z "$NEWBIN" ] || rm -f "$NEWBIN"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# ---- 3. stage the binary and prove that it runs, before changing anything else

bin_changed=1
if [ -f "$BIN" ] && [ "$(sha256_of "$BIN")" = "$(sum_of shield)" ]; then
    bin_changed=0
elif [ "$DRY" = 0 ]; then
    mkdir -p "$ROOT$PREFIX/bin"
    NEWBIN="$ROOT$PREFIX/bin/.shield.new.$$"
    install -m 0755 "$BUNDLE/shield" "$NEWBIN"
    if ! "$NEWBIN" --version >/dev/null 2>&1; then
        [ -n "$ROOT" ] || die "the bundled binary does not run on this host; the installed one was not changed"
        warn "the bundled binary does not run on this host (ignored with --root)"
    fi
fi

# ---- 4. user and directories

if ! id -u shield >/dev/null 2>&1 || [ -n "$ROOT" ]; then
    if [ -n "$ROOT" ]; then
        say "--root: not creating the user and group 'shield', not changing ownership"
    elif [ "$DRY" = 1 ]; then
        say "would create the system group and user 'shield'"
    else
        getent group shield >/dev/null 2>&1 || groupadd --system shield
        nologin=/usr/sbin/nologin
        [ -x "$nologin" ] || nologin=/sbin/nologin
        useradd --system --gid shield --no-create-home --home-dir /nonexistent --shell "$nologin" shield
        say "created the system user and group 'shield'"
    fi
fi

# as_service CMD...: run CMD as the service user. Everything written below a
# directory that this user owns is written by this user, so that it cannot
# redirect a write of root with a symbolic link.
as_service() {
    if [ -n "$ROOT" ]; then
        "$@"
    else
        (cd / && runuser -u shield -- "$@")
    fi
}
own() { # own PATH: give PATH itself (never a link target) to the service user
    [ -n "$ROOT" ] || chown -h shield:shield "$1"
}

for dir in "$ETC" "$DATA"; do
    if [ "$DRY" = 1 ]; then
        say "would ensure $dir (shield:shield, 0700)"
    else
        mkdir -p "$dir"
        own "$dir"
        as_service chmod 0700 "$dir"
        say "directory $dir (shield:shield, 0700)"
    fi
done

# ---- 5. models

if [ "$DRY" = 0 ]; then
    if [ ! -d "$M" ]; then
        if ! as_service mkdir -p "$M" 2>/dev/null; then
            mkdir -p "$M"
            own "$M"
        fi
    elif ! as_service test -w "$M"; then
        case "$MODELS_DIR" in
            /var/lib/shield/*/*) die "$M is not writable by the user shield; fix its owner and run again" ;;
        esac
        own "$M"
    fi
    as_service chmod 0755 "$M"
fi

install_model() { # install_model NAME
    src="$BUNDLE/models/$1"
    dest="$M/$1"
    want=$(sum_of "models/$1")
    [ ! -d "$dest" ] || die "$dest is a directory"
    if [ -f "$dest" ] && [ ! -L "$dest" ] && [ "$(sha256_of "$dest" 2>/dev/null)" = "$want" ]; then
        if [ "$DRY" = 0 ] && ! as_service test -r "$dest"; then own "$dest"; fi
        models_kept=$((models_kept + 1))
        return 0
    fi
    if [ "$DRY" = 1 ]; then
        say "would copy models/$1 to $dest"
    else
        # shellcheck disable=SC2016
        as_service sh -c 'set -eu
umask 022
t=$(mktemp "$1/.install.XXXXXX")
trap "rm -f \"$t\"" EXIT
cat >"$t"
chmod 0644 "$t"
mv -f "$t" "$2"' sh "$M" "$dest" <"$src" || die "could not write $dest (disk full?)"
        [ "$(sha256_of "$dest")" = "$want" ] || die "$dest does not match the bundle after copying"
        say "installed model $dest"
    fi
    models_copied=$((models_copied + 1))
}
models_copied=0
models_kept=0
while IFS= read -r line; do
    file=${line#*  }
    case "$file" in
        models/*/*) die "unexpected subdirectory in models/: $file" ;;
        models/*) install_model "${file#models/}" ;;
    esac
done <"$BUNDLE/SHA256SUMS"
say "models in $M: $models_copied new or changed, $models_kept unchanged"
[ $((models_copied + models_kept)) -gt 0 ] || warn "the bundle has no models: images, audio and files will be refused"

# ---- 6. activate the binary, install the unit

if [ "$bin_changed" = 0 ]; then
    say "binary $BIN unchanged"
elif [ "$DRY" = 1 ]; then
    say "would install $BIN"
else
    mv -f "$NEWBIN" "$BIN"
    NEWBIN=""
    say "installed $BIN"
fi

sed "s|^ExecStart=/usr/local/bin/shield |ExecStart=$PREFIX/bin/shield |" "$BUNDLE/systemd/shield.service" >"$TMP/unit.0"
grep -q "^ExecStart=$PREFIX/bin/shield " "$TMP/unit.0" || die "the bundled unit has no 'ExecStart=/usr/local/bin/shield' line"
if [ "$MODELS_DIR" = /var/lib/shield/models ]; then
    cp "$TMP/unit.0" "$TMP/unit"
else
    awk -v dir="$MODELS_DIR" '{ print } $0 == "[Service]" { print "Environment=SHIELD_MODELS_DIR=" dir }' \
        "$TMP/unit.0" >"$TMP/unit"
fi

unit_changed=0
if [ -L "$UNIT" ]; then
    warn "$UNIT is a symbolic link (masked or linked unit); left as it is"
elif [ -f "$UNIT" ] && [ "$(sha256_of "$UNIT")" = "$(sha256_of "$TMP/unit")" ]; then
    say "unit $UNIT unchanged"
elif [ "$DRY" = 1 ]; then
    unit_changed=1
    say "would install $UNIT"
    [ ! -f "$UNIT" ] || say "would save the existing unit as $UNIT.bak"
else
    unit_changed=1
    mkdir -p "$ROOT/etc/systemd/system"
    if [ -f "$UNIT" ]; then
        cp -p "$UNIT" "$UNIT.bak"
        warn "replacing $UNIT; the previous one is saved as $UNIT.bak"
        grep -v -e '^#' -e '^$' "$UNIT" >"$TMP/old" || true
        grep -v -e '^#' -e '^$' "$TMP/unit" >"$TMP/new" || true
        lost=$(grep -vxF -f "$TMP/new" "$TMP/old" || true)
        if [ -n "$lost" ]; then
            warn "settings of the previous unit that the new one does not have (re-apply local changes, preferably in $UNIT.d/*.conf):"
            printf '%s\n' "$lost" | sed 's/^/    /' >&2
        fi
    fi
    install -m 0644 "$TMP/unit" "$UNIT"
    say "installed $UNIT (not enabled by this step)"
fi

CONFIG=$(sed -n 's/^ExecStart=.* --config \([^ ]*\).*/\1/p' "$TMP/unit" | tail -n 1)
CONFIG=${CONFIG:-/etc/shield/shield.yaml}

# ---- 7. SELinux labels, systemd

running=0
if [ -z "$ROOT" ] && [ "$DRY" = 0 ]; then
    if have restorecon; then
        restorecon "$BIN" "$UNIT" || warn "restorecon failed"
        restorecon -R "$ETC" "$DATA" "$M" || warn "restorecon failed"
    fi
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload
        if systemctl is-active --quiet shield.service; then running=1; fi
    fi
fi

if [ "$ENABLE" = 1 ]; then
    if [ ! -f "$ROOT$CONFIG" ]; then
        say "--enable: no configuration ($CONFIG) yet, so the service was not enabled"
    elif [ "$DRY" = 1 ] || [ -n "$ROOT" ]; then
        say "would run: systemctl enable --now shield"
    elif [ ! -d /run/systemd/system ]; then
        warn "--enable: systemd is not running here"
    elif ! as_service test -r "$ROOT$CONFIG"; then
        warn "--enable: the user shield cannot read $CONFIG; run: chown -R shield:shield /etc/shield /var/lib/shield"
    else
        systemctl enable --now shield.service
        say "enabled and started shield.service"
    fi
fi

# ---- 8. what next

if [ "$DRY" = 1 ]; then
    say "dry run: nothing was changed"
    exit 0
fi

S="$PREFIX/bin/shield"
if [ ! -f "$ROOT$CONFIG" ]; then
    cat <<NEXT

Next steps (as root):
  $S init --upstream http://127.0.0.1:11434    # your LLM server (or --detect); no --systemd
                                                # for a security review add: --profile enterprise --tls-cert FILE --tls-key FILE
  chown -R shield:shield /etc/shield /var/lib/shield
  $S models verify --dir $MODELS_DIR
  systemctl enable --now shield
  SHIELD_API_KEY=\$(cat /etc/shield/secrets/client-api-key) $S doctor --self-test
  $S doctor --compliance                        # the compliance self-check (--lang ko)
Guides: docs/INSTALL.md (section 8) and docs/ko/ in this bundle.
NEXT
else
    cat <<NEXT

The configuration $CONFIG was left as it is. Next steps (as root):
  $S --check                                    # read every "error:" line
  $S models verify --dir $MODELS_DIR
  systemctl restart shield                      # or: systemctl enable --now shield
  SHIELD_API_KEY=\$(cat /etc/shield/secrets/client-api-key) $S doctor --self-test
                                                # (without API keys: leave out SHIELD_API_KEY=...)
NEXT
    if [ "$running" = 1 ] && [ $((bin_changed + unit_changed + models_copied)) -gt 0 ]; then
        say "shield is running and was NOT restarted: the changes take effect at the next restart."
        say "Back up /etc/shield and /var/lib/shield before that restart if you may need to roll back."
    fi
fi
