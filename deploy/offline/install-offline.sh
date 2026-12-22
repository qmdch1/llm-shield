#!/bin/sh
# LLM Shield offline installer. Run as root from the unpacked bundle:
#
#   sh install-offline.sh [--prefix DIR] [--models-dir DIR] [--enable]
#                         [--require-signature] [--skip-config-check]
#                         [--dry-run] [--root DIR]
#
#   --prefix DIR         install the binary to DIR/bin (default /usr/local)
#   --models-dir DIR     media inspection models, and the classifier model when the
#                        bundle has it (default /var/lib/shield/models)
#   --enable             enable and start the service, only if a configuration exists
#   --require-signature  stop unless SHA256SUMS.asc has a good GPG signature
#   --skip-config-check  install even if the bundled binary refuses the existing
#                        configuration (correct it before the service restarts)
#   --dry-run            print what would be done, change nothing
#   --root DIR           testing: apply the file changes below DIR; no users,
#                        ownership, SELinux or systemd changes, no root needed
#
# Without --prefix / --models-dir an upgrade keeps the paths of the installed
# unit. When a configuration exists and the bundled binary differs from the
# installed one, the bundled binary first checks the configuration the way
# the service will start (`shield --check --service`, as the unit's account
# with the unit's environment); if it would refuse, the installer stops
# before changing anything. No network access. It never writes a
# configuration, a secret or a history database, and never restarts a
# running service. Safe to run again.
set -eu
umask 022

usage() {
    cat <<USAGE
Usage: install-offline.sh [--prefix DIR] [--models-dir DIR] [--enable] [--require-signature]
                          [--skip-config-check] [--dry-run] [--root DIR]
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
SKIP_CHECK=0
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
        --skip-config-check) SKIP_CHECK=1; shift ;;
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

# Everything is read relative to the bundle directory from here on (a
# renamed or replaced directory of the same name is not followed).
cd "$BUNDLE"
[ -f SHA256SUMS ] && [ ! -L SHA256SUMS ] || die "no SHA256SUMS next to this script: not a complete bundle"

# Root installs what it verified: a bundle that other users can change could
# be changed between the check and the copy. The files belong to root, or
# to the administrator who unpacked the bundle and called sudo (who can run
# anything as root anyway); nobody else may own or be able to write one.
if [ "$DRY" = 0 ]; then
    loose=$(find . \( -type l -o -perm -0020 -o -perm -0002 \) -print | head -n 1)
    if [ -z "$loose" ] && [ -z "$ROOT" ]; then
        case "${SUDO_UID:-}" in
            '' | *[!0-9]*) loose=$(find . ! -user 0 -print | head -n 1) ;;
            *) loose=$(find . ! -user 0 ! -user "$SUDO_UID" -print | head -n 1) ;;
        esac
    fi
    [ -z "$loose" ] || die "other users can change the bundle ($BUNDLE/${loose#./} is a link, writable by group or others, or owned by an account other than root and the one that called sudo): unpack it yourself, or as root, into a directory nobody else can write (tar -xzf ... -C /root), then run it from there; nothing was changed"
fi

# A private copy of the checksum list (and its signature): what is verified
# is what is used, even if the bundle changes later.
TMP=$(mktemp -d "${TMPDIR:-/tmp}/shield-install.XXXXXX")
NEWBIN=""
cleanup() {
    rm -rf "$TMP"
    [ -z "$NEWBIN" ] || rm -f "$NEWBIN"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
SUMS="$TMP/SHA256SUMS"
cat SHA256SUMS >"$SUMS"
if [ -f SHA256SUMS.asc ] && [ ! -L SHA256SUMS.asc ]; then cat SHA256SUMS.asc >"$TMP/SHA256SUMS.asc"; fi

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
done <"$SUMS"
[ "$bad" = 0 ] || die "the bundle does not match SHA256SUMS; nothing was changed. Copy it again and compare the archive checksum."
[ "$checked" -gt 0 ] || die "SHA256SUMS is empty"

# listed PATH: PATH was just verified. Nothing else is ever installed.
listed() {
    while IFS= read -r line; do
        [ "${line#*  }" = "$1" ] && return 0
    done <"$SUMS"
    return 1
}
sum_of() {
    while IFS= read -r line; do
        [ "${line#*  }" != "$1" ] || { printf '%s\n' "${line%%  *}"; return 0; }
    done <"$SUMS"
}
# staged FILE COPY: copies the bundle's FILE to COPY and checks the copy
# against the verified checksum list (the bundle may have changed since).
staged() {
    cat "$1" >"$2" || die "cannot read $1 from the bundle"
    [ "$(sha256_of "$2")" = "$(sum_of "$1")" ] ||
        die "$1 changed after it was verified (a damaged medium, or another account changing the bundle); nothing more was changed"
}
for f in shield systemd/shield.service; do
    listed "$f" || die "SHA256SUMS does not cover $f"
done
say "checksums OK ($checked files)"

unsigned() {
    [ "$REQUIRE_SIG" = 0 ] || die "$1 (--require-signature)"
    warn "$1"
}
if [ ! -f "$TMP/SHA256SUMS.asc" ]; then
    unsigned "the bundle is not signed: its checksums only detect accidental damage"
elif ! have gpg; then
    unsigned "gpg is not installed, so the signature in SHA256SUMS.asc could NOT be verified"
else
    status=$(gpg --batch --status-fd 1 --verify "$TMP/SHA256SUMS.asc" "$SUMS" 2>/dev/null) || true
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
    machine=$(od -An -tx1 -j18 -N2 shield | tr -d ' \n')
    [ "$machine" = "$want_machine" ] || die "the bundled binary is not built for $(uname -m)"
fi
for f in "$ETC" "$DATA" "$M"; do
    [ ! -L "$f" ] || die "$f is a symbolic link; install into a real directory"
done

# ---- 3. stage the binary and prove that it runs, before changing anything else

bin_changed=1
if [ -f "$BIN" ] && [ "$(sha256_of "$BIN")" = "$(sum_of shield)" ]; then
    bin_changed=0
elif [ "$DRY" = 0 ]; then
    mkdir -p "$ROOT$PREFIX/bin"
    NEWBIN=$(mktemp "$ROOT$PREFIX/bin/.shield.new.XXXXXX")
    staged shield "$NEWBIN"
    chmod 0755 "$NEWBIN"
    if ! "$NEWBIN" --version >/dev/null 2>&1; then
        [ -n "$ROOT" ] || die "the bundled binary does not run on this host; the installed one was not changed"
        warn "the bundled binary does not run on this host (ignored with --root)"
    fi
fi

# ---- 3b. the unit to install, and the existing configuration checked with the
# staged binary the way the service will start, before anything is changed

staged systemd/shield.service "$TMP/unit.src"
sed "s|^ExecStart=/usr/local/bin/shield |ExecStart=$PREFIX/bin/shield |" "$TMP/unit.src" >"$TMP/unit.0"
grep -q "^ExecStart=$PREFIX/bin/shield " "$TMP/unit.0" || die "the bundled unit has no 'ExecStart=/usr/local/bin/shield' line"
if [ "$MODELS_DIR" = /var/lib/shield/models ]; then
    cp "$TMP/unit.0" "$TMP/unit"
else
    awk -v dir="$MODELS_DIR" '{ print } $0 == "[Service]" { print "Environment=SHIELD_MODELS_DIR=" dir }' \
        "$TMP/unit.0" >"$TMP/unit"
fi

CONFIG=$(sed -n 's/^ExecStart=.* --config \([^ ]*\).*/\1/p' "$TMP/unit" | tail -n 1)
CONFIG=${CONFIG:-/etc/shield/shield.yaml}

# The check reads the unit (the one above, with the installed drop-ins), the
# environment files it names, the configuration and the files it names, as
# the unit's account with the unit's environment; it writes nothing.
if [ "$bin_changed" = 1 ] && [ -z "$ROOT" ] && [ -f "$CONFIG" ]; then
    if [ "$SKIP_CHECK" = 1 ]; then
        warn "--skip-config-check: the configuration $CONFIG was NOT checked with the bundled binary; before the service restarts, run: $PREFIX/bin/shield --check --service"
    elif [ "$DRY" = 1 ]; then
        say "would check the configuration $CONFIG with the bundled binary the way the service starts it (shield --check --service), and stop if it refuses it"
    else
        rc=0
        if have timeout; then
            timeout -k 10 300 "$NEWBIN" --check --service --unit "$TMP/unit" </dev/null >"$TMP/check.out" 2>&1 || rc=$?
        else
            "$NEWBIN" --check --service --unit "$TMP/unit" </dev/null >"$TMP/check.out" 2>&1 || rc=$?
        fi
        case "$rc" in
            0) say "the configuration $CONFIG passes the check of the bundled binary (as the service starts it)" ;;
            1)
                {
                    printf '%s\n' "install-offline: the bundled binary REFUSES the configuration $CONFIG: checked the way the service starts it (shield --check --service), the service would not start:"
                    grep -e '^error:' "$TMP/check.out" | head -n 30 | sed 's/^/    /'
                    cat <<STOP
install-offline: Nothing was changed: the installed binary, the unit and the models are as
they were, and a running service keeps running. Either
  - correct the configuration, then run this installer again (it checks again), or
  - install anyway with --skip-config-check, and correct the configuration before the
    service restarts (a restart or a reboot): until then it would not start.
STOP
                } >&2
                die "the configuration $CONFIG is refused by the bundled binary; nothing was changed"
                ;;
            *)
                if [ "$rc" = 124 ] || [ "$rc" = 137 ]; then
                    warn "the configuration $CONFIG could not be checked with the bundled binary: the check did not finish within 300 s"
                else
                    warn "the configuration $CONFIG could not be checked with the bundled binary:"
                    grep -e '^service check: NOT checked' "$TMP/check.out" | head -n 3 | sed 's/^/    /' >&2
                fi
                warn "check it before the service restarts: $PREFIX/bin/shield --check --service"
                ;;
        esac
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
    src="models/$1"
    dest="$M/$1"
    want=$(sum_of "models/$1")
    [ ! -d "$dest" ] || die "$dest is a directory"
    # A file the service account cannot read is copied again (as that
    # account), never handed over by root: root does not change the owner
    # of anything inside a directory that account owns.
    if [ -f "$dest" ] && [ ! -L "$dest" ] && [ "$(sha256_of "$dest" 2>/dev/null)" = "$want" ] &&
        { [ "$DRY" = 1 ] || as_service test -r "$dest"; }; then
        models_kept=$((models_kept + 1))
        return 0
    fi
    if [ "$DRY" = 1 ]; then
        say "would copy models/$1 to $dest"
    else
        # Written by the service account to a temporary name, checked by
        # root, and only then put in place.
        t=$(as_service mktemp "$M/.install.XXXXXX") || die "cannot write in $M"
        # shellcheck disable=SC2016
        if ! as_service sh -c 'cat >"$1"' sh "$t" <"$src"; then
            as_service rm -f "$t"
            die "could not write $dest (disk full?)"
        fi
        if [ "$(sha256_of "$t")" != "$want" ]; then
            as_service rm -f "$t"
            die "models/$1 changed after it was verified (a damaged medium, or another account changing the bundle); $dest was not changed"
        fi
        as_service chmod 0644 "$t"
        as_service mv -f "$t" "$dest" || die "could not replace $dest"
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
done <"$SUMS"
say "models in $M: $models_copied new or changed, $models_kept unchanged"
# The classifier model travels in models/ when the bundle was made with
# --with-classifier-model; it is installed with the rest, next to the media
# models, where the classifier reads it. Enabling it is the operator's choice.
if grep -q '  models/prompt-injection-guard-small\.onnx$' "$SUMS"; then
    say "the prompt-injection classifier model is in $M; to use it set inbound.detectors.classifier.enabled: true and restart (shield models verify --classifier --dir $MODELS_DIR checks it)"
fi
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
            warn "lines of the previous unit that the new one does not have. Where this version sets the same key differently, it changed the shipped value; local changes (yours) must be re-applied, preferably in $UNIT.d/*.conf (systemctl edit shield):"
            printf '%s\n' "$lost" | while IFS= read -r l; do
                now=$(grep "^${l%%=*}=" "$TMP/new" 2>/dev/null | tr '\n' ' ' | sed 's/ $//')
                if [ -n "$now" ]; then
                    printf '    %s   (this version: %s)\n' "$l" "$now"
                else
                    printf '    %s   (not in the new unit)\n' "$l"
                fi
            done >&2
        fi
    fi
    install -m 0644 "$TMP/unit" "$UNIT"
    say "installed $UNIT (not enabled by this step)"
fi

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

Next step, as root: configure, start and verify the service in one command
  $S setup --upstream http://127.0.0.1:11434    # your model server, or --detect
For a security review add --profile enterprise --tls-cert FILE --tls-key FILE.
Step by step instead: docs/INSTALL.md (section 8) and docs/ko/install.md
(chapter 5) in this bundle.
NEXT
elif [ "$running" = 1 ] && [ $((bin_changed + unit_changed + models_copied)) -gt 0 ]; then
    say "shield is running and was NOT restarted: the changes take effect at the next restart."
    cat <<NEXT

The configuration $CONFIG was left as it is. In your maintenance window, as
root (back up /etc/shield and /var/lib/shield first if you may need to roll
back): check it with the new binary, restart and verify the service
  $S setup --restart
If a check fails nothing is restarted. Step by step instead: docs/INSTALL.md
(section 6) and docs/ko/install.md (chapter 9) in this bundle.
NEXT
else
    cat <<NEXT

The configuration $CONFIG was left as it is. To check it, start the service
(if it is not running) and verify it, as root
  $S setup
NEXT
fi
