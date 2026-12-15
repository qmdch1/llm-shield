#!/bin/sh
# LLM Shield installer. Non-interactive; safe to run from an AI agent.
#
#   curl --proto '=https' --tlsv1.2 -fsSL \
#     https://raw.githubusercontent.com/qmdch1/llm-shield/vX.Y.Z/install.sh | sh -s -- --version vX.Y.Z
#   sh install.sh [--version vX.Y.Z] [--prefix DIR] [--from-source [--rev SHA]]
#                 [--skip-config-check]
#
# Installs the `shield` binary to PREFIX/bin (default: /usr/local as root,
# ~/.local otherwise) from a GitHub release, verified against its SHA-256
# checksum (and its build-provenance attestation when `gh` is installed).
# If the download or any integrity check fails, the install FAILS: there is no
# automatic fallback. `--from-source` builds with cargo, pinned to the release
# tag (--version, or the latest release tag) or to an explicit --rev commit.
#
# Run by root on Linux where /etc/shield/shield.yaml exists, the new binary
# first checks that configuration the way the installed service starts
# (`shield --check --service`: as the unit's account, with the unit's
# environment). If it would refuse it, the installed binary is NOT replaced
# (--skip-config-check installs anyway). The check writes nothing.
#
# Environment (mainly for tests): SHIELD_REPO (default qmdch1/llm-shield),
# SHIELD_DOWNLOAD_BASE (directory URL that holds the release assets; must be
# https:// unless SHIELD_ALLOW_INSECURE_BASE=1; provenance check is skipped).
set -eu

REPO="${SHIELD_REPO:-qmdch1/llm-shield}"
VERSION=""
PREFIX=""
FROM_SOURCE=0
REV=""
SKIP_CHECK=0
CONFIG=/etc/shield/shield.yaml

usage() {
    cat <<USAGE
Usage: install.sh [--version vX.Y.Z] [--prefix DIR] [--from-source [--rev SHA]]
                  [--skip-config-check] [--help]

  --version TAG    install a specific release tag (default: latest release)
  --prefix DIR     install to DIR/bin (default: /usr/local as root, ~/.local otherwise)
  --from-source    skip the release binary and build with cargo, pinned to the
                   release tag (never an unpinned branch)
  --rev SHA        with --from-source: build this exact commit instead of a tag
  --skip-config-check
                   install even if the new binary refuses the existing service
                   configuration (correct it before the service restarts)
USAGE
}

log() { printf '%s\n' "install.sh: $*" >&2; }
die() { log "error: $*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --version)
            [ $# -ge 2 ] || die "--version needs a value"
            VERSION="$2"; shift 2 ;;
        --version=*) VERSION="${1#--version=}"; shift ;;
        --prefix)
            [ $# -ge 2 ] || die "--prefix needs a value"
            PREFIX="$2"; shift 2 ;;
        --prefix=*) PREFIX="${1#--prefix=}"; shift ;;
        --from-source) FROM_SOURCE=1; shift ;;
        --rev)
            [ $# -ge 2 ] || die "--rev needs a value"
            REV="$2"; shift 2 ;;
        --rev=*) REV="${1#--rev=}"; shift ;;
        --skip-config-check) SKIP_CHECK=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown argument: $1" ;;
    esac
done

[ -z "$REV" ] || [ "$FROM_SOURCE" = 1 ] || die "--rev only makes sense with --from-source"
case "$VERSION$REV" in
    *[!A-Za-z0-9._+-]*) die "--version/--rev contain unexpected characters" ;;
esac

if [ -z "$PREFIX" ]; then
    if [ "$(id -u)" = "0" ]; then
        PREFIX=/usr/local
    else
        [ -n "${HOME:-}" ] || die "HOME is not set; pass --prefix"
        PREFIX="$HOME/.local"
    fi
fi
BINDIR="$PREFIX/bin"

# ---- platform -> release target
detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"
    case "$arch" in
        x86_64|amd64) arch=x86_64 ;;
        aarch64|arm64) arch=aarch64 ;;
        *) return 1 ;;
    esac
    case "$os" in
        Linux)
            libc=gnu
            if have ldd && ldd --version 2>&1 | grep -qi musl; then libc=musl; fi
            echo "${arch}-unknown-linux-${libc}" ;;
        Darwin) echo "${arch}-apple-darwin" ;;
        *) return 1 ;;
    esac
}

fetch() { # fetch URL DEST
    if have curl; then
        if [ "${SHIELD_ALLOW_INSECURE_BASE:-0}" = 1 ]; then
            curl -fsSL --retry 2 -o "$2" "$1"
        else
            curl --proto '=https' --tlsv1.2 -fsSL --retry 2 -o "$2" "$1"
        fi
    elif have wget; then
        case "$1" in
            https://*|file://*) ;;
            *) [ "${SHIELD_ALLOW_INSECURE_BASE:-0}" = 1 ] || die "refusing non-https URL: $1" ;;
        esac
        wget -q --secure-protocol=TLSv1_2 -O "$2" "$1"
    else
        die "curl or wget is required"
    fi
}

sha256_of() {
    if have sha256sum; then
        sha256sum "$1" | cut -d' ' -f1
    elif have shasum; then
        shasum -a 256 "$1" | cut -d' ' -f1
    else
        die "sha256sum or shasum is required to verify the download"
    fi
}

TMP="$(mktemp -d 2>/dev/null || mktemp -d -t shield)"
NEW=""
trap 'rm -rf "$TMP"; [ -z "$NEW" ] || rm -f "$NEW"' EXIT INT TERM

# check_config BIN: run by root on Linux where the service configuration
# exists, BIN (the new binary, staged where the service account can run it)
# checks it the way the installed service starts. Returns 1 when BIN would
# refuse it; a check that cannot be made is reported and does not stop.
check_config() {
    [ "$(id -u)" = 0 ] && [ "$(uname -s)" = Linux ] && [ -f "$CONFIG" ] || return 0
    if [ "$SKIP_CHECK" = 1 ]; then
        log "--skip-config-check: the configuration $CONFIG was NOT checked with the new binary; before the service restarts, run: $BINDIR/shield --check --service"
        return 0
    fi
    rc=0
    if have timeout; then
        out=$(timeout -k 10 300 "$1" --check --service </dev/null 2>&1) || rc=$?
    else
        out=$("$1" --check --service </dev/null 2>&1) || rc=$?
    fi
    case "$rc" in
        0)
            log "the configuration $CONFIG passes the check of the new binary (as the service starts it)"
            return 0 ;;
        1)
            log "the new binary REFUSES the configuration $CONFIG: checked the way the service starts it (shield --check --service), the service would not start:"
            printf '%s\n' "$out" | grep -e '^error:' | head -n 30 | sed 's/^/    /' >&2
            log "nothing was changed: $BINDIR/shield is the previous binary and a running service keeps running. Either correct the configuration and run install.sh again (it checks again), or install anyway with --skip-config-check and correct the configuration before the service restarts (a restart or a reboot): until then it would not start."
            return 1 ;;
        *)
            if [ "$rc" = 124 ] || [ "$rc" = 137 ]; then
                log "WARNING: the configuration $CONFIG could not be checked with the new binary: the check did not finish within 300 s"
            else
                log "WARNING: the configuration $CONFIG could not be checked with the new binary:"
                printf '%s\n' "$out" | grep -e '^service check: NOT checked' | head -n 3 | sed 's/^/    /' >&2
            fi
            log "check it before the service restarts: $BINDIR/shield --check --service"
            return 0 ;;
    esac
}

install_binary() { # install_binary SRC
    mkdir -p "$BINDIR" || die "cannot create $BINDIR (try --prefix or run as root)"
    # A new file of its own (never a name someone else may have put a link
    # at), renamed over the old binary: the old one is replaced, not written
    # through.
    NEW="$(mktemp "$BINDIR/.shield.XXXXXX")" || die "cannot write to $BINDIR"
    if ! cat "$1" >"$NEW" || ! chmod 755 "$NEW"; then
        die "cannot write to $BINDIR"
    fi
    # Checked where it will run (the service account cannot run a file in
    # this script's private temporary directory), before it replaces anything.
    check_config "$NEW" || die "the new binary refuses the configuration $CONFIG; the existing install was NOT changed"
    mv -f "$NEW" "$BINDIR/shield" || die "cannot write to $BINDIR"
    NEW=""
}

# Resolve the latest release tag (follows the /releases/latest redirect).
resolve_latest_tag() {
    have curl || return 1
    url="$(curl --proto '=https' --tlsv1.2 -fsSL --retry 2 -o /dev/null -w '%{url_effective}' \
        "https://github.com/${REPO}/releases/latest" 2>/dev/null)" || return 1
    tag="${url##*/}"
    case "$tag" in
        v[0-9]*) echo "$tag" ;;
        *) return 1 ;;
    esac
}

# Verify the build-provenance attestation when `gh` is available.
verify_provenance() { # verify_provenance FILE
    if [ -n "${SHIELD_DOWNLOAD_BASE:-}" ]; then
        log "provenance check skipped (custom SHIELD_DOWNLOAD_BASE)"
    elif have gh && ! gh auth status >/dev/null 2>&1 && [ -z "${GH_TOKEN:-}${GITHUB_TOKEN:-}" ]; then
        # `gh attestation verify` needs an authenticated gh; without it the
        # check cannot run at all, which is not a verification failure.
        log "provenance check SKIPPED: gh is not logged in (only the SHA-256 checksum was verified; run: gh auth login && gh attestation verify <archive> --repo $REPO)"
    elif have gh; then
        if gh attestation verify "$1" --repo "$REPO" >/dev/null 2>&1; then
            log "provenance attestation OK (gh attestation verify)"
        else
            die "provenance attestation did not verify for $(basename "$1"); refusing to install. Check with: gh attestation verify <file> --repo $REPO (older releases have no attestation: use --version of a newer one)"
        fi
    else
        log "provenance check SKIPPED: gh is not installed (only the SHA-256 checksum was verified; install gh and run: gh attestation verify <archive> --repo $REPO)"
    fi
}

# fetch_verified TARGET SOFT
# Downloads shield-TARGET.tar.gz, verifies its SHA-256 (and provenance), extracts it and
# sets BIN to the extracted binary. A missing asset returns 1 when SOFT=1 (used for the
# musl fallback), otherwise it is fatal. A checksum/provenance failure is always fatal.
fetch_verified() {
    target="$1"; soft="${2:-0}"
    asset="shield-${target}.tar.gz"
    if [ -n "${SHIELD_DOWNLOAD_BASE:-}" ]; then
        base="$SHIELD_DOWNLOAD_BASE"
    elif [ -n "$VERSION" ]; then
        base="https://github.com/${REPO}/releases/download/${VERSION}"
    else
        base="https://github.com/${REPO}/releases/latest/download"
    fi
    log "downloading $asset from $base"
    if ! fetch "$base/$asset" "$TMP/$asset" 2>/dev/null; then
        [ "$soft" = 1 ] && return 1
        die "release asset not found: $base/$asset (no automatic fallback; pass --from-source to build the release tag with cargo)"
    fi
    fetch "$base/$asset.sha256" "$TMP/$asset.sha256" 2>/dev/null || die "checksum file not found: $base/$asset.sha256; refusing to install an unverified binary (no automatic fallback; --from-source builds the release tag)"
    want="$(cut -d' ' -f1 <"$TMP/$asset.sha256" | tr -d '[:space:]')"
    got="$(sha256_of "$TMP/$asset")"
    if [ -z "$want" ] || [ "$want" != "$got" ]; then
        die "checksum mismatch for $asset (expected ${want:-none}, got $got); refusing to install"
    fi
    log "checksum OK"
    verify_provenance "$TMP/$asset"
    rm -rf "$TMP/x"
    mkdir -p "$TMP/x"
    # Only the binary, and only as a regular file: nothing else of the
    # archive is extracted or followed.
    tar -xzf "$TMP/$asset" -C "$TMP/x" ./shield 2>/dev/null || die "$asset does not contain ./shield"
    BIN="$TMP/x/shield"
    [ -f "$BIN" ] && [ ! -L "$BIN" ] || die "./shield in $asset is not a regular file; refusing to install it"
    chmod 755 "$BIN"
}

# The binary must run on THIS host before it replaces a working install.
runs_here() { "$1" --version >/dev/null 2>&1; }

from_release() {
    target="$(detect_target)" || die "no prebuilt binary for $(uname -s)/$(uname -m); re-run with --from-source"
    fetch_verified "$target"
    if ! runs_here "$BIN"; then
        # glibc release binaries are built on Ubuntu 22.04 (glibc 2.35): an older distro
        # (RHEL 8 / 9) cannot load them. The static musl build of the same architecture
        # runs everywhere and is checksum-verified the same way.
        case "$target" in
            *-unknown-linux-gnu)
                static="${target%-gnu}-musl"
                log "the glibc binary does not run on this host (glibc older than 2.35?); trying the static build ($static)"
                if fetch_verified "$static" 1 && runs_here "$BIN"; then
                    log "using the static build"
                else
                    die "neither the glibc nor the static release binary runs on this host; the existing install (if any) was NOT changed. Use --from-source"
                fi ;;
            *)
                die "the downloaded $target binary does not run on this host (this OS too old?); the existing install (if any) was NOT changed. Use --from-source" ;;
        esac
    fi
    install_binary "$BIN"
}

from_source() {
    have cargo || die "cargo not found. Install Rust (https://rustup.rs) and re-run with --from-source"
    if [ -n "$REV" ]; then
        ref="--rev $REV"; what="commit $REV"
    else
        tag="$VERSION"
        if [ -z "$tag" ]; then
            tag="$(resolve_latest_tag)" || die "cannot resolve the latest release tag; pass --version vX.Y.Z or --rev SHA (refusing to build an unpinned branch)"
        fi
        ref="--tag $tag"; what="tag $tag"
    fi
    log "building $what from source with cargo (this takes a few minutes)"
    # shellcheck disable=SC2086
    cargo install --locked --git "https://github.com/${REPO}" $ref --root "$TMP/root" shield
    log "note: a source build is not checked against a published checksum or attestation"
    runs_here "$TMP/root/bin/shield" || die "the freshly built binary does not run on this host; the existing install (if any) was NOT changed"
    install_binary "$TMP/root/bin/shield"
}

if [ "$FROM_SOURCE" = 1 ]; then
    from_source
else
    from_release
fi

log "installed $BINDIR/shield"
case ":${PATH:-}:" in
    *":$BINDIR:"*) ;;
    *) log "note: $BINDIR is not on PATH; add: export PATH=\"$BINDIR:\$PATH\"" ;;
esac

log "installed version: $("$BINDIR/shield" --version 2>&1)" || true
"$BINDIR/shield" --version >/dev/null || die "installed binary does not run"

if [ "$(id -u)" = 0 ] && [ "$(uname -s)" = Linux ] && [ -f "$CONFIG" ]; then
    cat <<NEXT

The configuration $CONFIG was left as it is. A running service still runs the
previous binary. In your maintenance window, as root: check, restart and verify
  $BINDIR/shield setup --restart
NEXT
elif [ "$(id -u)" = 0 ] && [ "$(uname -s)" = Linux ] && [ -d /run/systemd/system ]; then
    cat <<NEXT

Next step: configure, start and verify the systemd service in one command
  $BINDIR/shield setup --upstream http://127.0.0.1:11434   # your model server, or --detect
It creates the account 'shield', the unit and the configuration, checks them,
starts the service and runs the self-test (shield setup --help). Step by step
instead: docs/INSTALL.md, section 1 ("Running"). Without a service, as a normal
user: shield start (foreground).
NEXT
else
    cat <<NEXT

Next steps:
  shield start                  # finds the local LLM, creates the config, serves on :8443
  shield status                 # settings and whether the LLM is reachable
  shield set alert <URL>        # send block alerts to a webhook (Slack URLs work as-is)
NEXT
fi
