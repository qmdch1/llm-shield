#!/bin/sh
# LLM Shield installer. Non-interactive; safe to run from an AI agent.
#
#   curl -fsSL https://raw.githubusercontent.com/qmdch1/llm-shield/main/install.sh | sh
#   sh install.sh [--version vX.Y.Z] [--prefix DIR] [--from-source]
#
# Installs the `shield` binary to PREFIX/bin (default: /usr/local as root,
# ~/.local otherwise). Prefers a verified GitHub release binary and falls back
# to building from source with cargo.
#
# Environment (mainly for tests): SHIELD_REPO (default qmdch1/llm-shield),
# SHIELD_DOWNLOAD_BASE (directory URL that holds the release assets).
set -eu

REPO="${SHIELD_REPO:-qmdch1/llm-shield}"
VERSION=""
PREFIX=""
FROM_SOURCE=0

usage() {
    cat <<USAGE
Usage: install.sh [--version vX.Y.Z] [--prefix DIR] [--from-source] [--help]

  --version TAG    install a specific release tag (default: latest)
  --prefix DIR     install to DIR/bin (default: /usr/local as root, ~/.local otherwise)
  --from-source    skip the release binary and build with cargo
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
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown argument: $1" ;;
    esac
done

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
        curl -fsSL --retry 2 -o "$2" "$1"
    elif have wget; then
        wget -q -O "$2" "$1"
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
trap 'rm -rf "$TMP"' EXIT INT TERM

install_binary() { # install_binary SRC
    mkdir -p "$BINDIR" || die "cannot create $BINDIR (try --prefix or run as root)"
    cp "$1" "$BINDIR/shield.new" || die "cannot write to $BINDIR"
    chmod 755 "$BINDIR/shield.new"
    mv -f "$BINDIR/shield.new" "$BINDIR/shield"
}

from_release() {
    target="$(detect_target)" || { log "no prebuilt binary for $(uname -s)/$(uname -m)"; return 1; }
    asset="shield-${target}.tar.gz"
    if [ -n "${SHIELD_DOWNLOAD_BASE:-}" ]; then
        base="$SHIELD_DOWNLOAD_BASE"
    elif [ -n "$VERSION" ]; then
        base="https://github.com/${REPO}/releases/download/${VERSION}"
    else
        base="https://github.com/${REPO}/releases/latest/download"
    fi
    log "downloading $asset"
    fetch "$base/$asset" "$TMP/$asset" 2>/dev/null || { log "release asset not found: $base/$asset"; return 1; }
    fetch "$base/$asset.sha256" "$TMP/$asset.sha256" 2>/dev/null || { log "checksum file not found: $base/$asset.sha256"; return 1; }
    want="$(cut -d' ' -f1 <"$TMP/$asset.sha256" | tr -d '[:space:]')"
    got="$(sha256_of "$TMP/$asset")"
    if [ -z "$want" ] || [ "$want" != "$got" ]; then
        die "checksum mismatch for $asset (expected ${want:-none}, got $got); refusing to install"
    fi
    log "checksum OK"
    mkdir -p "$TMP/x"
    tar -xzf "$TMP/$asset" -C "$TMP/x" || die "cannot extract $asset"
    bin="$(find "$TMP/x" -type f -name shield | head -n 1)"
    [ -n "$bin" ] || die "archive does not contain a shield binary"
    install_binary "$bin"
}

from_source() {
    have cargo || die "no prebuilt binary available and cargo not found. Install Rust (https://rustup.rs) and re-run with --from-source"
    log "building from source with cargo (this takes a few minutes)"
    if [ -n "$VERSION" ]; then
        cargo install --locked --git "https://github.com/${REPO}" --tag "$VERSION" --root "$TMP/root" shield
    else
        cargo install --locked --git "https://github.com/${REPO}" --root "$TMP/root" shield
    fi
    install_binary "$TMP/root/bin/shield"
}

if [ "$FROM_SOURCE" = 1 ]; then
    from_source
elif ! from_release; then
    log "falling back to a source build"
    from_source
fi

log "installed $BINDIR/shield"
case ":${PATH:-}:" in
    *":$BINDIR:"*) ;;
    *) log "note: $BINDIR is not on PATH; add: export PATH=\"$BINDIR:\$PATH\"" ;;
esac

"$BINDIR/shield" --version || die "installed binary does not run"

cat <<NEXT

Next steps:
  shield init --detect          # find the local LLM server, write config + keys
  shield --config ./shield.yaml # or: shield init --detect --systemd (as root)
  shield doctor --self-test     # verify (set SHIELD_API_KEY from init output)
NEXT
