#!/bin/sh
# Installs the rpm, the deb and the offline bundle in containers of the
# distributions LLM Shield is delivered on, following the install guide,
# and checks every step. See README.md next to this script.
#
#   sh deploy/packaging/install-test/run.sh --packages DIR [options] [TARGET...]
#
#   --packages DIR    output of scripts/build-packages.sh for this machine's
#                     architecture (rpm, deb; RPM-GPG-KEY-llm-shield when signed)
#   --previous DIR    packages of the previous build: adds the upgrade tests
#   --bundle DIR      output of scripts/make-offline-bundle.sh: adds the
#                     offline installer test (in a container without a network)
#   --bundle-key FILE public key the bundle is signed with (default: the
#                     packages' RPM-GPG-KEY-llm-shield)
#   --models DIR      a models directory: the first rpm and the first deb
#                     target install the media inspection models from it
#   --out DIR         where the logs go (default: ./install-test-logs)
#   --docker CMD      container command (default: docker; DOCKER_HOST applies)
#   --dns "A B"       resolvers for fetching the test tools in a container
#                     whose own resolver configuration does not work
#                     (default: "1.1.1.1 8.8.8.8"; "" to never touch it)
#   --keep            leave the containers for inspection
#
# TARGET: rocky8 rocky9 rocky10 ubuntu2204 ubuntu2404 debian12 (install
# tests), upgrade-rocky9 upgrade-ubuntu2404 (need --previous),
# offline-rocky9 (needs --bundle). Default: every target the options allow.
#
# Needs a container engine that runs privileged containers with systemd as
# PID 1. Containers run the machine's own architecture: the packages must
# be built for it. Exit status 0 when every target passed.
set -eu

usage() {
    sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'
}
log() { printf '%s\n' "install-test: $*" >&2; }
die() {
    log "error: $*"
    exit 2
}

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
PACKAGES=""
PREVIOUS=""
BUNDLE=""
BUNDLE_KEY=""
MODELS=""
OUT=./install-test-logs
DOCKER=docker
DNS="1.1.1.1 8.8.8.8"
KEEP=0
TARGETS=""

while [ $# -gt 0 ]; do
    case "$1" in
    --packages | --previous | --bundle | --bundle-key | --models | --out | --docker | --dns)
        [ $# -ge 2 ] || die "$1 needs a value"
        case "$1" in
        --packages) PACKAGES=$2 ;;
        --previous) PREVIOUS=$2 ;;
        --bundle) BUNDLE=$2 ;;
        --bundle-key) BUNDLE_KEY=$2 ;;
        --models) MODELS=$2 ;;
        --out) OUT=$2 ;;
        --docker) DOCKER=$2 ;;
        --dns) DNS=$2 ;;
        esac
        shift 2
        ;;
    --keep)
        KEEP=1
        shift
        ;;
    -h | --help)
        usage
        exit 0
        ;;
    -*) die "unknown option: $1 (see --help)" ;;
    *)
        TARGETS="$TARGETS $1"
        shift
        ;;
    esac
done

abs() { (CDPATH='' cd -- "$1" && pwd); }
[ -n "$PACKAGES" ] || {
    usage >&2
    die "--packages is required"
}
[ -d "$PACKAGES" ] || die "no such directory: $PACKAGES"
PACKAGES=$(abs "$PACKAGES")
for opt in "$PREVIOUS" "$BUNDLE" "$MODELS"; do
    [ -z "$opt" ] || [ -d "$opt" ] || die "no such directory: $opt"
done
[ -z "$PREVIOUS" ] || PREVIOUS=$(abs "$PREVIOUS")
[ -z "$BUNDLE" ] || BUNDLE=$(abs "$BUNDLE")
[ -z "$MODELS" ] || MODELS=$(abs "$MODELS")
if [ -n "$BUNDLE_KEY" ]; then
    [ -f "$BUNDLE_KEY" ] || die "no such file: $BUNDLE_KEY"
    BUNDLE_KEY="$(abs "$(dirname -- "$BUNDLE_KEY")")/$(basename -- "$BUNDLE_KEY")"
fi
"$DOCKER" version >/dev/null 2>&1 || die "'$DOCKER version' failed: is the container engine running?"
mkdir -p "$OUT"
OUT=$(abs "$OUT")

has() { # has DIR GLOB
    # shellcheck disable=SC2086
    set -- "$1"/$2
    [ -e "$1" ]
}
if [ -z "$TARGETS" ]; then
    if has "$PACKAGES" 'llm-shield-*.rpm'; then TARGETS="$TARGETS rocky9 rocky10 rocky8"; fi
    if has "$PACKAGES" 'llm-shield_*.deb'; then TARGETS="$TARGETS ubuntu2404 ubuntu2204 debian12"; fi
    if [ -n "$PREVIOUS" ]; then
        if has "$PREVIOUS" 'llm-shield-*.rpm'; then TARGETS="$TARGETS upgrade-rocky9"; fi
        if has "$PREVIOUS" 'llm-shield_*.deb'; then TARGETS="$TARGETS upgrade-ubuntu2404"; fi
    fi
    [ -z "$BUNDLE" ] || TARGETS="$TARGETS offline-rocky9"
fi
[ -n "$TARGETS" ] || die "nothing to test: no rpm or deb in $PACKAGES"

# image DISTRIBUTION: an image whose command is systemd. The Red Hat family
# publishes init images; for Debian and Ubuntu one is built from the base
# image with systemd added.
image() {
    case "$1" in
    rocky8) echo rockylinux/rockylinux:8-ubi-init ;;
    rocky9) echo rockylinux/rockylinux:9-ubi-init ;;
    rocky10) echo rockylinux/rockylinux:10-ubi-init ;;
    ubuntu2204) with_systemd ubuntu:22.04 "$1" ;;
    ubuntu2404) with_systemd ubuntu:24.04 "$1" ;;
    debian12) with_systemd debian:12 "$1" ;;
    *) die "unknown distribution: $1" ;;
    esac
}
with_systemd() { # with_systemd BASE NAME
    tag="llm-shield-install-test:$2"
    printf 'FROM %s\nENV DEBIAN_FRONTEND=noninteractive\nRUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus ca-certificates >/dev/null && rm -rf /var/lib/apt/lists/*\nSTOPSIGNAL SIGRTMIN+3\nCMD ["/sbin/init"]\n' "$1" |
        "$DOCKER" build -q -t "$tag" - >/dev/null || die "cannot build the systemd image for $2"
    echo "$tag"
}
kind() { # rpm or deb, by distribution
    case "$1" in
    rocky*) echo rpm ;;
    *) echo deb ;;
    esac
}

passed=""
failed=""
models_rpm=$MODELS
models_deb=$MODELS
for target in $TARGETS; do
    name="llm-shield-install-test-$target-$$"
    logfile="$OUT/$target.log"
    case "$target" in
    upgrade-*)
        [ -n "$PREVIOUS" ] || die "$target needs --previous"
        dist=${target#upgrade-}
        set -- -v "$PREVIOUS:/old:ro" -v "$PACKAGES:/new:ro"
        script="/t/upgrade.sh $(kind "$dist")"
        ;;
    offline-*)
        [ -n "$BUNDLE" ] || die "$target needs --bundle"
        dist=${target#offline-}
        set -- --network none -v "$PACKAGES:/pkg:ro" -v "$BUNDLE:/bundle:ro"
        [ -z "$BUNDLE_KEY" ] || set -- "$@" -v "$BUNDLE_KEY:/bundle-key:ro" -e BUNDLE_KEY=/bundle-key
        script="/t/in-container.sh offline"
        ;;
    *)
        dist=$target
        set -- -v "$PACKAGES:/pkg:ro"
        # The models are about 1.4 GB: installed once per package format.
        if [ "$(kind "$dist")" = rpm ] && [ -n "$models_rpm" ]; then
            set -- "$@" -v "$models_rpm:/models:ro"
            models_rpm=""
        elif [ "$(kind "$dist")" = deb ] && [ -n "$models_deb" ]; then
            set -- "$@" -v "$models_deb:/models:ro"
            models_deb=""
        fi
        script="/t/in-container.sh $(kind "$dist")"
        ;;
    esac
    img=$(image "$dist")
    [ -n "$img" ] || die "no image for $dist"
    log "$target: $img"
    if ! "$DOCKER" run -d --name "$name" --privileged "$@" -v "$HERE:/t:ro" \
        -e "INSTALL_TEST_DNS=$DNS" "$img" >/dev/null 2>"$logfile"; then
        log "$target: FAILED to start the container (see $logfile)"
        failed="$failed $target"
        continue
    fi
    sleep 8
    # shellcheck disable=SC2086
    if "$DOCKER" exec "$name" sh $script >"$logfile" 2>&1; then
        log "$target: passed"
        passed="$passed $target"
    else
        log "$target: FAILED at: $(grep '^### ' "$logfile" | tail -1) (see $logfile)"
        grep 'install-test: FAILED' "$logfile" >&2 || true
        failed="$failed $target"
    fi
    [ "$KEEP" = 1 ] || "$DOCKER" rm -f "$name" >/dev/null 2>&1 || true
done

log "passed:${passed:- none}"
if [ -n "$failed" ]; then
    log "FAILED:$failed"
    exit 1
fi
log "all targets passed; logs in $OUT"
