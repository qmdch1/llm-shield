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
#   --previous-bundle DIR  the previous build's offline bundle: with --bundle
#                     adds the offline installer's configuration check, with
#                     --binary install.sh's
#   --bundle DIR      output of scripts/make-offline-bundle.sh: adds the
#                     offline installer test (in a container without a network)
#   --bundle-key FILE public key the bundle is signed with (default: the
#                     packages' RPM-GPG-KEY-llm-shield)
#   --binary FILE     the static Linux binary of this machine's architecture:
#                     adds the binary-only target (install.sh, then shield setup)
#   --models DIR      a models directory: the first rpm and the first deb
#                     target install the media inspection models from it
#   --out DIR         where the logs go (default: ./install-test-logs)
#   --docker CMD      container command (default: docker; DOCKER_HOST applies)
#   --dns "A B"       resolvers for fetching the test tools in a container
#                     whose own resolver configuration does not work
#                     (default: "1.1.1.1 8.8.8.8"; "" to never touch it)
#   --keep            leave the containers for inspection
#
# TARGET: rocky8 rocky9 rocky10 ubuntu2204 ubuntu2404 debian12 (the guide
# step by step), setup-<distribution> (the same with `shield setup`; not
# rocky8, which needs systemd), upgrade-rocky9 upgrade-ubuntu2404 and
# upgrade-setup-rocky9 upgrade-setup-ubuntu2404 (need --previous),
# offline-rocky9 and setup-offline-rocky9 (need --bundle),
# setup-binary-ubuntu2404 setup-binary-rocky9 (need --binary),
# check-rocky9 check-ubuntu2404 (the configuration check of an upgrade
# with the rpm / deb; need --previous), check-offline-rocky9 (need --bundle
# and --previous-bundle), check-binary-ubuntu2404 (install.sh; need --binary
# and --previous-bundle). Default: every target the options allow.
#
# Needs a container engine that runs privileged containers with systemd as
# PID 1. Containers run the machine's own architecture: the packages must
# be built for it. Exit status 0 when every target passed.
set -eu

usage() {
    sed -n '2,/^set -eu$/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}
log() { printf '%s\n' "install-test: $*" >&2; }
die() {
    log "error: $*"
    exit 2
}

HERE=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
PACKAGES=""
PREVIOUS=""
PREVIOUS_BUNDLE=""
BUNDLE=""
BUNDLE_KEY=""
BINARY=""
MODELS=""
OUT=./install-test-logs
DOCKER=docker
DNS="1.1.1.1 8.8.8.8"
KEEP=0
TARGETS=""

while [ $# -gt 0 ]; do
    case "$1" in
    --packages | --previous | --previous-bundle | --bundle | --bundle-key | --binary | --models | --out | --docker | --dns)
        [ $# -ge 2 ] || die "$1 needs a value"
        case "$1" in
        --packages) PACKAGES=$2 ;;
        --previous) PREVIOUS=$2 ;;
        --previous-bundle) PREVIOUS_BUNDLE=$2 ;;
        --bundle) BUNDLE=$2 ;;
        --bundle-key) BUNDLE_KEY=$2 ;;
        --binary) BINARY=$2 ;;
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
for opt in "$PREVIOUS" "$PREVIOUS_BUNDLE" "$BUNDLE" "$MODELS"; do
    [ -z "$opt" ] || [ -d "$opt" ] || die "no such directory: $opt"
done
[ -z "$PREVIOUS" ] || PREVIOUS=$(abs "$PREVIOUS")
[ -z "$PREVIOUS_BUNDLE" ] || PREVIOUS_BUNDLE=$(abs "$PREVIOUS_BUNDLE")
[ -z "$BUNDLE" ] || BUNDLE=$(abs "$BUNDLE")
[ -z "$MODELS" ] || MODELS=$(abs "$MODELS")
if [ -n "$BUNDLE_KEY" ]; then
    [ -f "$BUNDLE_KEY" ] || die "no such file: $BUNDLE_KEY"
    BUNDLE_KEY="$(abs "$(dirname -- "$BUNDLE_KEY")")/$(basename -- "$BUNDLE_KEY")"
fi
"$DOCKER" version >/dev/null 2>&1 || die "'$DOCKER version' failed: is the container engine running?"
mkdir -p "$OUT"
OUT=$(abs "$OUT")
SRC=$(abs "$HERE/../../..")
if [ -n "$BINARY" ]; then
    [ -f "$BINARY" ] || die "no such file: $BINARY"
    # Release assets as install.sh downloads them: a glibc archive whose
    # binary does not run here (an old glibc) and the static build.
    case "$(od -An -tx1 -j18 -N2 "$BINARY" | tr -d ' \n')" in
    3e00) arch=x86_64 ;;
    b700) arch=aarch64 ;;
    *) die "$BINARY is not an x86_64 or aarch64 Linux binary" ;;
    esac
    REL="$OUT/rel"
    rm -rf "$REL"
    mkdir -p "$REL/gnu" "$REL/musl"
    printf '#!/bin/sh\necho "shield: version GLIBC_2.35 not found" >&2\nexit 1\n' >"$REL/gnu/shield"
    cp "$BINARY" "$REL/musl/shield"
    chmod 755 "$REL/gnu/shield" "$REL/musl/shield"
    for libc in gnu musl; do
        a="shield-$arch-unknown-linux-$libc.tar.gz"
        tar -czf "$REL/$a" -C "$REL/$libc" .
        (cd "$REL" && { sha256sum "$a" 2>/dev/null || shasum -a 256 "$a"; } >"$a.sha256")
    done
    rm -rf "$REL/gnu" "$REL/musl"
fi

has() { # has DIR GLOB
    # shellcheck disable=SC2086
    set -- "$1"/$2
    [ -e "$1" ]
}
if [ -z "$TARGETS" ]; then
    if has "$PACKAGES" 'llm-shield-*.rpm'; then
        TARGETS="$TARGETS rocky9 setup-rocky9 rocky10 setup-rocky10 rocky8"
    fi
    if has "$PACKAGES" 'llm-shield_*.deb'; then
        TARGETS="$TARGETS ubuntu2404 setup-ubuntu2404 ubuntu2204 setup-ubuntu2204 debian12 setup-debian12"
    fi
    if [ -n "$PREVIOUS" ]; then
        if has "$PREVIOUS" 'llm-shield-*.rpm'; then TARGETS="$TARGETS upgrade-rocky9 upgrade-setup-rocky9"; fi
        if has "$PREVIOUS" 'llm-shield_*.deb'; then
            TARGETS="$TARGETS upgrade-ubuntu2404 upgrade-setup-ubuntu2404"
        fi
        if has "$PREVIOUS" 'llm-shield-*.rpm'; then TARGETS="$TARGETS check-rocky9"; fi
        if has "$PREVIOUS" 'llm-shield_*.deb'; then TARGETS="$TARGETS check-ubuntu2404"; fi
    fi
    if [ -n "$PREVIOUS_BUNDLE" ]; then
        [ -z "$BUNDLE" ] || TARGETS="$TARGETS check-offline-rocky9"
        [ -z "$BINARY" ] || TARGETS="$TARGETS check-binary-ubuntu2404"
    fi
    [ -z "$BUNDLE" ] || TARGETS="$TARGETS offline-rocky9 setup-offline-rocky9"
    [ -z "$BINARY" ] || TARGETS="$TARGETS setup-binary-ubuntu2404"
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
models_used=""
for target in $TARGETS; do
    name="llm-shield-install-test-$target-$$"
    logfile="$OUT/$target.log"
    # The path: the guide step by step, or `shield setup`.
    flow=steps
    case "$target" in
    setup-* | upgrade-setup-*) flow=setup ;;
    esac
    t=${target#setup-}
    case "$t" in
    check-offline-*)
        [ -n "$BUNDLE" ] && [ -n "$PREVIOUS_BUNDLE" ] || die "$target needs --bundle and --previous-bundle"
        dist=${t#check-offline-}
        set -- -v "$PREVIOUS_BUNDLE:/oldbundle:ro" -v "$BUNDLE:/bundle:ro"
        script="/t/config-check.sh offline"
        ;;
    check-binary-*)
        [ -n "$BINARY" ] && [ -n "$PREVIOUS_BUNDLE" ] || die "$target needs --binary and --previous-bundle"
        dist=${t#check-binary-}
        set -- -v "$PREVIOUS_BUNDLE:/oldbundle:ro" -v "$OUT/rel:/rel:ro" -v "$SRC/install.sh:/install.sh:ro"
        script="/t/config-check.sh binary"
        ;;
    check-*)
        [ -n "$PREVIOUS" ] || die "$target needs --previous"
        dist=${t#check-}
        set -- -v "$PREVIOUS:/old:ro" -v "$PACKAGES:/new:ro"
        script="/t/config-check.sh $(kind "$dist")"
        ;;
    upgrade-*)
        [ -n "$PREVIOUS" ] || die "$target needs --previous"
        dist=${t#upgrade-}
        dist=${dist#setup-}
        set -- -v "$PREVIOUS:/old:ro" -v "$PACKAGES:/new:ro"
        script="/t/upgrade.sh $(kind "$dist") $flow"
        ;;
    offline-*)
        [ -n "$BUNDLE" ] || die "$target needs --bundle"
        dist=${t#offline-}
        set -- --network none -v "$PACKAGES:/pkg:ro" -v "$BUNDLE:/bundle:ro"
        [ -z "$BUNDLE_KEY" ] || set -- "$@" -v "$BUNDLE_KEY:/bundle-key:ro" -e BUNDLE_KEY=/bundle-key
        script="/t/in-container.sh offline $flow"
        ;;
    binary-*)
        [ -n "$BINARY" ] || die "$target needs --binary"
        dist=${t#binary-}
        set -- -v "$OUT/rel:/rel:ro" -v "$SRC/install.sh:/install.sh:ro"
        script="/t/in-container.sh binary setup"
        ;;
    *)
        dist=$t
        set -- -v "$PACKAGES:/pkg:ro"
        script="/t/in-container.sh $(kind "$dist") $flow"
        ;;
    esac
    # The models are about 1.4 GB: installed once per package format and
    # path (the offline bundle brings its own).
    case "$t" in
    upgrade-* | offline-* | check-*) ;;
    *)
        key="$(kind "$dist"):$flow"
        case " $models_used " in
        *" $key "*) ;;
        *)
            if [ -n "$MODELS" ] && [ "${t#binary-}" = "$t" ]; then
                set -- "$@" -v "$MODELS:/models:ro"
                models_used="$models_used $key"
            fi
            ;;
        esac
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
