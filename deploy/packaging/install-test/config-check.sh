#!/bin/sh
# The configuration check of an upgrade, inside a container with systemd:
# the previous build runs as a service, then the build under test is put in
# place with one install path, and the new binary checks the existing
# configuration the way the service starts (`shield --check --service`).
# Started by run.sh; see README.md next to it.
#
#   sh config-check.sh rpm|deb|offline|binary
#
# Three upgrades from the previous build, each with the service running:
#
# The previous build is configured as the install guide says (shield init,
# chown, systemctl enable --now), then:
#
# 1. a configuration both builds accept: no warning, the usual message; the
#    check run by hand writes nothing under /etc/shield and /var/lib/shield;
# 2. one the previous build accepts and this one refuses (two auth.keys
#    with the same secret): rpm / deb print the warning with the error and
#    install, the service keeps running the previous binary and `shield
#    setup --restart` refuses to restart it until the configuration is
#    corrected; the offline installer and install.sh stop with the binary
#    byte-identical, and install with --skip-config-check;
# 3. one that takes ${TEAM_KEY} from an EnvironmentFile= in a drop-in: the
#    check passes in the installer and in `shield setup --restart`, and the
#    value is in no output and in no process listing taken meanwhile.
#
# Mounted by run.sh:
#   /t           this directory
#   /old, /new   rpm, deb: packages of the previous build and of this one
#   /oldbundle   offline, binary: the previous build's offline bundle (the
#                make-offline-bundle.sh output, a tarball or its directory)
#   /bundle      offline: this build's offline bundle
#   /rel, /install.sh  binary: this build's release assets for install.sh
set -eu

MODE=${1:-}
case "$MODE" in
rpm | deb | offline | binary) ;;
*)
    echo "usage: config-check.sh rpm|deb|offline|binary" >&2
    exit 2
    ;;
esac
T=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
WORK=/root/install-test
CONFIG=/etc/shield/shield.yaml
SECRET=sk-team-7f3a9c2e5b1d4f8a6c0e2b4d6f8a0c2e
# What the installers print when the check refuses or cannot be made.
CHECK_WORDS='REFUSES|could not be checked|NOT checked|WARNING: this version'
mkdir -p "$WORK"

step() { printf '\n### %s\n' "$*"; }
fail() {
    printf 'install-test: FAILED: %s\n' "$*" >&2
    exit 1
}
have() { command -v "$1" >/dev/null 2>&1; }
show() { sed 's/^/    | /' "$1" | cut -c1-220; }

case "$(systemctl is-system-running 2>/dev/null || true)" in
running | degraded | starting) ;;
*) fail "the configuration check test needs systemd as PID 1 in the container" ;;
esac

case "$MODE" in
rpm | deb) BIN=/usr/bin/shield ;;
*) BIN=/usr/local/bin/shield ;;
esac
UNITFILE=/etc/systemd/system/shield.service
[ "$MODE" != rpm ] && [ "$MODE" != deb ] || UNITFILE=/usr/lib/systemd/system/shield.service

# unpack DIR DEST: a bundle (tarball or directory) unpacked into DEST as
# root, the way an operator unpacks it; prints the bundle directory.
unpack() {
    mkdir -p "$2"
    if [ -n "$(find "$1" -maxdepth 1 -name 'shield-offline-*.tar.gz' -print -quit)" ]; then
        tar -xzf "$1"/shield-offline-*.tar.gz -C "$2"
    else
        cp -R "$1"/shield-offline-* "$2"/
        chown -R root:root "$2"
        chmod -R go-w "$2"
    fi
    find "$2" -maxdepth 1 -name 'shield-offline-*' -type d -print -quit
}

install_old() {
    case "$MODE" in
    rpm)
        rpm --import /old/RPM-GPG-KEY-llm-shield 2>/dev/null || true
        rpm -Uvh --force /old/llm-shield-*.rpm >/dev/null 2>&1 || fail "rpm -Uvh /old"
        ;;
    deb) dpkg -i /old/llm-shield_*.deb >/dev/null 2>&1 || fail "dpkg -i /old" ;;
    offline) (cd "$OLDB" && sh install-offline.sh >/dev/null 2>&1) || fail "the previous install-offline.sh" ;;
    binary) install -m 0755 "$OLDB/shield" "$BIN" ;;
    esac
}

# install_new [ARGS...]: the build under test with this mode's installer;
# its output in $WORK/new.txt, its exit status in $NEW_RC.
install_new() {
    NEW_RC=0
    case "$MODE" in
    rpm) rpm -Uvh --force /new/llm-shield-*.rpm >"$WORK/new.txt" 2>&1 || NEW_RC=$? ;;
    deb) dpkg -i /new/llm-shield_*.deb >"$WORK/new.txt" 2>&1 || NEW_RC=$? ;;
    offline) (cd "$NEWB" && sh install-offline.sh "$@") >"$WORK/new.txt" 2>&1 || NEW_RC=$? ;;
    binary)
        SHIELD_DOWNLOAD_BASE=file:///rel SHIELD_ALLOW_INSECURE_BASE=1 sh /install.sh --version v0.0.0 "$@" \
            >"$WORK/new.txt" 2>&1 || NEW_RC=$?
        ;;
    esac
    grep -v 'installed model' "$WORK/new.txt" | show /dev/stdin
}

pid() { systemctl show shield -p MainPID --value; }
active() { systemctl is-active --quiet shield; }
running_as_before() { # running_as_before PID WHY: still the same process, active
    if [ "$1" != "$(pid)" ] || ! active; then fail "$2"; fi
}
restarted_since() { # restarted_since PID WHY: another process, active
    if [ "$1" = "$(pid)" ] || ! active; then fail "$2"; fi
}
sum() { sha256sum "$1" | cut -d' ' -f1; }
restart_old() { # back to the previous build, running with the current configuration
    install_old
    systemctl daemon-reload
    systemctl restart shield
    sleep 3
    active || fail "the previous build does not run with this configuration"
}
# snapshot: every file under /etc/shield and /var/lib/shield with its
# size, times, mode and owner.
snapshot() {
    find /etc/shield /var/lib/shield -printf '%p %s %T@ %C@ %m %u:%g\n' | sort
}

step "OS"
# shellcheck disable=SC1091
. /etc/os-release
echo "$PRETTY_NAME, $(uname -m), $(systemctl --version | head -1), mode $MODE"
if have dnf; then
    dnf -y -q install python3 procps-ng util-linux >/dev/null 2>&1 || true
else
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null 2>&1 || true
    apt-get install -y -qq python3 curl procps util-linux ca-certificates >/dev/null 2>&1 || true
fi
for tool in python3 ps runuser; do
    have "$tool" || fail "the test needs $tool in the image"
done
systemd-run --quiet --unit install-test-llm python3 "$T/mock_llm.py" 127.0.0.1 11434
sleep 1
case "$MODE" in
offline) OLDB=$(unpack /oldbundle /root/old) ;;
binary)
    # Only the previous binary.
    OLDB=/root/old
    mkdir -p "$OLDB"
    if [ -n "$(find /oldbundle -maxdepth 1 -name 'shield-offline-*.tar.gz' -print -quit)" ]; then
        tar -xzf /oldbundle/shield-offline-*.tar.gz -C "$OLDB" --wildcards '*/shield' --strip-components 1
    else
        cp /oldbundle/shield-offline-*/shield "$OLDB/shield"
    fi
    ;;
esac
[ "$MODE" != offline ] || NEWB=$(unpack /bundle /root/new)
env | grep -q '^TEAM_KEY=' && fail "TEAM_KEY must not be set in the test's own environment"

step "previous build: install, configure by hand (install guide 5), running"
install_old
echo "previous: $($BIN --version)"
# The previous build may not know `shield setup`: the guide's steps.
if [ "$MODE" = binary ]; then
    useradd --system --no-create-home --shell /usr/sbin/nologin shield 2>/dev/null ||
        useradd --system --no-create-home --shell /sbin/nologin shield
    init_unit=--systemd
else
    init_unit=
fi
# A build before 2026-12-17 makes /etc/shield with the mode the umask leaves
# and then refuses a directory every user can write to; the `exec` of some
# container engines starts commands with umask 000.
# shellcheck disable=SC2086
(umask 022 && $BIN init $init_unit --upstream http://127.0.0.1:11434) >"$WORK/init-old.txt" 2>&1 || {
    show "$WORK/init-old.txt"
    fail "shield init of the previous build"
}
chown -R shield:shield /etc/shield /var/lib/shield
systemctl daemon-reload
systemctl enable --now shield >/dev/null 2>&1 || true
sleep 3
active || {
    journalctl -u shield --no-pager -o cat | tail -5
    fail "the previous build is not running"
}
cp -p "$CONFIG" "$WORK/good.yaml"
OLD_BIN=$(sum "$BIN")

# ---------------------------------------------------------------- 1. good
step "1. an upgrade with a configuration both builds accept: no warning"
p=$(pid)
before=$(sum "$CONFIG")
install_new
[ "$NEW_RC" = 0 ] || fail "the installer failed (exit status $NEW_RC)"
if grep -q -E "$CHECK_WORDS" "$WORK/new.txt"; then
    fail "a warning for a configuration both builds accept"
fi
case "$MODE" in
rpm | deb) grep -q 'shield setup --restart' "$WORK/new.txt" || fail "the package does not name shield setup --restart" ;;
*) grep -q 'passes the check' "$WORK/new.txt" || fail "the installer does not say that the check passed" ;;
esac
[ "$(sum "$BIN")" != "$OLD_BIN" ] || fail "the new binary was not installed"
running_as_before "$p" "the service was restarted or stopped"
[ "$before" = "$(sum "$CONFIG")" ] || fail "the configuration was changed"

step "1. shield --check --service reads, writes nothing"
systemctl stop shield
snapshot >"$WORK/before.txt"
rc=0
$BIN --check --service >"$WORK/check.txt" 2>&1 || rc=$?
show "$WORK/check.txt"
[ "$rc" = 0 ] || fail "shield --check --service: exit status $rc"
head -1 "$WORK/check.txt" | grep -q '^service check: as shield (User= of ' || fail "no line that says how the check ran"
tail -1 "$WORK/check.txt" | grep -q '^configuration OK' || fail "the check does not end with configuration OK"
snapshot >"$WORK/after.txt"
if [ "$(cat "$WORK/before.txt")" != "$(cat "$WORK/after.txt")" ]; then
    grep -vxF -f "$WORK/before.txt" "$WORK/after.txt" || true
    fail "the check created or changed files under /etc/shield or /var/lib/shield"
fi
echo "no file created or changed under /etc/shield and /var/lib/shield ($(wc -l <"$WORK/before.txt") entries)"
restart_old

# ------------------------------------------------------------- 2. refused
step "2. a configuration the previous build accepts and this one refuses"
sha=$(sed -n 's/^ *sha256: "\([0-9a-f]*\)".*/\1/p' "$CONFIG" | head -n 1)
[ -n "$sha" ] || fail "no auth key in the configuration"
awk -v s="$sha" '{ print } /^  keys:$/ { print "    - id: copy"; print "      sha256: \"" s "\"" }' \
    "$WORK/good.yaml" >"$WORK/dup.yaml"
cat "$WORK/dup.yaml" >"$CONFIG"
restart_old
echo "the previous build runs with two auth.keys of the same secret"
p=$(pid)
before_bin=$(sum "$BIN")
before_unit=$(sum "$UNITFILE")
install_new
case "$MODE" in
rpm | deb)
    [ "$NEW_RC" = 0 ] || fail "the package installation failed because of the configuration"
    grep -q 'WARNING: this version REFUSES the existing configuration' "$WORK/new.txt" || fail "no warning"
    grep -q '^    error: .*same secret' "$WORK/new.txt" || fail "the warning does not show the error"
    grep -q 'will NOT' "$WORK/new.txt" || fail "the warning does not say that it will not start again"
    [ "$before_bin" != "$(sum "$BIN")" ] || fail "the package did not install the new binary"
    running_as_before "$p" "the running service was restarted or stopped"
    echo "installed; the service still runs the previous binary (PID $p)"
    rc=0
    $BIN setup --restart >"$WORK/restart.txt" 2>&1 || rc=$?
    grep -E '^\[(ok|skip|FAIL)\] |^    error:' "$WORK/restart.txt" | cut -c1-200
    [ "$rc" = 1 ] || fail "shield setup --restart did not refuse (exit status $rc)"
    # The configuration step loads it first (as the check does) and stops.
    grep -q -E '^\[FAIL\] (config|check): ' "$WORK/restart.txt" || fail "neither the config nor the check step failed"
    grep -q 'same secret' "$WORK/restart.txt" || fail "shield setup --restart does not say why"
    running_as_before "$p" "shield setup --restart restarted the service"
    ;;
*)
    [ "$NEW_RC" = 1 ] || fail "the installer did not stop (exit status $NEW_RC)"
    grep -q '^    error: .*same secret' "$WORK/new.txt" || fail "the installer does not show the error"
    grep -q -- '--skip-config-check' "$WORK/new.txt" || fail "the installer does not name --skip-config-check"
    [ "$before_bin" = "$(sum "$BIN")" ] || fail "the installed binary was changed"
    [ "$before_unit" = "$(sum "$UNITFILE")" ] || fail "the unit was changed"
    [ -z "$(find "$(dirname "$BIN")" -name '.shield*' -print -quit)" ] || fail "a staged binary was left behind"
    running_as_before "$p" "the running service was restarted or stopped"
    echo "stopped; $BIN is byte-identical, the service still runs (PID $p)"
    step "2. --skip-config-check installs anyway"
    install_new --skip-config-check
    [ "$NEW_RC" = 0 ] || fail "--skip-config-check: exit status $NEW_RC"
    grep -q 'NOT checked' "$WORK/new.txt" || fail "--skip-config-check does not say that nothing was checked"
    [ "$before_bin" != "$(sum "$BIN")" ] || fail "--skip-config-check did not install the new binary"
    running_as_before "$p" "the running service was restarted or stopped"
    rc=0
    $BIN --check --service >"$WORK/check.txt" 2>&1 || rc=$?
    show "$WORK/check.txt"
    [ "$rc" = 1 ] || fail "shield --check --service does not refuse (exit status $rc)"
    ;;
esac
step "2. corrected: shield setup --restart restarts it"
cat "$WORK/good.yaml" >"$CONFIG"
$BIN setup --restart >"$WORK/restart.txt" 2>&1 || {
    show "$WORK/restart.txt"
    fail "shield setup --restart after the correction"
}
grep -q 'restarted shield.service (--restart)' "$WORK/restart.txt" || fail "not restarted"
restarted_since "$p" "the service was not restarted"
echo "restarted with the new binary (PID $(pid))"
restart_old

# ------------------------------------------------------------ 3. ${VAR}
step "3. a configuration with \${TEAM_KEY} from an EnvironmentFile= in a drop-in"
awk '{ print } /^  keys:$/ { print "    - id: team"; print "      key: \"${TEAM_KEY}\"" }' \
    "$WORK/good.yaml" >"$CONFIG"
(umask 077 && printf '# the service environment\nTEAM_KEY="%s"\n' "$SECRET" >/etc/shield/team.env)
chown shield:shield /etc/shield/team.env
mkdir -p /etc/systemd/system/shield.service.d
printf '[Service]\nEnvironmentFile=/etc/shield/team.env\nEnvironmentFile=-/etc/shield/absent.env\n' \
    >/etc/systemd/system/shield.service.d/team.conf
restart_old
echo "the previous build runs with it"
p=$(pid)
# Process listings while the installer and the checks run.
touch "$WORK/sampling"
(while [ -f "$WORK/sampling" ]; do ps -eo pid,user,args; done) >"$WORK/ps.txt" 2>&1 &
sampler=$!
install_new
[ "$NEW_RC" = 0 ] || fail "the installer failed (exit status $NEW_RC)"
if grep -q -E "$CHECK_WORDS" "$WORK/new.txt"; then
    fail "a warning for a configuration whose variables the unit gives"
fi
running_as_before "$p" "the service was restarted or stopped"
i=0
while [ "$i" -lt 5 ]; do
    $BIN --check --service >"$WORK/check.txt" 2>&1 || fail "shield --check --service refuses it"
    i=$((i + 1))
done
show "$WORK/check.txt"
head -1 "$WORK/check.txt" | grep -q '1 from /etc/shield/team.env, -/etc/shield/absent.env not present (optional)' ||
    fail "the check does not say where the variables come from"
$BIN setup --restart >"$WORK/restart.txt" 2>&1 || {
    show "$WORK/restart.txt"
    fail "shield setup --restart with the unit's environment"
}
rm -f "$WORK/sampling"
wait "$sampler" || true
grep -E '^\[(ok|skip|FAIL)\] (preflight|check|service)' "$WORK/restart.txt" | cut -c1-240
grep -q "^\[ok\] check: shield --check as shield with the unit's environment" "$WORK/restart.txt" ||
    fail "the check step did not use the unit's environment"
restarted_since "$p" "the service was not restarted"
seen=$(grep -c -- '--check --config' "$WORK/ps.txt" || true)
echo "process listings: $(grep -c 'PID USER' "$WORK/ps.txt") taken, $seen lines with a running check"
for f in "$WORK/new.txt" "$WORK/check.txt" "$WORK/restart.txt" "$WORK/ps.txt"; do
    if grep -q "$SECRET" "$f"; then fail "the value of TEAM_KEY appears in $f"; fi
done
if journalctl --no-pager -o cat | grep -q "$SECRET"; then fail "the value of TEAM_KEY appears in the journal"; fi
echo "the value of TEAM_KEY is in no output, no process listing and not in the journal"

printf '\n### PASSED config-check %s\n' "$MODE"
