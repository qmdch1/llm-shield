#!/bin/sh
# llm-shield post-install (rpm %post, deb postinst). It does not create a
# configuration or secrets, and does not enable, start or restart the service.
# When a configuration exists (an upgrade, or a package installed over an
# earlier manual install), the new binary checks it the way the service will
# start (`shield --check --service`: as the unit's account, with the unit's
# environment) and the verdict is shown. The check reads and writes nothing,
# is stopped after 300 s, and never makes the installation fail.
#
# Arguments: rpm passes the number of installed instances (1 = install,
# 2 or more = upgrade); deb passes "configure" and, on an upgrade or a
# re-install, the previously configured version.
set -eu

upgrade=0
case "${1:-}" in
    configure) [ -z "${2:-}" ] || upgrade=1 ;;
    abort-upgrade | abort-remove | abort-deconfigure) exit 0 ;;
    '' | *[!0-9]*) ;;
    *) [ "$1" -lt 2 ] || upgrade=1 ;;
esac

# A directory that already existed (an earlier manual install) keeps its old
# owner with dpkg. Only the two directories themselves are changed, never
# their contents.
for dir in /etc/shield /var/lib/shield; do
    if [ -d "$dir" ] && [ ! -L "$dir" ]; then
        chown shield:shield "$dir"
        chmod 0700 "$dir"
    fi
done

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi

# check_config: sets CHECK (ok, refused or unchecked) and CHECK_OUT (what the
# check printed: no secret value, only names, paths and reasons).
CHECK=none
CHECK_OUT=""
check_config() {
    if command -v timeout >/dev/null 2>&1; then
        CHECK_OUT=$(timeout -k 10 300 /usr/bin/shield --check --service 2>&1 </dev/null) && rc=0 || rc=$?
    else
        CHECK_OUT=$(/usr/bin/shield --check --service 2>&1 </dev/null) && rc=0 || rc=$?
    fi
    case "$rc" in
        0) CHECK=ok ;;
        1) CHECK=refused ;;
        124 | 137) CHECK=unchecked
            CHECK_OUT="service check: NOT checked: it did not finish within 300 s" ;;
        *) CHECK=unchecked ;;
    esac
}
# shown LINES...: the lines of the check's output that start with one of
# the prefixes, indented (at most 30).
shown() {
    printf '%s\n' "$CHECK_OUT" | while IFS= read -r line; do
        for p in "$@"; do
            case "$line" in "$p"*) printf '    %s\n' "$line"; break ;; esac
        done
    done | head -n 30
}
[ ! -e /etc/shield/shield.yaml ] || check_config

if [ "$CHECK" = refused ]; then
    cat <<'MSG'
llm-shield: ======================================================================
llm-shield: WARNING: this version REFUSES the existing configuration.
llm-shield: The new binary checked /etc/shield/shield.yaml the way the service
llm-shield: starts it (shield --check --service) and would not start:
MSG
    shown 'error:'
    cat <<'MSG'
llm-shield: The package is installed and nothing was changed or restarted: a
llm-shield: running service keeps running the previous binary, but it will NOT
llm-shield: start again after a restart or a reboot until the configuration is
llm-shield: corrected. Correct it now (what changed: /usr/share/doc/llm-shield/
llm-shield: docs/INSTALL.md, section 6), then, as root:
    shield --check --service     # until it ends with "configuration OK" (exit status 0)
    shield setup --restart       # in your maintenance window: checks again, then restarts
llm-shield: ======================================================================
MSG
elif [ "$CHECK" = unchecked ]; then
    echo "llm-shield: NOTE: the existing configuration could not be checked with the new binary:"
    shown 'service check: NOT checked' 'error:'
    cat <<'MSG'
llm-shield: Check it before the service restarts (a restart or a reboot), as root:
    shield --check --service
MSG
fi

if [ "$CHECK" = refused ]; then
    :
elif [ ! -e /etc/shield/shield.yaml ]; then
    [ "$upgrade" = 0 ] || echo "llm-shield: upgraded (no configuration yet)."
    cat <<'MSG'
llm-shield: installed. Nothing is configured, enabled or started yet. To
configure, start and verify the service in one command, as root:
    shield setup --upstream http://127.0.0.1:11434     # your model server, or --detect
For a security review add --profile enterprise --tls-cert FILE --tls-key FILE;
on an air-gapped host --models DIR installs the media inspection models.
Step by step instead: /usr/share/doc/llm-shield/docs/INSTALL.md, section 8
(Korean: docs/ko/install.md, chapter 5; online:
https://github.com/qmdch1/llm-shield/blob/main/docs/INSTALL.md#8-enterprise-deployment).
MSG
elif [ "$upgrade" = 1 ]; then
    cat <<'MSG'
llm-shield: upgraded. A running service was NOT restarted and still runs the
previous binary. In your maintenance window, as root:
    shield setup --restart
It checks the configuration with the new binary as the service account, then
restarts the service and verifies it; if a check fails nothing is restarted.
Step by step instead: /usr/share/doc/llm-shield/docs/INSTALL.md, section 6
(https://github.com/qmdch1/llm-shield/blob/main/docs/INSTALL.md#6-upgrading).
MSG
else
    cat <<'MSG'
llm-shield: installed; the configuration /etc/shield/shield.yaml was kept.
To check it, start the service (if it is not running) and verify it, as root:
    shield setup
MSG
fi

if [ -e /etc/systemd/system/shield.service ]; then
    cat <<'MSG'
llm-shield: WARNING: /etc/systemd/system/shield.service exists and overrides the
packaged unit (/usr/lib/systemd/system/shield.service). It is probably left over
from a manual install or `shield init --systemd`. Check which binary it starts;
to use the packaged unit, remove it and run `systemctl daemon-reload`.
MSG
fi
# A copy that install.sh or a manual install left in /usr/local/bin comes
# before /usr/bin in root's PATH: `shield setup` would run that copy (0.1.0
# has no `setup`). Not run here: only its path is named.
if [ -e /usr/local/bin/shield ] && [ ! -L /usr/local/bin/shield ]; then
    cat <<'MSG'
llm-shield: WARNING: /usr/local/bin/shield is another copy of Shield, left over
from install.sh or a manual install. It comes before /usr/bin/shield in root's
PATH, so `shield ...` runs that copy and not this package. Remove it
(rm /usr/local/bin/shield; then `hash -r` in an open shell), or call
/usr/bin/shield by its full path.
MSG
fi
