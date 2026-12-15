#!/bin/sh
# llm-shield post-install (rpm %post, deb postinst). It does not create a
# configuration or secrets, and does not enable, start or restart the service.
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

if [ ! -e /etc/shield/shield.yaml ]; then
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
