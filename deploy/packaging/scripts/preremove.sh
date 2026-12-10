#!/bin/sh
# llm-shield pre-remove (rpm %preun, deb prerm): stop and disable the service
# when the package is removed, and leave it alone on an upgrade.
#
# Arguments: rpm passes the number of instances that remain (0 = removal,
# 1 = upgrade); deb passes "remove", "upgrade", "deconfigure" or
# "failed-upgrade".
set -eu

case "${1:-}" in
    0 | remove) ;;
    *) exit 0 ;;
esac

if command -v systemctl >/dev/null 2>&1; then
    if [ -d /run/systemd/system ]; then
        systemctl stop shield.service || echo "llm-shield: could not stop shield.service" >&2
    fi
    systemctl disable shield.service >/dev/null 2>&1 || true
fi
