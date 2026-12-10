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

if [ "$upgrade" = 1 ]; then
    cat <<'MSG'
llm-shield: upgraded. A running service was NOT restarted and still runs the
previous binary. Restart it in your maintenance window:
    shield --check                  # read every "error:" line first
    systemctl restart shield
    SHIELD_API_KEY=$(cat /etc/shield/secrets/client-api-key) \
        shield doctor --self-test    # without API keys: just the second line
MSG
fi

if [ ! -e /etc/shield/shield.yaml ]; then
    cat <<'MSG'
llm-shield: installed. The service is neither enabled nor started. Next steps (as root):
  1. shield init --upstream http://127.0.0.1:11434     # your LLM server; or --detect
     (do not add --systemd: the package already installed the unit)
  2. shield models fetch --from /path/to/models --dir /var/lib/shield/models
     (media inspection models; without --from they are downloaded)
  3. chown -R shield:shield /etc/shield /var/lib/shield
  4. systemctl enable --now shield
  5. SHIELD_API_KEY=$(cat /etc/shield/secrets/client-api-key) \
         shield doctor --self-test
Documentation: /usr/share/doc/llm-shield/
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
