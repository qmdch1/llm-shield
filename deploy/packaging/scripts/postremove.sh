#!/bin/sh
# llm-shield post-remove (rpm %postun, deb postrm).
#
# The configuration, the secrets, the audit history (/etc/shield,
# /var/lib/shield) and the `shield` user are never deleted, on removal or
# purge: the history may have to be kept, and a removed user's id could be
# reused by an account that would then own those files.
#
# Arguments: rpm 0 = removal, 1 = upgrade; deb "remove", "purge", "upgrade", ...
set -eu

if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi

case "${1:-}" in
    0 | remove | purge)
        cat <<'MSG'
llm-shield: removed. /etc/shield (configuration, secrets), /var/lib/shield
(audit history, models) and the `shield` user are kept. Delete them yourself
only when the history is no longer needed.
MSG
        ;;
esac
