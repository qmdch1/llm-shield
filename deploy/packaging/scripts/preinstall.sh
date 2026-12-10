#!/bin/sh
# llm-shield pre-install (rpm %pre, deb preinst): create the unprivileged
# system group and user the service runs as. Runs on install and upgrade;
# does nothing when they exist.
set -eu

if ! getent group shield >/dev/null 2>&1; then
    groupadd --system shield
fi
if ! getent passwd shield >/dev/null 2>&1; then
    nologin=/usr/sbin/nologin
    [ -x "$nologin" ] || nologin=/sbin/nologin
    useradd --system --gid shield --no-create-home --home-dir /nonexistent \
        --shell "$nologin" shield
fi
