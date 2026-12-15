# shellcheck shell=sh
# Sourced by in-container.sh: the `shield setup` path (the one command the
# packages, the offline installer and install.sh point to) and the checks
# of the service supervision on real systemd. Uses the helpers and
# variables of in-container.sh (step, fail, have, MODE, WORK, MODELS, ...).

# setup_json_ok FILE: one valid JSON document with "ok": true and no failed
# step.
setup_json_ok() {
    python3 - "$1" <<'PY' || fail "shield setup --json is not one document with ok: true"
import json, sys
v = json.load(open(sys.argv[1]))
assert v["ok"] is True, v
bad = [s for s in v["steps"] if s["status"] == "fail"]
assert not bad, bad
print("steps:", ", ".join("%s:%s" % (s["name"], s["status"]) for s in v["steps"]))
PY
}

# no_secret FILE...: no secret value of /etc/shield/secrets in FILE.
no_secret() {
    for s in /etc/shield/secrets/*; do
        [ -f "$s" ] || continue
        v=$(cat "$s")
        [ -n "$v" ] || continue
        for f in "$@"; do
            if grep -q -F -e "$v" "$f"; then fail "$f shows the content of $s"; fi
        done
    done
}

# owned_right: everything under the configuration and data directories
# belongs to shield, directories 0700, files 0600.
owned_right() {
    wrong=$(find /etc/shield /var/lib/shield \( ! -user shield -o ! -group shield \) -print | head -5)
    [ -z "$wrong" ] || fail "not shield:shield: $wrong"
    wrong=$(find /etc/shield /var/lib/shield -type d ! -perm 700 -print | head -5)
    [ -z "$wrong" ] || fail "directories not 0700: $wrong"
    wrong=$(find /etc/shield /var/lib/shield -type f ! -perm 600 -print | head -5)
    [ -z "$wrong" ] || fail "files not 0600: $wrong"
    echo "every file shield:shield, directories 0700, files 0600"
}

svc() { systemctl show shield -p "$1" --value; }

# setup_expect STATUS NAME DESCRIPTION ARG...: `shield setup ARG...` ends
# with STATUS and its last step line is NAME's.
setup_expect() {
    want=$1
    name=$2
    what=$3
    shift 3
    rc=0
    shield setup "$@" >"$WORK/s.out" 2>"$WORK/s.err" || rc=$?
    [ "$rc" = "$want" ] || {
        cat "$WORK/s.err" "$WORK/s.out"
        fail "$what: exit status $rc, expected $want"
    }
    last=$(grep -E '^\[(ok|skip|FAIL)\] ' "$WORK/s.err" | tail -1)
    case "$last" in
    "[FAIL] $name:"* | "[ok] $name:"* | "[skip] $name:"*) ;;
    *)
        cat "$WORK/s.err"
        fail "$what: the last step is not $name: $last"
        ;;
    esac
    echo "$what: exit $rc; $(printf '%s' "$last" | cut -c1-160)"
}

# setup_first: the whole installation in one command.
setup_first() {
    step "shield setup --profile enterprise (one command)"
    set -- --profile enterprise --upstream http://127.0.0.1:11434 \
        --tls-cert /etc/shield/tls/cert.pem --tls-key /etc/shield/tls/key.pem --json
    if [ "$COPY_MODELS" = 1 ] && [ "$MODE" != offline ]; then set -- "$@" --models "$MODELS"; fi
    shield setup "$@" >"$WORK/setup.json" 2>"$WORK/setup.txt" || {
        cat "$WORK/setup.txt" "$WORK/setup.json"
        fail "shield setup"
    }
    grep -E '^\[(ok|skip|FAIL)\] ' "$WORK/setup.txt" | cut -c1-150
    setup_json_ok "$WORK/setup.json"
    grep -q '^\[ok\] compliance: PASS ' "$WORK/setup.txt" || fail "the compliance self-check did not pass"
    no_secret "$WORK/setup.json" "$WORK/setup.txt"
    echo "no secret in the output"
    [ "$(svc Type)" = notify ] || fail "the unit is not Type=notify"
    [ "$(svc ActiveState)" = active ] || fail "not active"
    [ "$(svc NRestarts)" = 0 ] || fail "restarted"
    case "$(svc StatusText)" in
    "listening on 0.0.0.0:8443 (TLS), admin 127.0.0.1:9000; mode enforce"*) echo "status: $(svc StatusText)" ;;
    *) fail "unexpected status line: $(svc StatusText)" ;;
    esac
    owned_right
}

# setup_scenarios: what an operator meets after the first run.
setup_scenarios() {
    cfg_sum=$(sha256sum </etc/shield/shield.yaml)

    step "setup: a rerun needs no flags, keeps everything, restarts nothing"
    pid=$(svc MainPID)
    setup_expect 0 compliance "rerun (enterprise)" --profile enterprise
    grep -q '\[ok\] config: kept /etc/shield/shield.yaml unchanged' "$WORK/s.err" || fail "rerun: config"
    grep -q 'already running, so it was NOT restarted' "$WORK/s.err" || fail "rerun: service"
    setup_expect 0 self-test "rerun (no flags)"
    [ "$cfg_sum" = "$(sha256sum </etc/shield/shield.yaml)" ] || fail "the configuration changed"
    [ "$pid" = "$(svc MainPID)" ] || fail "the service was restarted"
    [ "$(svc NRestarts)" = 0 ] || fail "NRestarts is not 0"
    owned_right

    step "setup --restart: checks, then restarts and verifies"
    setup_expect 0 self-test "--restart" --restart
    [ "$pid" != "$(svc MainPID)" ] || fail "--restart did not restart"
    [ "$(svc NRestarts)" = 0 ] || fail "NRestarts is not 0 after --restart"

    step "setup --no-start: prepares and checks, starts nothing"
    systemctl stop shield
    setup_expect 0 ready "--no-start" --no-start
    if systemctl is-active --quiet shield; then fail "--no-start started the service"; fi
    setup_expect 0 self-test "then without it"

    step "setup: a port held by another program"
    systemctl stop shield
    systemd-run --quiet --unit install-test-porthog python3 -c \
        'import socket, time; s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 8443)); s.listen(); time.sleep(600)'
    sleep 1
    setup_expect 1 preflight "port 8443 taken"
    grep -q '0.0.0.0:8443 is in use by another program' "$WORK/s.err" || fail "port: no reason"
    grep -q "fix: find it with \`ss -ltnp" "$WORK/s.err" || fail "port: no fix"
    if systemctl is-active --quiet shield; then fail "started although the port is taken"; fi
    systemctl stop install-test-porthog
    setup_expect 0 self-test "port free again"

    step "setup: a TLS key the service account cannot read (outside /etc/shield)"
    cp -p /etc/shield/shield.yaml "$WORK/good.yaml"
    install -d -m 0700 /srv/tls
    install -m 0600 /etc/shield/tls/key.pem /srv/tls/key.pem
    sed -i 's|/etc/shield/tls/key.pem|/srv/tls/key.pem|' /etc/shield/shield.yaml
    setup_expect 1 ownership "unreadable key"
    grep -q 'tls.key: /srv/tls/key.pem is not readable by shield; fix: chgrp shield /srv/tls/key.pem' "$WORK/s.err" ||
        fail "unreadable key: no fix"
    cp -p "$WORK/good.yaml" /etc/shield/shield.yaml

    step "setup: a configuration Shield refuses (check fails, nothing is started)"
    systemctl stop shield
    sed -i 's|/etc/shield/tls/key.pem|/etc/shield/tls/missing.pem|' /etc/shield/shield.yaml
    setup_expect 1 check "missing key file"
    grep -q 'Shield would refuse to start' "$WORK/s.err" || fail "check: no reason"
    if systemctl is-active --quiet shield; then fail "started with a refused configuration"; fi
    echo "unit: the same configuration started by systemd exits 78 and is not restarted"
    if systemctl start shield 2>/dev/null; then fail "systemctl start succeeded with a refused configuration"; fi
    sleep 8
    [ "$(svc ActiveState)" = failed ] || fail "not failed: $(svc ActiveState)"
    [ "$(svc ExecMainStatus)" = 78 ] || fail "exit status $(svc ExecMainStatus), expected 78"
    [ "$(svc NRestarts)" = 0 ] || fail "restarted although the configuration is refused"
    case "$(svc StatusText)" in
    "refusing to start (exit status 78"*) echo "status: $(svc StatusText | cut -c1-120)" ;;
    *) fail "no reason on the status line: $(svc StatusText)" ;;
    esac
    systemctl status shield --no-pager 2>&1 | grep -q 'status=78' || fail "systemctl status does not show 78"
    cp -p "$WORK/good.yaml" /etc/shield/shield.yaml
    systemctl reset-failed shield
    setup_expect 0 self-test "fixed"

    step "setup: a start that fails (the step says why, with the log)"
    systemctl stop shield
    mkdir -p /etc/systemd/system/shield.service.d
    printf '[Service]\nExecStartPre=/bin/false\n' >/etc/systemd/system/shield.service.d/zz-fail.conf
    setup_expect 1 service "failing start"
    grep -q 'systemctl start shield failed' "$WORK/s.err" || fail "failing start: no reason"
    grep -q '^    systemd: ' "$WORK/s.err" || fail "failing start: no systemd state"
    grep -q 'journalctl -u shield' "$WORK/s.err" || fail "failing start: no fix"
    systemctl stop shield
    rm -f /etc/systemd/system/shield.service.d/zz-fail.conf
    systemctl daemon-reload
    systemctl reset-failed shield
    setup_expect 0 self-test "start works again"

    step "setup: a deleted service account is created again"
    systemctl stop shield
    userdel shield
    getent group shield >/dev/null && groupdel shield
    setup_expect 0 self-test "account deleted"
    grep -q '\[ok\] account: created the system' "$WORK/s.err" || fail "the account was not created"
    owned_right
    [ "$(ps -o user= -p "$(svc MainPID)" | tr -d ' ')" = shield ] || fail "does not run as shield"

    if [ "$MODE" = offline ]; then
        step "setup: the models directory of the offline unit (Environment=SHIELD_MODELS_DIR)"
        grep -q '^Environment=SHIELD_MODELS_DIR=/srv/shield/models$' /etc/systemd/system/shield.service ||
            fail "the offline unit has no SHIELD_MODELS_DIR"
        grep -q '\[ok\] models: 8 files .* present in /srv/shield/models' "$WORK/s.err" ||
            fail "setup did not use the unit's models directory"
        echo "models found in /srv/shield/models"
    fi
}

# supervision_checks: the unit on real systemd.
supervision_checks() {
    step "systemd: start returns when Shield serves; reload keeps it active"
    systemctl restart shield
    # No wait: Type=notify returns once every listener is bound.
    [ "$(curl -sS --cacert "$CA" "$API/healthz")" = ok ] || fail "not serving when systemctl returned"
    echo "serving as soon as systemctl restart returned"
    pid=$(svc MainPID)
    systemctl reload shield
    # systemd 253 and later wait for READY=1 in `systemctl reload`; older
    # ones return when ExecReload= ends and show "reloading" until then.
    i=0
    while [ "$(svc ActiveState)" != active ]; do
        i=$((i + 1))
        [ "$i" -lt 30 ] || fail "not active after reload: $(svc ActiveState)"
        sleep 1
    done
    [ "$pid" = "$(svc MainPID)" ] || fail "reload restarted it"
    case "$(svc StatusText)" in
    *"; last reload applied"*) echo "status after reload: $(svc StatusText | sed 's/.*; last/last/')" ;;
    *) fail "the status line does not show the reload: $(svc StatusText)" ;;
    esac

    step "the stop timeout: a grace the unit does not leave is reported"
    cp -p /etc/shield/shield.yaml "$WORK/grace.yaml"
    sed -i 's/^listen:$/listen:\n  shutdown_grace_s: 60/' /etc/shield/shield.yaml
    shield --check --config /etc/shield/shield.yaml >"$WORK/grace-check.txt" 2>&1 || true
    grep -q 'listen.shutdown_grace_s is 60 s, but .* stops Shield after TimeoutStopSec=45s' "$WORK/grace-check.txt" || {
        cat "$WORK/grace-check.txt"
        fail "shield --check does not warn about the stop timeout"
    }
    shield doctor --config /etc/shield/shield.yaml --json >"$WORK/grace-doctor.json" 2>&1 || true
    grep -q '"service.stop_timeout"' "$WORK/grace-doctor.json" || fail "shield doctor does not warn about the stop timeout"
    cp -p "$WORK/grace.yaml" /etc/shield/shield.yaml
    shield --check --config /etc/shield/shield.yaml 2>&1 | grep -q 'TimeoutStopSec' && fail "warned with the default grace"
    echo "shield --check and shield doctor warn with a 60 s grace, not with the default"

    step "systemd: the watchdog (WatchdogSec= in a drop-in) restarts a stopped process"
    mkdir -p /etc/systemd/system/shield.service.d
    printf '[Service]\nWatchdogSec=4s\nTimeoutAbortSec=5s\n' >/etc/systemd/system/shield.service.d/zz-watchdog.conf
    systemctl daemon-reload
    systemctl restart shield
    before=$(svc NRestarts)
    sleep 10
    [ "$(svc NRestarts)" = "$before" ] || fail "restarted by the watchdog while working"
    pid=$(svc MainPID)
    kill -STOP "$pid"
    i=0
    while [ "$(svc MainPID)" = "$pid" ] || [ "$(svc ActiveState)" != active ]; do
        i=$((i + 1))
        [ "$i" -lt 60 ] || fail "the watchdog did not restart the stopped process"
        sleep 1
    done
    [ "$(svc NRestarts)" -gt "$before" ] || fail "NRestarts did not grow"
    journalctl -u shield --no-pager | grep -q 'Watchdog timeout' || fail "no watchdog timeout in the log"
    echo "stopped process restarted by the watchdog after about ${i} s"
    rm -f /etc/systemd/system/shield.service.d/zz-watchdog.conf
    systemctl daemon-reload
    systemctl restart shield
    [ "$(curl -sS --cacert "$CA" "$API/healthz")" = ok ] || fail "/healthz after the watchdog test"
}
