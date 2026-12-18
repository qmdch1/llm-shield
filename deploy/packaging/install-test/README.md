# Install tests in containers

These scripts install the rpm, the deb, the offline bundle and the bare binary in containers of the distributions LLM Shield is delivered on, and check each step. Every installation is tested on two paths: the install guide step by step ([docs/ko/install.md](../../../docs/ko/install.md) chapter 5 and 9), and `shield setup`, the one command the packages and installers name at the end. They are what the statement "installed on Rocky Linux, Ubuntu and Debian" in the guides rests on, and they are meant to be run again before every release.

They need a container engine that runs privileged containers with systemd as PID 1 (Docker, Podman, or a compatible engine) and packages built for the machine's own architecture.

## Running them

```sh
# 1. A Linux binary and the packages (see deploy/packaging/README.md)
sh scripts/build-packages.sh --binary PATH/shield --version X.Y.Z --arch amd64 --out out/pkg --sign-key KEY.asc
sh scripts/make-offline-bundle.sh --binary PATH/shield --models MODELS --version X.Y.Z \
    --target x86_64-unknown-linux-musl --out out/bundle --packages out/pkg --sign KEYID

# 2. The tests
sh deploy/packaging/install-test/run.sh --packages out/pkg --bundle out/bundle \
    --previous previous/pkg --models MODELS --binary PATH/shield
```

`run.sh --help` lists the options. Each target writes a log (`install-test-logs/<target>.log` by default); a failed check ends that target with `install-test: FAILED: <what>` and `run.sh` exits with status 1. Unsigned packages are tested without the signature steps.

`run.sh` picks the path from the target's name: `setup-...` (and `upgrade-setup-...`) runs the `shield setup` path, the other names the guide step by step.

| Target | What runs |
|---|---|
| `rocky9`, `rocky10`, `ubuntu2204`, `ubuntu2404`, `debian12` | `in-container.sh rpm` or `deb` (step by step) with systemd as PID 1 |
| `setup-rocky9`, `setup-rocky10`, `setup-ubuntu2204`, `setup-ubuntu2404`, `setup-debian12` | `in-container.sh rpm setup` or `deb setup`: the package, then `shield setup` |
| `rocky8` | Step by step; where the engine cannot boot RHEL 8's systemd 239, the service is started by hand as the service account and the output says so (the `shield setup` path needs systemd) |
| `offline-rocky9`, `setup-offline-rocky9` | `in-container.sh offline [setup]` in a container without a network (`--bundle`); the setup path installs the models into a directory of its own (`--models-dir`, named by the unit) |
| `setup-binary-ubuntu2404`, `setup-binary-rocky9` | `in-container.sh binary setup`: `install.sh` from release assets `run.sh` makes of `--binary` (a glibc archive whose binary does not run, then the static one), then `shield setup` on a host with no account and no unit |
| `upgrade-rocky9`, `upgrade-ubuntu2404` | `upgrade.sh`: the previous build, then the new one: stop, back up, install, check, start (`--previous`; the previous build must know `shield init --profile enterprise`, 0.2.0 or later) |
| `upgrade-setup-rocky9`, `upgrade-setup-ubuntu2404` | `upgrade.sh rpm|deb setup`: the new package over the running service (which keeps running), then `shield setup --restart` |
| `check-rocky9`, `check-ubuntu2404` | `config-check.sh rpm|deb`: the configuration check of an upgrade from the previous build (`--previous`) with the package |
| `check-offline-rocky9` | `config-check.sh offline`: the same with the offline installer (`--bundle`, `--previous-bundle`) |
| `check-binary-ubuntu2404` | `config-check.sh binary`: the same with `install.sh` (`--binary`, `--previous-bundle`) |

## What is checked

`in-container.sh` (install guide 5.1 to 5.14, 9.1, 9.3):

- the package signature (`rpm -K` with the imported key; the deb's `_gpgorigin` with gpg), the bundle's checksums and signature, the installer's dry run;
- the installed files, the account `shield`, `/etc/shield` and `/var/lib/shield` (`shield:shield`, 0700), the unit (`ExecStart`, `User=shield`), `rpm -V` / `dpkg --verify`;
- the models copied from a directory and verified (`--models`);
- `shield init --profile enterprise` with a TLS certificate (files 0600, no secret printed), `shield --check` as the service account;
- `systemctl enable --now shield`: active, no restart, running as `shield`, no error in its log;
- `shield doctor --self-test` (no `FAIL`, no remark on the documented ownership), `/healthz` over TLS;
- a benign request (200), a prompt injection (403), a resident registration number (403, request DLP), a request without a key (401);
- the events and access records of those requests, `/admin/status` (history durable and intact, only the expected degraded component), `/admin/audit/verify` (all chains, the access records included);
- `shield doctor --compliance` (no `FAIL`, `DATA-04` passes);
- `shield reload`, `systemctl reload`, `systemctl restart`;
- installing again over the installation (configuration byte-identical, history kept, self-test);
- removal (binary and unit gone; configuration, history and account kept).

The `shield setup` path (`setup-flow.sh`) instead of the init, models, ownership, check and start steps: `shield setup --profile enterprise --upstream ... --tls-cert ... --tls-key ... [--models DIR] --json` (one valid JSON document with `ok: true`, no secret in any output, the compliance self-check without `FAIL`, `Type=notify` active with its status line, `NRestarts=0`, every file `shield:shield` with 0600 / 0700), then: a rerun without flags (configuration byte-identical, not restarted), `--restart`, `--no-start`, a port held by another program (preflight fails, nothing started), a TLS key outside `/etc/shield` that the account cannot read (the ownership step fails with its fix), a configuration Shield refuses (the check step fails, nothing started; started by systemd it exits 78, stays failed, is not restarted and `systemctl status` shows why), a start that fails (the service step shows systemd's state and the log), a deleted account (created again), and on the offline target the unit's `Environment=SHIELD_MODELS_DIR=`. The binary-only target also checks that `install.sh` falls back to the static build and names `shield setup`.

On both paths, with systemd: `systemctl restart` returns when Shield serves (`/healthz` answers at once), `systemctl reload` keeps the unit active with the reload on its status line, and with `WatchdogSec=` in a drop-in a process stopped with `kill -STOP` is restarted by the watchdog.

`upgrade.sh` (install guide 9.1) adds: nothing lost by the upgrade and every chain verifying after it; an access record changed in the database file is detected (`history.integrity` turns bad) and its repair accepted; an access record inserted without chain columns is detected; an API key limited to other networks gets the same answer as a wrong key and an event with its id; `shield signout` and the previous access in `whoami`.

`config-check.sh` (install guide 9.1, the check of the configuration when a new binary is put in place): the previous build runs as a service set up with `shield setup`; then three upgrades with the target's install path. A configuration both builds accept: no warning, the service keeps running, and `shield --check --service` run by hand creates or changes no file under `/etc/shield` and `/var/lib/shield`. One the previous build accepts and the new one refuses (two `auth.keys` with the same secret): the rpm and the deb print the warning with the `error:` line and install, the service keeps running the previous binary, `shield setup --restart` refuses to restart it and restarts it once the configuration is corrected; the offline installer and `install.sh` stop with the installed binary and unit byte-identical and no staged file left, and install with `--skip-config-check`. One that takes `${TEAM_KEY}` from an `EnvironmentFile=` in a drop-in: the installer's check and `shield setup --restart` pass, and the value appears in no output, no process listing taken meanwhile and not in the journal.

`mock_llm.py` is a minimal OpenAI-compatible server that stands in for the model server.

## What is not covered

- The kernel of a real host: SELinux, firewalld, the nftables kernel drop (`auto_block.kernel_drop`), a reboot. A container shares the engine's kernel (or runs on a user-space one). `in-container.sh` itself also runs on a machine with real systemd: put this directory at `/t` and the packages at `/pkg` (and the models at `/models`), then `sh /t/in-container.sh rpm|deb [setup]` as root. That is how x86_64 Rocky Linux 9 and Ubuntu 24.04 and Rocky Linux 8 (arm64 and x86_64) with systemd 239 were covered on OrbStack machines, together with checks by hand of firewalld, the kernel drop and a restart of the machine ([docs/INSTALL.md, section 8](../../../docs/INSTALL.md#8-enterprise-deployment)). SELinux was not: those machines have no SELinux.
- Another architecture than the machine's own, unless the engine emulates it.
- The unit's hardening and `Type=notify` under RHEL 8's systemd 239 where the engine cannot boot it (covered on such a machine, see above).
- A real model server, and the acceptance test of a delivery ([docs/ko/acceptance-test.md](../../../docs/ko/acceptance-test.md)).
