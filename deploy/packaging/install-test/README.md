# Install tests in containers

These scripts install the rpm, the deb and the offline bundle in containers of the distributions LLM Shield is delivered on, following the install guide step by step ([docs/ko/install.md](../../../docs/ko/install.md) chapter 5 and 9), and check each step. They are what the statement "installed on Rocky Linux, Ubuntu and Debian" in the guides rests on, and they are meant to be run again before every release.

They need a container engine that runs privileged containers with systemd as PID 1 (Docker, Podman, or a compatible engine) and packages built for the machine's own architecture.

## Running them

```sh
# 1. A Linux binary and the packages (see deploy/packaging/README.md)
sh scripts/build-packages.sh --binary PATH/shield --version X.Y.Z --arch amd64 --out out/pkg --sign-key KEY.asc
sh scripts/make-offline-bundle.sh --binary PATH/shield --models MODELS --version X.Y.Z \
    --target x86_64-unknown-linux-musl --out out/bundle --packages out/pkg --sign KEYID

# 2. The tests
sh deploy/packaging/install-test/run.sh --packages out/pkg --bundle out/bundle \
    --previous previous/pkg --models MODELS
```

`run.sh --help` lists the options. Each target writes a log (`install-test-logs/<target>.log` by default); a failed check ends that target with `install-test: FAILED: <what>` and `run.sh` exits with status 1. Unsigned packages are tested without the signature steps.

| Target | What runs |
|---|---|
| `rocky9`, `rocky10`, `ubuntu2204`, `ubuntu2404`, `debian12` | `in-container.sh rpm` or `deb` with systemd as PID 1 |
| `rocky8` | The same; where the engine cannot boot RHEL 8's systemd 239, the service is started by hand as the service account and the output says so |
| `offline-rocky9` | `in-container.sh offline` in a container without a network (`--bundle`) |
| `upgrade-rocky9`, `upgrade-ubuntu2404` | `upgrade.sh`: the previous build, then the new one (`--previous`; the previous build must know `shield init --profile enterprise`, 0.2.0 or later) |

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

`upgrade.sh` (install guide 9.1) adds: nothing lost by the upgrade and every chain verifying after it; an access record changed in the database file is detected (`history.integrity` turns bad) and its repair accepted; an access record inserted without chain columns is detected; an API key limited to other networks gets the same answer as a wrong key and an event with its id; `shield signout` and the previous access in `whoami`.

`mock_llm.py` is a minimal OpenAI-compatible server that stands in for the model server.

## What is not covered

- The kernel of a real host: SELinux, firewalld, the nftables kernel drop (`auto_block.kernel_drop`), a reboot. A container shares the engine's kernel (or runs on a user-space one).
- Another architecture than the machine's own, unless the engine emulates it.
- The unit's hardening under RHEL 8's systemd 239 where the engine cannot boot it.
- A real model server, and the acceptance test of a delivery ([docs/ko/acceptance-test.md](../../../docs/ko/acceptance-test.md)).
