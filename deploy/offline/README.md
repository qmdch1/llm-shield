# LLM Shield offline bundle

For servers without internet access: RHEL / Rocky Linux 8 and 9, Ubuntu LTS.

## Contents

| Path | What it is |
|---|---|
| `shield` | the binary (static build, runs on any distribution of its architecture) |
| `models/` | media inspection models (about 1 GB); with `--with-classifier-model`, also the prompt-injection classifier model (about 300 MB) |
| `packages/` | optional rpm / deb; for signed packages also their public key (`RPM-GPG-KEY-llm-shield`), `SHA256SUMS` and `SHA256SUMS.asc` |
| `PACKAGES.md` | package signing: how to verify the rpm / deb |
| `systemd/shield.service` | the service unit |
| `kernel-drop/` | `shield-block.nft` and its README: the nftables table of `auto_block.kernel_drop` (optional) |
| `config/shield.example.yaml` | configuration reference |
| `docs/` | documentation |
| `LICENSE`, `NOTICE`, `THIRD-PARTY-LICENSES.md` | licences and notices |
| `install-offline.sh` | installer (POSIX sh, no network access) |
| `SHA256SUMS` (`SHA256SUMS.asc`) | checksum of every file, and its GPG signature if signed |

The release page also has, next to the bundle, `shield-<target>.cdx.json`: the
SBOM (CycloneDX) of the `shield` binary of the bundle's architecture. It is not
inside the bundle; see "Provenance and SBOM" below.

## Build (on a connected machine)

```sh
shield models fetch --dir ./models           # once; about 1 GB
sh scripts/build-packages.sh --binary ./shield-linux --version X.Y.Z --arch amd64 --out dist/packages
sh scripts/make-offline-bundle.sh --binary ./shield-linux --models ./models \
    --version X.Y.Z --target x86_64-unknown-linux-musl --out dist \
    --packages dist/packages --sign YOUR_KEY_ID
```

`./shield-linux` is the binary of the release archive
`shield-x86_64-unknown-linux-musl.tar.gz` (verify it first:
`gh attestation verify <archive> --repo qmdch1/llm-shield`). `--packages` and
`--sign` are optional; packages need [nfpm](https://nfpm.goreleaser.com).
`--sign` signs the bundle's checksums; the rpm and deb themselves are signed by
`build-packages.sh --sign-key` (see `PACKAGES.md` in the bundle).
The result is `dist/shield-offline-X.Y.Z-<target>.tar.gz` and its `.sha256`.

**The classifier model** (`inbound.detectors.classifier`, about 300 MB) is not in
a default bundle. To include it, make a directory with it on a connected
machine (`shield models fetch --classifier --dir ./classifier`, or the files
`prompt-injection-guard-small.onnx` and `prompt-injection-guard-small.tokenizer.json`
from elsewhere) and add `--with-classifier-model ./classifier` to the command
above. The script compares the size and SHA-256 of each file with the values
Shield pins (`deploy/offline/classifier-model.pins`) and stops if they differ;
the files are put in the bundle's `models/`, and the installer (or `shield
models fetch --from models --classifier --dir /var/lib/shield/models` with a
package) installs them next to the media models, where the classifier reads
them. It is used only when you set `inbound.detectors.classifier.enabled: true`.
Keep about 3 GB free (about 3.3 GB with the classifier model). The build host should be able to run the binary:
otherwise the script says that the models were not verified there.

## Carry it across and verify

Carry the `.tar.gz` on your approved medium. Send the `.sha256` value (and, for
a signed bundle, the public key and its fingerprint) by a **separate** channel:
a checksum that travels with the files only detects damage. On the server:

```sh
sha256sum -c shield-offline-X.Y.Z-<target>.tar.gz.sha256
tar -xzf shield-offline-X.Y.Z-<target>.tar.gz     # not under /tmp if it is mounted noexec
cd shield-offline-X.Y.Z-<target>
gpg --import /path/to/supplier-key.asc            # signed bundles only
```

## Provenance and SBOM (optional, recommended)

A checksum or a GPG signature shows that the file is the one the supplier
meant to send. The GitHub release of the bundle adds a check of **where it was
built**: a build-provenance attestation (Sigstore, no key to manage) that the
file was made by the release workflow of `qmdch1/llm-shield` at the release
tag. It can be checked on the connected machine before the bundle is carried
over, or, with files fetched there, on the server without any network.

On the connected machine (the GitHub CLI `gh`; the commands were run with 2.106):

```sh
sha256sum -c --ignore-missing SHA256SUMS      # the file you downloaded: OK
gh attestation verify shield-offline-X.Y.Z-<target>.tar.gz --repo qmdch1/llm-shield \
    --signer-workflow qmdch1/llm-shield/.github/workflows/release.yml --source-ref refs/tags/vX.Y.Z
# for an air-gapped server, keep what the check used:
gh attestation download shield-offline-X.Y.Z-<target>.tar.gz --repo qmdch1/llm-shield
gh attestation trusted-root > trusted_root.jsonl
```

Carry `sha256:<digest>.jsonl` (the attestation bundle that `download` wrote) and
`trusted_root.jsonl` on the same medium as the bundle. On the server, with `gh`
installed (no login, no network):

```sh
gh attestation verify shield-offline-X.Y.Z-<target>.tar.gz --repo qmdch1/llm-shield \
    --bundle 'sha256:<digest>.jsonl' --custom-trusted-root trusted_root.jsonl \
    --signer-workflow qmdch1/llm-shield/.github/workflows/release.yml
```

The trust root is what the check rests on: it must come from a machine you
trust, and a new one should be fetched from time to time (Sigstore rotates its
keys; a stale one fails on newer attestations).

The SBOM (`shield-<target>.cdx.json` on the release page) lists the crates the
bundle's binary was compiled from. It is attested against the binary archive
`shield-<target>.tar.gz` (the static build that the bundle, the rpm and the deb
contain), with the predicate type `https://cyclonedx.org/bom`:

```sh
gh attestation verify shield-<target>.tar.gz --repo qmdch1/llm-shield \
    --predicate-type https://cyclonedx.org/bom \
    --signer-workflow qmdch1/llm-shield/.github/workflows/release.yml
```

Full description, including how to check that an SBOM belongs to the binary you
run: `PACKAGES.md` in this bundle (`deploy/packaging/README.md` in the
repository), section "Provenance and SBOM of a release".

## Install

As root, with one of the two methods (not both).

**Installer** (binary in `/usr/local/bin`):

```sh
sh install-offline.sh --dry-run
sh install-offline.sh                             # add --require-signature for a signed bundle
```

**Package** (binary in `/usr/bin`). Verify the package first. An unsigned one
installs but nothing shows who built it; `rpm -U` and `dpkg -i` do not require
a signature. For signed packages, compare the fingerprint of
`packages/RPM-GPG-KEY-llm-shield` with the one the supplier sent you by a
channel **other than this medium** (a key that travels with the packages proves
nothing by itself):

```sh
cd packages
gpg --show-keys --with-fingerprint RPM-GPG-KEY-llm-shield
# RHEL / Rocky: each file must show "digests signatures OK"
rpm --import RPM-GPG-KEY-llm-shield && rpm -K llm-shield-*.rpm
# Ubuntu: "Good signature" from that fingerprint, then every file OK
gpg --import RPM-GPG-KEY-llm-shield
gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum -c SHA256SUMS
cd ..
```

Other ways to check the deb signature itself: `PACKAGES.md`. Then install:

```sh
rpm -Uvh packages/llm-shield-*.x86_64.rpm         # RHEL / Rocky
dpkg -i packages/llm-shield_*_amd64.deb           # Ubuntu
shield models fetch --from models --dir /var/lib/shield/models   # copies and verifies; no network
```

Neither method creates a configuration or secrets, or enables or starts the
service. Then, as root (`/usr/local/bin/shield` after the installer; RHEL's
`sudo` does not search `/usr/local/bin`):

```sh
shield setup --upstream http://127.0.0.1:11434    # your LLM server, or --detect
# security review: add --profile enterprise --tls-cert FILE --tls-key FILE
# with a package: add --models models (this bundle's directory)
```

`shield setup` writes the configuration (an existing one is kept), gives
`/etc/shield` and `/var/lib/shield` to the account `shield`, checks the
configuration as that account, enables and starts the service and runs the
self-test, one line per step (`[ok]`, `[skip]`, `[FAIL]` with the fix); run it
again after a fix, without flags. Step by step instead:

```sh
shield init --upstream http://127.0.0.1:11434     # your LLM server; no --systemd
chown -R shield:shield /etc/shield /var/lib/shield
shield models verify --dir /var/lib/shield/models
systemctl enable --now shield
SHIELD_API_KEY=$(cat /etc/shield/secrets/client-api-key) shield doctor --self-test
```

Open the client port (8443) in the firewall and close the LLM server's own port
(see "Bypass Prevention" in `docs/INSTALL.md`). The older systemd of RHEL 8
(239) logs `Unknown lvalue` for four hardening settings of the unit
(`ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`, `ProtectProc`) and
starts it without them; see "RHEL 8" in `docs/INSTALL.md`, section 8.

## Upgrade

Unpack the new bundle, verify it as above, then:

```sh
systemctl stop shield                             # in your maintenance window: a consistent backup
tar -czf /root/shield-backup-$(date +%F).tar.gz -C / etc/shield var/lib/shield   # contains secrets
sh install-offline.sh                             # or: rpm -Uvh / dpkg -i the new package
shield setup --restart
```

Before it changes anything, the installer has the new binary check the
existing configuration the way the service will start (`shield --check
--service`: as the unit's account, with the unit's `Environment=` and
`EnvironmentFile=`; it reads and writes nothing). If the new version would
refuse it, the installer stops with the `error:` lines and nothing is changed:
correct the configuration and run it again, or install anyway with
`--skip-config-check` and correct it before the service restarts (until then it
would not start again). The rpm and the deb run the same check after they are
installed and print the verdict (a refused configuration as a warning; the
package is installed all the same).

Installing does not touch a running service: it keeps running the previous
binary. `shield setup --restart` checks the configuration with the new binary
as the service account and (re)starts the service only when that passes, then
runs the self-test; if a check fails, nothing is started: fix it and run it
again, or restore the backup and the previous version. With a package, add `--models models` to install changed model
files.

Unpack the bundle as root (into a directory only root can write):
`install-offline.sh` refuses a bundle that other users can change, and it
installs only what it verified (a file that changes afterwards stops it).

The installer replaces only the binary, the unit and changed model files. It
saves a unit it replaces as `shield.service.bak` and lists the lines of the old
one that differ: where the new version sets the same key differently it shows
the new value, other lines are local; keep local changes in
`/etc/systemd/system/shield.service.d/` (`systemctl edit shield`).
Nothing restarts by itself.

For a consistent backup of the history database, stop the service first.

## Roll back

Run the previous bundle's `install-offline.sh` (or
`rpm -Uvh --oldpackage` / `dpkg -i` with the previous package), then
`shield --check` and `systemctl restart shield`. Read the release notes first:
a newer version may have migrated the history database or state files in
`/var/lib/shield` to a format the old one cannot use. In that case stop the
service and restore the backup made before the upgrade (events recorded since
then are lost; keep a copy of the newer directory if they are needed).

## Uninstall, keeping the audit history

Point clients back to the LLM server first, and revert firewall changes.

Package: `rpm -e llm-shield` or `apt-get remove llm-shield`.

Installer:

```sh
systemctl disable --now shield
rm -f /etc/systemd/system/shield.service /etc/systemd/system/shield.service.bak
rm -f /usr/local/bin/shield
systemctl daemon-reload
```

Both keep `/etc/shield` (configuration, keys), `/var/lib/shield` (audit history,
models) and the `shield` user. Archive them before deleting them; deleting the
history cannot be undone.
