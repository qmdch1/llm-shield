# Signed rpm and deb packages

`scripts/build-packages.sh` builds the llm-shield rpm and deb. With a signing
key it signs both, and the person installing can check who supplied them
before installing.

**An unsigned package installs normally but is unverified** by the package
tools: nothing in the file shows who built it or that it was not replaced on
the way. The files of a GitHub release have a second, key-free check that does
not depend on the signing key: a build-provenance attestation (see
[Provenance and SBOM](#provenance-and-sbom-of-a-release) below).

What a signed build writes to the output directory:

| File | What it is |
|---|---|
| `llm-shield-X.Y.Z-N.<arch>.rpm` | signed rpm (header, and header + payload; RSA / SHA-256) |
| `llm-shield_X.Y.Z-N_<arch>.deb` | signed deb, signature type **debsign "origin"** (member `_gpgorigin`) |
| `RPM-GPG-KEY-llm-shield` | the public key, ASCII-armored (for both package types) |
| `SHA256SUMS`, `SHA256SUMS.asc` | checksums of the three files above, and their detached signature |

The deb signature is checked with `debsig-verify` or with `ar` and `gpg`.
`dpkg-sig --verify` does **not** check this type. `dpkg -i` and `rpm -U` do not
require a signature by default, so verify **before** installing.

## The release key of qmdch1/llm-shield

Releases of this repository (from v0.3.0) are signed with:

```
37D3 0686 DE01 D820 391B  6067 6F0D 5B81 A091 C5EC
LLM Shield package signing (https://github.com/qmdch1/llm-shield)
RSA 4096, sign only, created 2026-12-29, expires 2028-12-28
```

The public key is [RPM-GPG-KEY-llm-shield](RPM-GPG-KEY-llm-shield) next to this file. The release workflow publishes no release that is not signed with this key ("Release workflow" below).

## For the builder

### Create a signing key (once)

Use a dedicated **RSA** key (3072 or 4096 bits) that only signs. RHEL 8 / 9
cannot verify Ed25519 signatures, so the script refuses such keys. Protect it
with a long passphrase.

```sh
gpg --quick-generate-key "LLM Shield package signing <releases@example.com>" rsa4096 sign 2y
gpg --list-secret-keys --keyid-format long          # note the 40-digit fingerprint
(umask 077; gpg --armor --export-secret-keys FINGERPRINT > llm-shield-signing.asc)
```

- Keep `llm-shield-signing.asc` out of the source tree and every repository.
  Delete the exported copy after storing it in your secret store.
- Keep the revocation certificate that gpg wrote to
  `~/.gnupg/openpgp-revocs.d/` somewhere safe and separate.
- Give customers the **fingerprint** by a channel that does not carry the
  packages (contract documents, a signed letter, a phone call).
- Before the key expires, extend it (`gpg --quick-set-expire FINGERPRINT 2y`)
  or introduce a new one, and send customers the updated public key.
- The file must hold exactly one key, including its primary private key: an
  export made with `--export-secret-subkeys` does not work.

### Build

```sh
# unsigned (the script says so)
sh scripts/build-packages.sh --binary ./shield-linux --version X.Y.Z --arch amd64 --out dist/packages

# signed
printf 'Passphrase: ' >&2; stty -echo; read -r SHIELD_SIGN_PASSPHRASE; stty echo; echo >&2
export SHIELD_SIGN_PASSPHRASE
sh scripts/build-packages.sh --binary ./shield-linux --version X.Y.Z --arch amd64 --out dist/packages \
    --sign-key /secure/llm-shield-signing.asc
unset SHIELD_SIGN_PASSPHRASE
```

Needs nfpm and gpg. The passphrase is read from `SHIELD_SIGN_PASSPHRASE` only:
never put it on a command line. The script prints the fingerprint it signed
with. It works with its own temporary keyring, not yours, and removes it.

`sh scripts/make-offline-bundle.sh ... --packages dist/packages` puts the
public key and the signed checksums into the bundle's `packages/` with the
packages. (`--sign KEYID` or `--sign-key FILE` of that script is separate: it
signs the bundle's own `SHA256SUMS`, with a key of your keyring or, like
`build-packages.sh`, with the key file and `SHIELD_SIGN_PASSPHRASE`.) Build each
architecture into its own directory. `scripts/release-assets.sh` does all of it
for both architectures, the way the release workflow does.

`sh deploy/packaging/test-signing.sh` tests all of this with a throwaway key.

### Release workflow

`.github/workflows/release.yml` signs the packages of a published release when
these secrets exist in the repository's `release` environment (Settings,
Environments, `release`, Environment secrets):

| Secret | Content |
|---|---|
| `PKG_SIGNING_KEY` | the whole ASCII-armored private key file |
| `PKG_SIGNING_PASSPHRASE` | its passphrase |

The release then also has `RPM-GPG-KEY-llm-shield` and `SHA256SUMS.asc`, the
signature of the one `SHA256SUMS` over every asset. The release key is pinned
by [RPM-GPG-KEY-llm-shield](RPM-GPG-KEY-llm-shield) in this directory: a
release fails when `PKG_SIGNING_KEY` is not set, holds any other key (or more
than one), or cannot be used (wrong passphrase, expired, not RSA). To change
the release key, replace that file in the default branch first, then the
secrets. A fork that deletes the file releases with the key of its own secret,
or, without the secret, unsigned with a warning in the job summary. Dry runs
sign with a throwaway key made in the job, never with the release key.

The same workflow, with no secret, attests every file of a published release
(build provenance) and the binary archives with their SBOM (next section).

The `release` environment admits only the default branch and `v*` tags
(deployment branches and tags), so a workflow run from any other branch
cannot read its secrets. Keep the signing secrets there, not as repository
secrets: repository secrets reach a workflow run from any branch. Anyone who
can change the workflow on the default branch or push a `v*` tag can still
reach them: protect both.

### Reproducibility

Unsigned builds are reproducible: the same inputs and `SOURCE_DATE_EPOCH` give
identical packages. **Signed packages are not**: each signature records the
time it was made, so two builds differ in the signature (and therefore in their
checksums). To compare a signed package with a rebuild, compare the contents.

## For the installer

### First: the public key

The public key must reach you by a **channel other than the media that carries
the packages**, or at least its fingerprint must. A key that arrives next to
the packages proves nothing by itself: whoever can replace the packages can
replace the key too.

```sh
gpg --show-keys --with-fingerprint RPM-GPG-KEY-llm-shield
```

Compare the fingerprint, all 40 digits, with the one the supplier gave you.
Stop if it differs.

### RHEL / Rocky Linux

```sh
rpm --import RPM-GPG-KEY-llm-shield              # as root, once per server
rpm -K llm-shield-X.Y.Z-1.x86_64.rpm
```

Expected, with exit status 0:

```text
llm-shield-X.Y.Z-1.x86_64.rpm: digests signatures OK
```

Install only if the line says **`signatures OK`**:

| Output | Meaning |
|---|---|
| `digests signatures OK` | signed by a key in the rpm database, and intact |
| `digests OK` (no word `signatures`) | **unsigned**, although rpm reports success |
| `... NOT OK` | unknown key, or the file was altered |

`rpm -K` accepts any key already imported on the server. To see which key
signed, run `rpm -Kv` on the file: the key ID it shows must be the end of the
supplier's fingerprint (or of their signing subkey's).

On RHEL / Rocky Linux 8 and 9, `rpm -qi` shows the signature date of these
packages as 1 January 1970: rpm 4.14 and 4.16 do not read the date from the
signatures nfpm writes. The signature carries its real date (RHEL 10 shows
it) and verifies on all three.

`dnf install` of a local file does not check the signature unless told to:

```sh
dnf install --setopt=localpkg_gpgcheck=1 ./llm-shield-X.Y.Z-1.x86_64.rpm
```

### Debian / Ubuntu

Use one of the three methods.

**A. `ar` and `gpg`** (`ar` is in the package `binutils`):

```sh
ar t llm-shield_X.Y.Z-1_amd64.deb
```

must print exactly these four lines, in this order. Stop if anything differs
(an added or repeated member can make the check below read other data than
dpkg installs):

```text
debian-binary
control.tar.gz
data.tar.gz
_gpgorigin
```

```sh
gpg --import RPM-GPG-KEY-llm-shield
d=$(mktemp -d)
cp llm-shield_X.Y.Z-1_amd64.deb "$d/p.deb"
(cd "$d" && ar x p.deb && cat debian-binary control.tar.gz data.tar.gz | gpg --verify _gpgorigin -)
rm -rf "$d"
```

Expected: `gpg: Good signature from "..."`, and the `Primary key fingerprint:`
(or `using RSA key`) line shows the supplier's fingerprint. The warning "This
key is not certified with a trusted signature" is normal. `BAD signature` or
any error: do not install.

**B. `debsig-verify`** (a package of Debian and Ubuntu). `KEYID` is the last 16
digits of the fingerprint of the key that signs.

```sh
mkdir -p /etc/debsig/policies/KEYID /usr/share/debsig/keyrings/KEYID
gpg --dearmor < RPM-GPG-KEY-llm-shield > /usr/share/debsig/keyrings/KEYID/llm-shield.gpg
cat > /etc/debsig/policies/KEYID/llm-shield.pol <<'POLICY'
<?xml version="1.0"?>
<!DOCTYPE Policy SYSTEM "https://www.debian.org/debsig/1.0/policy.dtd">
<Policy xmlns="https://www.debian.org/debsig/1.0/">
  <Origin Name="llm-shield" id="KEYID" Description="LLM Shield"/>
  <Selection>
    <Required Type="origin" File="llm-shield.gpg" id="KEYID"/>
  </Selection>
  <Verification MinOptional="0">
    <Required Type="origin" File="llm-shield.gpg" id="KEYID"/>
  </Verification>
</Policy>
POLICY
debsig-verify llm-shield_X.Y.Z-1_amd64.deb
```

Replace `KEYID` everywhere, also inside the policy. Expected: a line starting
`debsig: Verified package` and exit status 0.

**C. Signed checksums** (needs only `gpg` and `sha256sum`):

```sh
gpg --import RPM-GPG-KEY-llm-shield
gpg --verify SHA256SUMS.asc SHA256SUMS      # "Good signature", supplier's fingerprint
sha256sum -c SHA256SUMS                     # every file: OK
grep 'llm-shield_X.Y.Z-1_amd64.deb' SHA256SUMS   # the file you install is listed
```

In the offline bundle these files are in `packages/`. On a GitHub release one
`SHA256SUMS` and `SHA256SUMS.asc` cover every asset of the release (use
`sha256sum -c --ignore-missing` if you downloaded only some files). Release
assets of a pre-release have `-` where the checksum file has `~` in the name:
rename the download to the listed name.

## Provenance and SBOM of a release

Every file of a GitHub release (the archives, rpm, deb, offline bundles, their
`.sha256` files, the SBOMs, `SHA256SUMS` and its signature) has a **build
provenance attestation**: a statement, signed with a short-lived Sigstore
certificate and stored by GitHub, that this exact file (by SHA-256) was built
by the workflow `.github/workflows/release.yml` of `qmdch1/llm-shield` at the
release tag. No key has to be managed or distributed. It works the same with
or without the package signing key above, and it does not replace it: the
attestation says **where the file was built**, the package signature says
**who vouches for it**.

The six binary archives (`shield-<target>.tar.gz`) also have an **SBOM
attestation**: the release holds `shield-<target>.cdx.json`, a CycloneDX 1.6
SBOM of the `shield` binary inside, made from the dependency list that the
release build embeds in the binary (cargo-auditable): the crates, with their
versions, that this binary, for this target, was compiled from. Its top-level
component is named by the SHA-256 of the binary.

Releases up to v0.2.0 have the provenance attestation for the archives, the
packages, the offline bundles and `SHA256SUMS` (not for the `.sha256` files),
and no SBOM: the SBOMs start with the first release made by the workflow that
contains them.

Verification needs `sha256sum` (macOS: `shasum -a 256`) and, for the
attestations, the [GitHub CLI](https://cli.github.com) `gh` (a current
version; the commands below were run with 2.106).

### 1. Checksums

```sh
sha256sum -c --ignore-missing SHA256SUMS      # every file you downloaded: OK
```

`SHA256SUMS` lists every file of the release, the SBOMs included, and is
signed (`SHA256SUMS.asc`, see above) when the release is signed. Checksums
alone only prove that the file arrived intact: a checksum that comes from the
same place as the file proves nothing about who made it.

### 2. Provenance (online)

```sh
gh attestation verify llm-shield-X.Y.Z-1.x86_64.rpm --repo qmdch1/llm-shield
```

It exits with status 0 and prints `Verification succeeded` on a terminal. The strict form also insists that
the file was made by the release workflow, from the tag you mean to install:

```sh
gh attestation verify llm-shield-X.Y.Z-1.x86_64.rpm --repo qmdch1/llm-shield \
    --signer-workflow qmdch1/llm-shield/.github/workflows/release.yml \
    --source-ref refs/tags/vX.Y.Z
```

Use the exact file name of the download. An error such as "no attestations
found" or a mismatch of the signer or the ref means: do not install that file.

### 3. Provenance (offline, for a server without internet)

`gh attestation verify` normally asks GitHub for the attestation and for the
Sigstore trust root. Fetch both once on a connected machine, carry them with
the file, and verify without a network:

```sh
# connected machine
gh attestation download llm-shield-X.Y.Z-1.x86_64.rpm --repo qmdch1/llm-shield
gh attestation trusted-root > trusted_root.jsonl
# writes sha256:<digest>.jsonl next to the file (the attestation bundle)

# isolated machine: the file, sha256:<digest>.jsonl and trusted_root.jsonl
gh attestation verify llm-shield-X.Y.Z-1.x86_64.rpm --repo qmdch1/llm-shield \
    --bundle 'sha256:<digest>.jsonl' --custom-trusted-root trusted_root.jsonl \
    --signer-workflow qmdch1/llm-shield/.github/workflows/release.yml
```

The trust root is what the verification rests on: take it from a machine you
trust, and fetch a new one from time to time (Sigstore rotates its keys; a
stale trust root fails on newer attestations). The check does not need `gh` to
be logged in.

### 4. SBOM

An SBOM is attested against its archive with the predicate type
`https://cyclonedx.org/bom`; without that option `gh` looks for provenance
only:

```sh
gh attestation verify shield-x86_64-unknown-linux-musl.tar.gz --repo qmdch1/llm-shield \
    --predicate-type https://cyclonedx.org/bom \
    --signer-workflow qmdch1/llm-shield/.github/workflows/release.yml
# the attested SBOM itself (it is a release file too):
gh attestation verify shield-x86_64-unknown-linux-musl.cdx.json --repo qmdch1/llm-shield
```

For the offline form use `gh attestation download` on the archive (it fetches
the provenance and the SBOM attestation into the same `.jsonl`) and the two
`--bundle` / `--custom-trusted-root` options of section 3. Check that the SBOM
describes the binary you will run:

```sh
tar -xzOf shield-x86_64-unknown-linux-musl.tar.gz ./shield | sha256sum
grep -o '"version":"sha256:[0-9a-f]*"' shield-x86_64-unknown-linux-musl.cdx.json | head -n 1
```

The two digests must be the same. The rpm, the deb and the offline bundle of
an architecture contain the binary of the static (musl) archive of the same
architecture: its SBOM applies to them. The SBOM lists crates (names and
versions); feed it to a scanner of your choice for known vulnerabilities, or
run `cargo audit bin shield` on the binary itself.

### What this does and does not show

A verified attestation shows that the file is the output of that workflow run
of that repository at that ref, and was not changed afterwards. It does not
show that the source is free of bugs, and it cannot be better than the
repository's own protection of the `v*` tags, the default branch and the
workflow (see "Release workflow" above).

## What has been tested

The signatures are checked by `test-signing.sh` (deb and checksums with gpg;
rpm with `rpm -K` where rpm is installed, as in CI).

The packages and the offline bundle are installed, following the install
guide, by the scripts in [install-test/](install-test/README.md): in
containers of Rocky Linux 9 and 10, Ubuntu 22.04 and 24.04 and Debian 12
with systemd as PID 1 (signature check, installation, service start with
the unit's hardening, self-test, upgrade from the previous build, removal),
each both step by step and with `shield setup`, the bare binary with
install.sh and `shield setup`,
on Rocky Linux 8 without systemd, and with the offline installer in a
container that has no network. Run them before a release. They were last
run on arm64 packages in containers. The same scripts were then run on
OrbStack machines (system containers with real systemd on the kernel of a
Linux VM) with x86_64 packages on Rocky Linux 9 and Ubuntu 24.04 (x86_64
user space through Rosetta) and on Rocky Linux 8 with its systemd 239 as
PID 1 (arm64 on both paths, x86_64 with `shield setup`); there the upgrade from the 0.1.0
release, firewalld, the nftables kernel drop and a restart of the machine
were checked by hand (docs/INSTALL.md, section 8). Not covered: SELinux
(those machines have none), a reboot of the kernel itself and physical
x86_64 hardware. The exact wording of `rpm` and `debsig-verify` messages
can differ between releases.
