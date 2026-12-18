# Signed rpm and deb packages

`scripts/build-packages.sh` builds the llm-shield rpm and deb. With a signing
key it signs both, and the person installing can check who supplied them
before installing.

**An unsigned package installs normally but is unverified**: nothing shows who
built it or that it was not replaced on the way.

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
these repository secrets exist (Settings, Secrets and variables, Actions):

| Secret | Content |
|---|---|
| `PKG_SIGNING_KEY` | the whole ASCII-armored private key file |
| `PKG_SIGNING_PASSPHRASE` | its passphrase |

The release then also has `RPM-GPG-KEY-llm-shield` and, per architecture,
`SHA256SUMS-<arch>` with `SHA256SUMS-<arch>.asc`. Without `PKG_SIGNING_KEY`
the job succeeds with unsigned packages and a warning in its summary. A key
that cannot be used (wrong passphrase, expired, not RSA) fails the job.
Build-only dry runs are never signed.

Anyone who can change the workflow can reach repository secrets: protect `v*`
tags and the default branch.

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
