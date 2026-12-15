//! `shield totp`: the one-time-code secrets of admin tokens
//! (`admin.tokens[].totp_secret_file`, see `shield_admin::totp`).
//!
//! - `shield totp new --id <TOKEN_ID> --out <FILE>` creates a random
//!   160-bit secret, writes it base32 to FILE (mode 0600, never replacing
//!   a file) and prints the `otpauth://` URI and the base32 secret for the
//!   administrator's authenticator app. This is the one place Shield
//!   prints a secret.
//! - `shield totp code --secret-file <FILE>` prints the current code (for
//!   scripts and acceptance tests).
//!
//! Wiring (main): a `Totp(totp_cmd::TotpArgs)` subcommand that calls
//! `totp_cmd::run(&args)`; neither needs the configuration.

use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail};
use shield_admin::totp;

/// `shield totp`.
#[derive(Debug, clap::Args)]
pub struct TotpArgs {
    #[command(subcommand)]
    pub command: TotpCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum TotpCommand {
    /// Create the one-time-code secret of an admin token and print it for
    /// the authenticator app.
    #[command(
        long_about = "Create the one-time-code (TOTP) secret of an admin token: a random 160-bit \
secret is written base32 to --out with mode 0600 (an existing file is never replaced), and the \
otpauth:// URI and the base32 secret are printed for the administrator's authenticator app \
(Google Authenticator, Microsoft Authenticator, FreeOTP, ...).\n\n\
This is the only time Shield prints the secret: register it in the app now, then keep the \
output out of logs and tickets. Then set totp_secret_file: <FILE> on the token's admin.tokens \
entry and run `shield reload`; requests with that token then need --otp <CODE>."
    )]
    New(TotpNewArgs),
    /// Print the current one-time code of a secret file (for scripts and
    /// acceptance tests).
    Code(TotpCodeArgs),
}

#[derive(Debug, clap::Args)]
pub struct TotpNewArgs {
    /// The admin.tokens id the secret is for (shown in the authenticator
    /// app).
    #[arg(long, value_name = "TOKEN_ID")]
    pub id: String,
    /// File to write the secret to (mode 0600; must not exist yet).
    #[arg(long, value_name = "FILE")]
    pub out: PathBuf,
    /// Name the authenticator app shows for the entry.
    #[arg(long, value_name = "NAME", default_value = "LLM Shield")]
    pub issuer: String,
}

#[derive(Debug, clap::Args)]
pub struct TotpCodeArgs {
    /// The secret file (as in admin.tokens[].totp_secret_file).
    #[arg(long, value_name = "FILE")]
    pub secret_file: PathBuf,
}

/// Runs `shield totp ...`, printing to stdout.
pub fn run(args: &TotpArgs) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    run_to(args, &mut out, unix_now())
}

fn run_to(args: &TotpArgs, out: &mut dyn Write, unix: u64) -> anyhow::Result<()> {
    match &args.command {
        TotpCommand::New(a) => new_secret(a, out),
        TotpCommand::Code(a) => {
            let secret = totp::load_secret_file(&a.secret_file).map_err(|e| anyhow!(e))?;
            writeln!(out, "{}", secret.code_at(unix))?;
            Ok(())
        }
    }
}

fn new_secret(a: &TotpNewArgs, out: &mut dyn Write) -> anyhow::Result<()> {
    let id = a.id.trim();
    if id.is_empty() || id.chars().any(char::is_control) {
        bail!("--id must be the admin.tokens id of the token (printable, not empty)");
    }
    let issuer = a.issuer.trim();
    if issuer.is_empty() || issuer.chars().any(char::is_control) {
        bail!("--issuer must be a printable name");
    }
    let secret = totp::generate_secret().map_err(|e| anyhow!(e))?;
    let b32 = totp::base32_encode(&secret);
    let owner = write_secret_file(&a.out, &b32)?;
    out.write_all(new_text(id, issuer, &a.out, &b32).as_bytes())?;
    out.write_all(owner_note(&a.out, owner).as_bytes())?;
    Ok(())
}

/// Who can read the new file: given to the owner of its directory when
/// root writes into another account's directory (the service's
/// `secrets/`); otherwise, when that directory belongs to another account,
/// the command that lets it read the file.
fn owner_note(path: &Path, given: Option<(u32, u32)>) -> String {
    if let Some((uid, gid)) = given {
        return format!(
            "The file belongs to uid {uid} (gid {gid}), the owner of its directory, so that \
             account (the Shield service) can read it.\n"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let me = rustix::process::geteuid().as_raw();
        let dir = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if let Ok(m) = std::fs::metadata(dir) {
            if m.uid() != me {
                return format!(
                    "The file belongs to you (uid {me}), but its directory belongs to uid {}: if \
                     Shield runs as that account it cannot read the file. As root: chown {}:{} {}\n",
                    m.uid(),
                    m.uid(),
                    m.gid(),
                    path.display()
                );
            }
        }
    }
    String::new()
}

/// Writes a new secret file (base32 and a newline, the format
/// `totp::load_secret_file` reads), mode 0600, never replacing anything:
/// see [`crate::fsafe::create_new_private_for_dir_owner`] (a symbolic link on the way in
/// a directory another account controls is not followed, and a full disk
/// leaves no partial file under the name).
fn write_secret_file(path: &Path, b32: &str) -> anyhow::Result<Option<(u32, u32)>> {
    crate::fsafe::create_new_private_for_dir_owner(path, format!("{b32}\n").as_bytes()).map_err(
        |e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                anyhow!(
                    "{} already exists; it is not overwritten (remove it first, or choose another \
                 file)",
                    path.display()
                )
            } else {
                anyhow!("cannot create {}: {e}", path.display())
            }
        },
    )
}

/// What `shield totp new` prints.
fn new_text(id: &str, issuer: &str, file: &Path, b32: &str) -> String {
    let grouped = b32
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    format!(
        "Wrote a new one-time-code secret for admin token {id:?} to {file} (mode 0600).\n\
         \n\
         Register it in the authenticator app now (Shield prints the secret only this once):\n\
         \x20 otpauth URI (paste it, or turn it into a QR code):\n\
         \x20   {uri}\n\
         \x20 or enter it by hand (time based, SHA1, {digits} digits, {step} s):\n\
         \x20   {grouped}\n\
         \n\
         Then add to the admin.tokens entry with id {id:?}:\n\
         \x20   totp_secret_file: {file}\n\
         and run `shield reload`. Requests with that token then need --otp <CODE> (header \
         X-Shield-OTP); `shield totp code --secret-file {file}` prints the current code.\n",
        file = file.display(),
        uri = totp::otpauth_uri(issuer, id, b32),
        digits = totp::DIGITS,
        step = totp::STEP_SECS,
    )
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        totp: TotpArgs,
    }

    fn parse(args: &[&str]) -> TotpArgs {
        Cli::try_parse_from(std::iter::once("totp").chain(args.iter().copied()))
            .unwrap()
            .totp
    }

    /// Root writing into the service account's `secrets/` gives the new
    /// file to that account (the service must read it); anyone else's
    /// file stays theirs, and the output says what to run when the
    /// directory belongs to another account.
    #[test]
    fn the_secret_file_is_readable_by_the_directory_owner() {
        use crate::fsafe::new_file_owner;
        assert_eq!(new_file_owner(0, (990, 991)), Some((990, 991)));
        assert_eq!(new_file_owner(0, (0, 0)), None, "root's own directory");
        assert_eq!(new_file_owner(1000, (990, 991)), None, "not root: cannot");
        assert_eq!(new_file_owner(990, (990, 991)), None);
        let n = owner_note(Path::new("/etc/shield/secrets/kim.totp"), Some((990, 991)));
        assert!(n.contains("belongs to uid 990 (gid 991)"), "{n}");
        assert!(n.contains("Shield service) can read it"), "{n}");
        // Our own directory: nothing to say.
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(owner_note(&dir.path().join("x.totp"), None), "");
        // Another account's directory, not root: what to run.
        #[cfg(unix)]
        if rustix::process::geteuid().as_raw() != 0 {
            let n = owner_note(Path::new("/x.totp"), None);
            assert!(n.contains("its directory belongs to uid 0"), "{n}");
            assert!(n.contains("As root: chown 0:"), "{n}");
        }
    }

    #[test]
    fn new_writes_a_0600_file_and_prints_the_uri_once() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("kim.totp");
        let args = parse(&["new", "--id", "kim", "--out", file.to_str().unwrap()]);
        let mut out = Vec::new();
        run_to(&args, &mut out, 0).unwrap();
        let text = String::from_utf8(out).unwrap();
        let b32 = std::fs::read_to_string(&file).unwrap().trim().to_string();
        assert_eq!(b32.len(), 32);
        assert!(text.contains(&format!(
            "otpauth://totp/LLM%20Shield:kim?secret={b32}&issuer=LLM%20Shield&algorithm=SHA1&digits=6&period=30"
        )));
        assert!(text.contains(&format!("totp_secret_file: {}", file.display())));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // The file the admin API reads.
        assert!(totp::load_secret_file(&file).is_ok());
        // Never overwritten.
        let err = run_to(&args, &mut Vec::new(), 0).unwrap_err().to_string();
        assert!(err.contains("already exists"), "{err}");
        assert_eq!(std::fs::read_to_string(&file).unwrap().trim(), b32);
        // Another issuer; bad ids.
        let other = dir.path().join("lee.totp");
        let args = parse(&[
            "new",
            "--id",
            "lee",
            "--out",
            other.to_str().unwrap(),
            "--issuer",
            "Corp Shield",
        ]);
        let mut out = Vec::new();
        run_to(&args, &mut out, 0).unwrap();
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("otpauth://totp/Corp%20Shield:lee?"));
        let bad = dir.path().join("bad.totp");
        let args = parse(&["new", "--id", " ", "--out", bad.to_str().unwrap()]);
        assert!(run_to(&args, &mut Vec::new(), 0).is_err());
        assert!(!bad.exists());
    }

    #[test]
    fn code_prints_the_code_of_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rfc.totp");
        // RFC 6238's SHA-1 secret, "12345678901234567890".
        totp::write_secret_file(&file, b"12345678901234567890").unwrap();
        let args = parse(&["code", "--secret-file", file.to_str().unwrap()]);
        let mut out = Vec::new();
        run_to(&args, &mut out, 59).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "287082\n");
        let mut out = Vec::new();
        run_to(&args, &mut out, 1_111_111_109).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "081804\n");
        let missing = parse(&["code", "--secret-file", "/nonexistent/x.totp"]);
        assert!(run_to(&missing, &mut Vec::new(), 0).is_err());
    }

    #[test]
    fn grouped_secret_in_the_text() {
        let t = new_text(
            "kim",
            "LLM Shield",
            Path::new("/etc/shield/kim.totp"),
            "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
        );
        assert!(
            t.contains("    JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP\n"),
            "{t}"
        );
    }
}
