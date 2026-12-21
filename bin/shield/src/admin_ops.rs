//! Operator commands on the running Shield's admin API: `shield blocks`,
//! `shield why`, `shield unblock`, `shield block`, `shield events`,
//! `shield reload`, and the kill switch (`shield halt`, `shield resume`,
//! in [`halt`]).
//!
//! They make the same requests an operator would make with curl, so they
//! also work inside the container (`docker compose exec shield shield
//! blocks`), where the admin port is not published and there is no curl.
//!
//! - Address: `--url`, else `listen.admin` from the config (an unspecified
//!   bind address becomes loopback), `https` when `admin.tls` is enabled.
//!   The Host header is that IP literal, which the admin API always
//!   accepts (D106).
//! - Token: `SHIELD_ADMIN_TOKEN`, else `secrets/admin-token` next to the
//!   config (written by `shield init` / `shield start`). Never a flag (it
//!   would show in `ps` and shell history) and never printed.
//! - `SHIELD_ADMIN_TOKEN` and the last-resort `./shield.yaml` (no
//!   `--config`, no `SHIELD_CONFIG`, no `/etc/shield/shield.yaml`): the
//!   token is only sent to that file's `listen.admin` when the file is a
//!   regular file owned by this user or root that group and others cannot
//!   write, in a directory owned by this user or root that others cannot
//!   write (a sticky `/tmp` counts as writable). Otherwise, and always on
//!   a system that has no such owner and mode to check, the command
//!   refuses before connecting: whoever can change that file could point
//!   `listen.admin` at their own server. An explicit `--config` /
//!   `SHIELD_CONFIG`, `/etc/shield/shield.yaml`, `--url`, and a token from
//!   `secrets/admin-token` (it sits next to that config) are not affected.
//! - `--url` and that last-resort `./shield.yaml`: when the file fails the
//!   same check, its `admin.tls` does not decide how the certificate of
//!   the given URL is verified (whoever can change the file could name
//!   their own certificate). The certificate must then chain to `--ca` or
//!   to this system's certificate store; the failure says so.
//! - One-time code: a token with a second factor
//!   (`admin.tokens[].totp_secret_file`) also needs the current 6-digit
//!   code from the authenticator app: `--otp <CODE>`, else
//!   `SHIELD_ADMIN_OTP`. It is sent as `X-Shield-OTP` with the first
//!   request only (a code works once); the admin API then remembers this
//!   address for `admin.mfa.session_minutes`, so later requests and later
//!   commands from here need no code until that runs out.
//! - TLS: the server must present the configured `admin.tls.cert` (pinned;
//!   its handshake signature proves the key), or a certificate that chains
//!   to `--ca`; `--insecure` skips the check. `--client-cert` /
//!   `--client-key` present a client certificate (mTLS).
//!
//! The first failing request ends the command: a wrong token is sent once,
//! not once per request (the admin API locks a client address out after
//! repeated failures).

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context};
use reqwest::Method;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::ResolvesClientCert;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{json, Value};
use shield_config::Config;
use shield_core::datetime::{self, SignedDuration, UtcDateTime};
use shield_core::{Principal, Severity};
use url::Url;

pub mod halt;

/// Env var holding the admin token (also read by the server).
pub const TOKEN_ENV: &str = "SHIELD_ADMIN_TOKEN";
/// Env var holding a one-time code (when `--otp` is not given).
pub const OTP_ENV: &str = "SHIELD_ADMIN_OTP";
/// Header that carries the one-time code (`shield_admin::OTP_HEADER`).
const OTP_HEADER: &str = "X-Shield-OTP";
/// Free-text limit of the admin API for notes and reasons.
const MAX_NOTE: usize = 500;
/// Largest page the admin API returns.
const PAGE: u32 = 500;
/// Most events `shield events` / `shield why` fetch.
const MAX_EVENTS: u32 = 10_000;
/// Pages `why --request-id` scans for the request (newest first).
const SCAN_PAGES: usize = 20;
/// Longest reason shown in a table cell.
const REASON_WIDTH: usize = 60;

// ------------------------------------------------------------------ CLI types

/// How to reach the admin API (shared by every operator command).
#[derive(Debug, Clone, clap::Args)]
#[command(next_help_heading = "Connection")]
pub struct Conn {
    /// Config file (default: $SHIELD_CONFIG, /etc/shield/shield.yaml, ./shield.yaml).
    /// The admin address, TLS settings and token location come from it.
    #[arg(short, long)]
    pub config: Option<PathBuf>,
    /// Admin API base URL (default: `listen.admin` from the config).
    #[arg(long, value_name = "URL")]
    pub url: Option<String>,
    /// Client certificate (PEM) for an admin listener that requires mTLS
    /// (`admin.tls.client_ca`); with --client-key.
    #[arg(long, value_name = "PEM", requires = "client_key")]
    pub client_cert: Option<PathBuf>,
    /// Private key (PEM) of --client-cert.
    #[arg(long, value_name = "PEM", requires = "client_cert")]
    pub client_key: Option<PathBuf>,
    /// Verify the admin certificate against this CA bundle (PEM) instead
    /// of requiring the configured `admin.tls.cert`.
    #[arg(long, value_name = "PEM")]
    pub ca: Option<PathBuf>,
    /// Do not verify the admin listener's TLS certificate.
    #[arg(long, conflicts_with = "ca")]
    pub insecure: bool,
    /// Request timeout in seconds.
    #[arg(long, value_name = "SECS", default_value_t = 10)]
    pub timeout: u64,
    /// One-time code from the authenticator app, for a token with a second
    /// factor (default: $SHIELD_ADMIN_OTP). Sent once; the admin API then
    /// accepts this token from this address without a code for
    /// admin.mfa.session_minutes.
    #[arg(long, value_name = "CODE")]
    pub otp: Option<String>,
}

#[derive(Debug, clap::Args)]
#[command(after_help = "Token: $SHIELD_ADMIN_TOKEN, else secrets/admin-token next to the config.")]
pub struct BlocksArgs {
    /// Print the admin API's JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub conn: Conn,
}

#[derive(Debug, clap::Args)]
#[command(
    group(clap::ArgGroup::new("who").required(true).args(["target", "request_id"])),
    after_help = "Examples:\n  shield why 203.0.113.7\n  shield why key:team-a --since 24h\n  \
                  shield why --request-id 0193a5c2-7d1e-7b3a-9c4f-2e8d1a6b5c40"
)]
pub struct WhyArgs {
    /// `ip:<addr>`, `key:<id>`, `user:<id>` or a bare IP address.
    pub target: Option<String>,
    /// Look a request up by its id (the `x-request-id` response header the
    /// client received, or `req_<hex>` from an alert).
    #[arg(long, value_name = "ID")]
    pub request_id: Option<String>,
    /// Only events newer than this (e.g. 30m, 24h, 7d).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub since: Option<u64>,
    /// Number of events to show.
    #[arg(long, value_name = "N", default_value_t = 20)]
    pub limit: u32,
    /// Print the admin API's JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub conn: Conn,
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "Releases every active block of the target (for an IP also its unauthenticated and \
                  key-from-IP blocks) and resets its strikes, escalation level and risk score. The \
                  note is written to the admin audit log.\n\nExample:\n  shield unblock \
                  203.0.113.7 --note \"pentest finished\""
)]
pub struct UnblockArgs {
    /// `ip:<addr>`, `key:<id>`, `user:<id>` or a bare IP address.
    pub target: String,
    /// Why it is released (required; kept in the block history).
    #[arg(long, value_name = "TEXT")]
    pub note: String,
    /// Print the admin API's JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub conn: Conn,
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "Without --for/--until the block lasts until `shield unblock`.\n\nExamples:\n  \
                  shield block 203.0.113.7 --for 24h --reason \"credential stuffing\"\n  \
                  shield block key:team-a --until 2026-12-31T00:00:00Z --reason \"key leaked\""
)]
pub struct BlockArgs {
    /// `ip:<addr>`, `key:<id>`, `user:<id>` or a bare IP address.
    pub target: String,
    /// Block duration (e.g. 30m, 24h, 7d).
    #[arg(long = "for", value_name = "DURATION", value_parser = parse_duration, conflicts_with = "until")]
    pub duration: Option<u64>,
    /// Block until this time (RFC 3339, e.g. 2026-12-31T00:00:00Z).
    #[arg(long, value_name = "RFC3339", value_parser = parse_time)]
    pub until: Option<UtcDateTime>,
    /// Why (required; recorded in the audit log and the block history).
    #[arg(long, value_name = "TEXT")]
    pub reason: String,
    /// Print the admin API's JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub conn: Conn,
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "Examples:\n  shield events --since 1h\n  shield events --ip 203.0.113.7 --limit 100\n  \
                  shield events --rule pi.ignore_previous --since 7d --json"
)]
pub struct EventsArgs {
    /// Only events newer than this (e.g. 30m, 1h, 7d).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub since: Option<u64>,
    /// Client or peer IP address.
    #[arg(long)]
    pub ip: Option<String>,
    /// Rule id (the primary rule or any finding).
    #[arg(long, value_name = "RULE_ID")]
    pub rule: Option<String>,
    /// Category (e.g. prompt_injection, pii.rrn).
    #[arg(long)]
    pub category: Option<String>,
    /// Exact severity: info, low, medium, high, critical.
    #[arg(long)]
    pub severity: Option<Severity>,
    /// Event type (e.g. inbound.blocked, principal.quarantined).
    #[arg(long = "type", value_name = "TYPE")]
    pub kind: Option<String>,
    /// API key id.
    #[arg(long, value_name = "ID")]
    pub key: Option<String>,
    /// User id.
    #[arg(long, value_name = "ID")]
    pub user: Option<String>,
    /// Number of events (newest first).
    #[arg(long, value_name = "N", default_value_t = 50)]
    pub limit: u32,
    /// Print the admin API's JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub conn: Conn,
}

/// What Shield did with a request (`shield requests --verdict`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Verdict {
    /// Forwarded; nothing was found.
    Allow,
    /// Forwarded; something was recorded.
    Alert,
    /// Forwarded or answered with content masked.
    Redact,
    /// Refused by a security decision.
    Block,
    /// Refused for another reason, or the upstream failed.
    Error,
}

impl Verdict {
    fn as_str(self) -> &'static str {
        match self {
            Verdict::Allow => "allow",
            Verdict::Alert => "alert",
            Verdict::Redact => "redact",
            Verdict::Block => "block",
            Verdict::Error => "error",
        }
    }
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "The access records: one line per finished API request (who, when, from which \
                  address, route, model, result, tokens, latency). Metadata only, never the \
                  prompt. Kept for history.retention.request_log_days.\n\nExamples:\n  \
                  shield requests --since 1h\n  \
                  shield requests --user kim --verdict block --since 7d\n  \
                  shield requests --ip 203.0.113.7 --limit 500 --json"
)]
pub struct RequestsArgs {
    /// Only requests newer than this (e.g. 30m, 1h, 7d).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    pub since: Option<u64>,
    /// Client IP address.
    #[arg(long)]
    pub ip: Option<String>,
    /// API key id.
    #[arg(long, value_name = "ID")]
    pub key: Option<String>,
    /// User id.
    #[arg(long, value_name = "ID")]
    pub user: Option<String>,
    /// Model name.
    #[arg(long)]
    pub model: Option<String>,
    /// What Shield did with the request.
    #[arg(long, value_enum)]
    pub verdict: Option<Verdict>,
    /// HTTP status sent to the client (e.g. 403).
    #[arg(long)]
    pub status: Option<u16>,
    /// Number of requests (newest first).
    #[arg(long, value_name = "N", default_value_t = 50)]
    pub limit: u32,
    /// Print the admin API's JSON instead of a table.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub conn: Conn,
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "Re-reads the configuration file of the running Shield (and the certificate, key \
                  and token files it names) and applies it without a restart: API keys, rate \
                  limits, quotas, detection and DLP policy, webhooks, stream and upstream \
                  timeouts, TLS certificates. Requests in flight finish with the old settings. \
                  Settings that need a restart (listen addresses, history, media, egress, \
                  auto_block, ...) are listed and keep their running value. An invalid file is \
                  rejected and the running configuration stays (exit code 1).\n\nSame as \
                  `systemctl reload shield` or `kill -HUP <pid>`.\n\nExample:\n  shield reload"
)]
pub struct ReloadArgs {
    /// Print the admin API's JSON report instead of text.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub conn: Conn,
}

/// `shield signout`: ends the second-factor session of this token from
/// this machine.
#[derive(Debug, clap::Args)]
#[command(
    long_about = "Ends the second-factor session of the admin token from this client address \
                  (POST /admin/session/end): the next admin command needs a new one-time code. \
                  Without it a session lasts admin.mfa.session_minutes from the code's \
                  acceptance. For a token without a one-time code (and for single sign-on \
                  tokens) there is no session to end.\n\nExample:\n  shield signout"
)]
pub struct SignoutArgs {
    /// Print the admin API's JSON answer instead of text.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub conn: Conn,
}

// ------------------------------------------------------------------ commands

/// Runs an operator command; returns the process exit code.
fn finish(r: anyhow::Result<()>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e:#}");
            1
        }
    }
}

/// `shield blocks`: active blocks.
pub fn blocks(args: BlocksArgs, global_config: Option<&Path>) -> i32 {
    finish((|| {
        let admin = Admin::connect(&args.conn, global_config)?;
        let v = admin.get(&["admin", "blocks"], &[])?;
        if args.json {
            return print_json(&v);
        }
        let items = items(&v);
        if items.is_empty() {
            println!("No active blocks.");
            return Ok(());
        }
        print!("{}", blocks_table(items, now()));
        println!(
            "{} active block(s). Release one: shield unblock <target> --note \"<why>\"",
            items.len()
        );
        Ok(())
    })())
}

/// `shield why`: block state, block history and recent events of a
/// principal, or the events of one request.
pub fn why(args: WhyArgs, global_config: Option<&Path>) -> i32 {
    finish((|| {
        // Parse before connecting: a typo needs no token.
        let target = args.target.as_deref().map(Target::parse).transpose()?;
        let request_id = args
            .request_id
            .as_deref()
            .map(normalize_request_id)
            .transpose()?;
        let admin = Admin::connect(&args.conn, global_config)?;
        let from = args.since.map(since_rfc3339).transpose()?;
        match (target, request_id) {
            (Some(t), _) => why_target(&admin, &t, from, args.limit, args.json),
            (None, Some(id)) => why_request(&admin, &id, from, args.json),
            (None, None) => unreachable!("clap requires a target or --request-id"),
        }
    })())
}

fn why_target(
    admin: &Admin,
    t: &Target,
    from: Option<String>,
    limit: u32,
    json: bool,
) -> anyhow::Result<()> {
    let active: Vec<Value> = items(&admin.get(&["admin", "blocks"], &[])?)
        .iter()
        .filter(|e| t.covers(e))
        .cloned()
        .collect();
    let mut history = Vec::new();
    for key in t.history_keys() {
        let v = admin.get(
            &["admin", "blocks", "history"],
            &[("target", key), ("limit", "5".into())],
        )?;
        history.extend(items(&v).iter().cloned());
    }
    history.sort_by(|a, b| str_of(b, "ts").cmp(str_of(a, "ts")));
    history.truncate(5);
    let mut q = vec![t.event_filter()];
    if let Some(f) = from {
        q.push(("from", f));
    }
    let (events, _) = admin.events(q, limit)?;
    if json {
        return print_json(&json!({
            "target": t.principal.to_string(),
            "blocked": !active.is_empty(),
            "active_blocks": active,
            "block_history": history,
            "events": events,
        }));
    }
    let now = now();
    let name = t.principal.to_string();
    if active.is_empty() {
        println!("{}: not blocked", cell(&name, 200));
    } else {
        for e in &active {
            println!("{}: BLOCKED ({})", cell(&name, 200), block_summary(e, now));
        }
    }
    if !history.is_empty() {
        println!("\nBlock history (newest first):");
        print!("{}", history_table(&history));
    }
    if events.is_empty() {
        println!("\nNo recent events for {}.", cell(&name, 200));
    } else {
        println!("\nRecent events (newest first):");
        print!("{}", why_table(&events));
    }
    if !active.is_empty() {
        println!(
            "\nRelease: shield unblock {} --note \"<why>\"",
            shell_arg(&name)
        );
    }
    Ok(())
}

fn why_request(admin: &Admin, id: &str, from: Option<String>, json: bool) -> anyhow::Result<()> {
    let mut found: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut scanned = 0usize;
    let mut extra_page = false;
    for _ in 0..SCAN_PAGES {
        let mut q = vec![("limit", PAGE.to_string())];
        if let Some(f) = &from {
            q.push(("from", f.clone()));
        }
        if let Some(c) = &cursor {
            q.push(("cursor", c.clone()));
        }
        let v = admin.get(&["admin", "events"], &q)?;
        let page = items(&v);
        scanned += page.len();
        found.extend(
            page.iter()
                .filter(|e| str_of(e, "request_id") == id)
                .cloned(),
        );
        cursor = v["next_cursor"].as_str().map(str::to_string);
        // Events of one request are written together: one more page
        // catches any that straddle the page boundary.
        if cursor.is_none() || extra_page {
            break;
        }
        extra_page = !found.is_empty();
    }
    // Who made the request, and what was blocked because of it.
    let mut principals: Vec<String> = Vec::new();
    for e in &found {
        let mut push = |p: String| {
            if !principals.contains(&p) {
                principals.push(p);
            }
        };
        if let Some(b) = e["block_target"].as_str() {
            push(b.to_string());
        }
        if let Some(k) = e["key_id"].as_str() {
            push(format!("key:{k}"));
        }
        if let Some(u) = e["user_id"].as_str() {
            push(format!("user:{u}"));
        }
        if let Some(ip) = e["client_ip"].as_str() {
            push(format!("ip:{ip}"));
        }
    }
    let targets: Vec<Target> = principals
        .iter()
        .filter_map(|p| Target::parse(p).ok())
        .collect();
    let active: Vec<Value> = if targets.is_empty() {
        Vec::new()
    } else {
        items(&admin.get(&["admin", "blocks"], &[])?)
            .iter()
            .filter(|e| targets.iter().any(|t| t.covers(e)))
            .cloned()
            .collect()
    };
    if json {
        return print_json(&json!({
            "request_id": id,
            "events": found,
            "principals": principals,
            "active_blocks": active,
            "scanned": scanned,
        }));
    }
    if found.is_empty() {
        let searched = match (cursor.is_some(), from.is_some()) {
            (true, _) => format!("in the newest {scanned} events (older ones were not searched)"),
            (false, true) => format!("in the --since window ({scanned} events)"),
            (false, false) => format!("among all {scanned} recorded events"),
        };
        bail!(
            "no event has request id {id} {searched}. Only requests that were blocked, alerted or \
             masked are recorded; `shield why <ip>` lists a client's events"
        );
    }
    println!("Request {id}:");
    print!("{}", events_table(&found));
    if !principals.is_empty() {
        println!("\nClient: {}", principals.join(", "));
    }
    let now = now();
    if active.is_empty() {
        println!("No active block for this client.");
    } else {
        for e in &active {
            println!(
                "{}: BLOCKED ({})",
                cell(str_of(e, "target"), 200),
                block_summary(e, now)
            );
        }
        println!(
            "\nRelease: shield unblock {} --note \"<why>\"",
            shell_arg(str_of(&active[0], "target"))
        );
    }
    Ok(())
}

/// `shield unblock`: forgive (release + reset strikes and risk).
pub fn unblock(args: UnblockArgs, global_config: Option<&Path>) -> i32 {
    finish((|| {
        let t = Target::parse(&args.target)?;
        let note = check_text("--note", &args.note)?;
        let admin = Admin::connect(&args.conn, global_config)?;
        // What is about to be released, for the report.
        let before: Vec<Value> = items(&admin.get(&["admin", "blocks"], &[])?)
            .iter()
            .filter(|e| t.covers(e))
            .cloned()
            .collect();
        let name = t.principal.to_string();
        let mut v = admin.post(
            &["admin", "blocks", &name, "forgive"],
            &json!({ "note": note }),
        )?;
        if args.json {
            v["released_blocks"] = Value::Array(before);
            return print_json(&v);
        }
        let target = cell(v["forgiven"].as_str().unwrap_or(&name), 200);
        let now = now();
        match (v["released_level"].as_u64(), before.is_empty()) {
            (Some(level), true) => println!("Released {target} (level {level})."),
            (Some(_), false) => {
                println!("Released {target}:");
                for e in &before {
                    println!(
                        "  {} ({})",
                        cell(str_of(e, "target"), 200),
                        block_summary(e, now)
                    );
                }
            }
            (None, _) => println!("{target} had no active block."),
        }
        if v["reset"].as_bool().unwrap_or(false) {
            println!(
                "Strikes, escalation level and risk score reset; a new block starts at level 1."
            );
        } else {
            println!("Risk score reset (no strikes on record).");
        }
        println!("Audit note: {note:?}");
        Ok(())
    })())
}

/// `shield block`: manual block.
pub fn block(args: BlockArgs, global_config: Option<&Path>) -> i32 {
    finish((|| {
        let t = Target::parse(&args.target)?;
        let reason = check_text("--reason", &args.reason)?;
        let admin = Admin::connect(&args.conn, global_config)?;
        let name = t.principal.to_string();
        let mut body = json!({ "target": name, "reason": reason });
        if let Some(s) = args.duration {
            body["duration_secs"] = json!(s);
        }
        if let Some(u) = args.until {
            body["until"] = json!(datetime::format_rfc3339(u));
        }
        let v = admin.post(&["admin", "blocks"], &body)?;
        if args.json {
            return print_json(&v);
        }
        let target = cell(v["target"].as_str().unwrap_or(&name), 200);
        let level = v["level"].as_u64().unwrap_or(1);
        match v["until"].as_str() {
            Some(u) => println!(
                "Blocked {target} at level {level} until {}.",
                until_text(u, now())
            ),
            None => println!(
                "Blocked {target} indefinitely (level {level}): it stays blocked until released."
            ),
        }
        println!(
            "Release: shield unblock {} --note \"<why>\"",
            shell_arg(&target)
        );
        Ok(())
    })())
}

/// `shield events`: recent security events, filtered.
pub fn events(args: EventsArgs, global_config: Option<&Path>) -> i32 {
    finish((|| {
        let admin = Admin::connect(&args.conn, global_config)?;
        let mut q: Vec<(&str, String)> = Vec::new();
        if let Some(s) = args.since {
            q.push(("from", since_rfc3339(s)?));
        }
        for (k, v) in [
            ("ip", &args.ip),
            ("rule_id", &args.rule),
            ("category", &args.category),
            ("type", &args.kind),
            ("key_id", &args.key),
            ("user_id", &args.user),
        ] {
            if let Some(v) = v {
                q.push((k, v.clone()));
            }
        }
        if let Some(s) = args.severity {
            q.push(("severity", s.as_str().to_string()));
        }
        let (events, next) = admin.events(q, args.limit)?;
        if args.json {
            return print_json(&json!({ "items": events, "next_cursor": next }));
        }
        if events.is_empty() {
            println!("No events.");
            return Ok(());
        }
        print!("{}", events_table(&events));
        if next.is_some() {
            println!(
                "{} event(s) shown, newest first; more match (raise --limit or narrow --since).",
                events.len()
            );
        }
        Ok(())
    })())
}

/// `shield requests`: the access records, filtered.
pub fn requests(args: RequestsArgs, global_config: Option<&Path>) -> i32 {
    finish((|| {
        let admin = Admin::connect(&args.conn, global_config)?;
        let mut q: Vec<(&str, String)> = Vec::new();
        if let Some(s) = args.since {
            q.push(("from", since_rfc3339(s)?));
        }
        for (k, v) in [
            ("ip", &args.ip),
            ("key_id", &args.key),
            ("user_id", &args.user),
            ("model", &args.model),
        ] {
            if let Some(v) = v {
                q.push((k, v.clone()));
            }
        }
        if let Some(v) = args.verdict {
            q.push(("verdict", v.as_str().to_string()));
        }
        if let Some(s) = args.status {
            q.push(("status", s.to_string()));
        }
        let (rows, next) = admin.paged(&["admin", "requests"], q, args.limit)?;
        if args.json {
            return print_json(&json!({ "items": rows, "next_cursor": next }));
        }
        if rows.is_empty() {
            println!("No requests.");
            return Ok(());
        }
        print!("{}", requests_table(&rows));
        if next.is_some() {
            println!(
                "{} request(s) shown, newest first; more match (raise --limit or narrow --since).",
                rows.len()
            );
        }
        Ok(())
    })())
}

/// `shield reload`: `POST /admin/reload`; exit code 1 when the running
/// Shield rejected the new configuration.
pub fn reload(args: ReloadArgs, global_config: Option<&Path>) -> i32 {
    finish((|| {
        let admin = Admin::connect(&args.conn, global_config).map_err(|e| {
            if args.conn.url.is_some() {
                return e;
            }
            e.context(
                "nothing was sent: the running Shield keeps its configuration. Fix the file \
                 and run `shield reload` again (with --url <admin URL> the running Shield \
                 checks the file and reports what is wrong)",
            )
        })?;
        let (status, v) = admin.post_report(&["admin", "reload"], &json!({}))?;
        let applied = status == 200 && v["outcome"] == "applied";
        if args.json {
            print_json(&v)?;
        } else if applied {
            print!("{}", reload_text(&v));
        }
        if applied {
            return Ok(());
        }
        if args.json {
            bail!("the configuration was NOT reloaded");
        }
        bail!(
            "the configuration was NOT reloaded; the running configuration keeps serving.\n{}",
            v["error"].as_str().unwrap_or("no reason given")
        )
    })())
}

/// `shield signout`: `POST /admin/session/end`. A session that had already
/// ended (the API then asks for a code: 401 `otp_required`) is a success.
pub fn signout(args: SignoutArgs, global_config: Option<&Path>) -> i32 {
    finish((|| {
        let admin = Admin::connect(&args.conn, global_config)?;
        let (status, v) = admin.send(
            Method::POST,
            admin.url(&["admin", "session", "end"], &[]),
            Some(&json!({})),
            &[401],
        )?;
        if status == 401 && v["error"] != "otp_required" {
            bail!("the admin API refused the token (401): nothing was ended");
        }
        if args.json {
            return print_json(&v);
        }
        println!("{}", signout_text(status, &v));
        Ok(())
    })())
}

/// The text answer of `shield signout`.
fn signout_text(status: u16, v: &Value) -> &'static str {
    match (status, v["ended"].as_bool()) {
        (401, _) => "The second-factor session had already ended: the next command needs a one-time code.",
        (_, Some(true)) => "Second-factor session ended: the next command needs a new one-time code.",
        _ => "No second-factor session was open for this token from this address (a token without a one-time code has none).",
    }
}

/// The text report of an applied reload.
fn reload_text(v: &Value) -> String {
    let list = |k: &str| -> Vec<String> {
        v[k].as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(|s| cell(s, 200))
                    .collect()
            })
            .unwrap_or_default()
    };
    let (applied, restart, warnings) =
        (list("applied"), list("restart_required"), list("warnings"));
    let mut out = format!(
        "Configuration reloaded from {} ({} ms).\n",
        cell(v["config"].as_str().unwrap_or("?"), 300),
        v["duration_ms"].as_u64().unwrap_or(0)
    );
    if applied.is_empty() {
        out.push_str("No setting changed (certificate and key files were re-read).\n");
    } else {
        out.push_str(&format!(
            "Applied ({}): {}\n",
            applied.len(),
            applied.join(", ")
        ));
    }
    if !restart.is_empty() {
        out.push_str(&format!(
            "Restart required ({}): {}\n  These changed in the file but keep their running value \
             until Shield is restarted.\n",
            restart.len(),
            restart.join(", ")
        ));
    }
    for w in warnings {
        out.push_str(&format!("Warning: {w}\n"));
    }
    out
}

fn print_json(v: &Value) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}

fn items(v: &Value) -> &[Value] {
    v["items"].as_array().map_or(&[], Vec::as_slice)
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

/// A note / reason: not blank, at most [`MAX_NOTE`] characters.
fn check_text(flag: &str, s: &str) -> anyhow::Result<String> {
    let s = s.trim();
    if s.is_empty() {
        bail!("{flag} must not be empty: it is kept as the reason for the change");
    }
    if s.chars().count() > MAX_NOTE {
        bail!("{flag} is longer than {MAX_NOTE} characters");
    }
    Ok(s.to_string())
}

// ------------------------------------------------------------------ targets

/// A principal given on the command line.
#[derive(Debug, Clone, PartialEq)]
struct Target {
    /// As given (the IP not aggregated): used for the event filter and
    /// sent to the admin API, which aggregates IPv6 itself.
    principal: Principal,
    /// IPs: the block bucket (IPv6 aggregated like the block list does).
    bucket: Option<IpAddr>,
}

impl Target {
    /// `ip:..`, `key:..`, `user:..`, a bare IP, or the block-history forms
    /// `unauth-ip:<ip>` / `key-ip:<ip>/<key>`.
    fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        let bare = s.trim_start_matches('[').trim_end_matches(']');
        let principal = if let Ok(ip) = bare.parse::<IpAddr>() {
            Principal::Ip(ip)
        } else if let Some(ip) = s.strip_prefix(shield_block::UNAUTH_IP_PREFIX) {
            Principal::Ip(
                ip.parse()
                    .map_err(|_| anyhow!("invalid target {s:?}: bad IP address"))?,
            )
        } else if let Some((_, key)) = s
            .strip_prefix(shield_block::KEY_FROM_IP_PREFIX)
            .and_then(|r| r.split_once('/'))
            .filter(|(_, k)| !k.is_empty())
        {
            Principal::Key(key.to_string())
        } else {
            s.parse::<Principal>().map_err(|_| {
                anyhow!(
                    "invalid target {s:?}: use ip:<address>, key:<id>, user:<id> or a bare IP \
                     address"
                )
            })?
        };
        let principal = match principal {
            Principal::Ip(ip) => Principal::Ip(ip.to_canonical()),
            p => p,
        };
        let bucket = match &principal {
            Principal::Ip(ip) => Some(shield_block::aggregate_ip(
                *ip,
                shield_block::DEFAULT_IPV6_PREFIX,
            )),
            _ => None,
        };
        Ok(Self { principal, bucket })
    }

    /// The canonical principal of the block list.
    fn block_key(&self) -> String {
        match self.bucket {
            Some(ip) => Principal::Ip(ip).to_string(),
            None => self.principal.to_string(),
        }
    }

    /// An active-block entry applies to this target: the principal itself
    /// (any scope), or for an IP also a key blocked from that IP.
    fn covers(&self, entry: &Value) -> bool {
        if str_of(entry, "target") == self.block_key() {
            return true;
        }
        match self.bucket {
            Some(b) => entry["ip"]
                .as_str()
                .and_then(|ip| ip.parse::<IpAddr>().ok())
                .is_some_and(|ip| ip == b),
            None => false,
        }
    }

    /// `block_history` targets to look up.
    fn history_keys(&self) -> Vec<String> {
        let mut keys = vec![self.block_key()];
        if let Some(ip) = self.bucket {
            keys.push(format!("{}{ip}", shield_block::UNAUTH_IP_PREFIX));
        }
        keys
    }

    /// The `/admin/events` filter for this principal.
    fn event_filter(&self) -> (&'static str, String) {
        match &self.principal {
            Principal::Ip(ip) => ("ip", ip.to_string()),
            Principal::Key(k) => ("key_id", k.clone()),
            Principal::User(u) => ("user_id", u.clone()),
        }
    }
}

/// `req_<32 hex>` from the `x-request-id` header value (a UUID), its
/// simple form, or the stored form.
fn normalize_request_id(s: &str) -> anyhow::Result<String> {
    let t = s.trim();
    let hex: String = t
        .strip_prefix("req_")
        .unwrap_or(t)
        .chars()
        .filter(|c| *c != '-')
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.len() == 32 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(format!("req_{hex}"))
    } else {
        bail!(
            "invalid request id {t:?}: expected the x-request-id value (a UUID) or req_<32 hex \
             digits>"
        )
    }
}

// ------------------------------------------------------------------ time

fn now() -> UtcDateTime {
    UtcDateTime::now()
}

/// Seconds from `30s`, `15m`, `24h`, `7d`, `2w`, combinations such as
/// `1h30m`, or a plain number of seconds.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let bad = || format!("invalid duration {s:?}: use e.g. 90s, 30m, 24h, 7d or 1h30m");
    let total = if let Ok(n) = s.parse::<u64>() {
        n
    } else {
        let (mut total, mut num, mut any) = (0u64, String::new(), false);
        for c in s.chars() {
            if c.is_ascii_digit() {
                num.push(c);
                continue;
            }
            let unit: u64 = match c {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                'w' => 604_800,
                _ => return Err(bad()),
            };
            let n: u64 = num.parse().map_err(|_| bad())?;
            num.clear();
            total = n
                .checked_mul(unit)
                .and_then(|v| total.checked_add(v))
                .ok_or_else(bad)?;
            any = true;
        }
        if !any || !num.is_empty() {
            return Err(bad());
        }
        total
    };
    if total == 0 {
        return Err(format!("invalid duration {s:?}: must be greater than 0"));
    }
    Ok(total)
}

fn parse_time(s: &str) -> Result<UtcDateTime, String> {
    datetime::parse_rfc3339(s.trim())
        .map_err(|e| format!("invalid time {s:?} ({e}): use RFC 3339, e.g. 2026-12-31T00:00:00Z"))
}

/// RFC 3339 text of `now - secs`.
fn since_rfc3339(secs: u64) -> anyhow::Result<String> {
    let secs = i64::try_from(secs).context("--since is too long")?;
    Ok(datetime::format_rfc3339(datetime::saturating_sub(
        now(),
        SignedDuration::seconds(secs),
    )))
}

/// `2026-12-08 10:00:00` (UTC) of an RFC 3339 text; the text itself when
/// it does not parse.
fn short_time(s: &str) -> String {
    match datetime::parse_rfc3339(s) {
        Ok(t) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        ),
        Err(_) => s.to_string(),
    }
}

/// `1d2h`, `23h59m`, `5m`, `40s`.
fn human_secs(secs: u64) -> String {
    let (d, h, m, s) = (
        secs / 86_400,
        secs % 86_400 / 3600,
        secs % 3600 / 60,
        secs % 60,
    );
    match (d, h, m) {
        (0, 0, 0) => format!("{s}s"),
        (0, 0, m) => format!("{m}m"),
        (0, h, 0) => format!("{h}h"),
        (0, h, m) => format!("{h}h{m}m"),
        (d, 0, _) => format!("{d}d"),
        (d, h, _) => format!("{d}d{h}h"),
    }
}

/// `2026-12-08 12:00:00 UTC (in 1h59m)` / `... (expired)`.
fn until_text(until: &str, now: UtcDateTime) -> String {
    let Ok(t) = datetime::parse_rfc3339(until) else {
        return until.to_string();
    };
    let left = (t - now).whole_seconds();
    let rel = if left > 0 {
        format!("in {}", human_secs(left as u64))
    } else {
        "expired".into()
    };
    format!("{} UTC ({rel})", short_time(until))
}

// ------------------------------------------------------------------ output

/// `scope all, level 2, until ... (in 1h), 3 strikes`.
fn block_summary(e: &Value, now: UtcDateTime) -> String {
    let until = match e["until"].as_str() {
        Some(u) => format!("until {}", until_text(u, now)),
        None => "indefinite".into(),
    };
    format!(
        "scope {}, level {}, {until}, {} strike(s)",
        scope_text(e),
        e["level"].as_u64().unwrap_or(0),
        e["strike_count"].as_u64().unwrap_or(0)
    )
}

fn scope_text(e: &Value) -> String {
    match str_of(e, "scope") {
        "key_from_ip" => format!("key from {}", str_of(e, "ip")),
        "" => "-".into(),
        s => s.to_string(),
    }
}

/// Left-aligned columns, two spaces apart; the last column is not padded.
fn table(header: &[&str], rows: &[Vec<String>]) -> String {
    let mut width: Vec<usize> = header.iter().map(|h| h.chars().count()).collect();
    for r in rows {
        for (w, c) in width.iter_mut().zip(r) {
            *w = (*w).max(c.chars().count());
        }
    }
    let mut out = String::new();
    let mut line = |cells: Vec<&str>| {
        let n = cells.len();
        let mut l = String::new();
        for (i, c) in cells.into_iter().enumerate() {
            l.push_str(c);
            if i + 1 < n {
                let pad = width[i].saturating_sub(c.chars().count()) + 2;
                l.extend(std::iter::repeat_n(' ', pad));
            }
        }
        out.push_str(l.trim_end());
        out.push('\n');
    };
    line(header.to_vec());
    for r in rows {
        line(r.iter().map(String::as_str).collect());
    }
    out
}

/// A character that must not reach the terminal: controls (escape
/// sequences, new lines), bidi overrides / isolates and zero-width
/// characters (they reorder or hide text).
fn unsafe_char(c: char) -> bool {
    shield_history::record::is_unsafe_display_char(c)
}

/// A table cell: `-` when empty, unsafe characters replaced (values can
/// come from clients), at most `max` characters.
fn cell(s: &str, max: usize) -> String {
    if s.is_empty() {
        return "-".into();
    }
    let clean: String = s
        .chars()
        .map(|c| if unsafe_char(c) { ' ' } else { c })
        .collect();
    if clean.chars().count() > max {
        let mut t: String = clean.chars().take(max.saturating_sub(3)).collect();
        t.push_str("...");
        t
    } else {
        clean
    }
}

/// `s` as one shell word for a suggested command line.
fn shell_arg(s: &str) -> String {
    let safe = |c: char| c.is_ascii_alphanumeric() || ":._@/+-".contains(c);
    if !s.is_empty() && s.chars().all(safe) {
        s.to_string()
    } else {
        let clean: String = s
            .chars()
            .map(|c| if unsafe_char(c) { ' ' } else { c })
            .collect();
        format!("'{}'", clean.replace('\'', "'\\''"))
    }
}

fn opt_cell(v: &Value, k: &str, max: usize) -> String {
    match &v[k] {
        Value::String(s) => cell(s, max),
        Value::Number(n) => n.to_string(),
        _ => "-".into(),
    }
}

fn blocks_table(entries: &[Value], now: UtcDateTime) -> String {
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                cell(str_of(e, "target"), 80),
                scope_text(e),
                opt_cell(e, "level", 4),
                match e["until"].as_str() {
                    Some(u) => until_text(u, now),
                    None => "indefinite".into(),
                },
                opt_cell(e, "strike_count", 6),
            ]
        })
        .collect();
    table(&["TARGET", "SCOPE", "LEVEL", "UNTIL", "STRIKES"], &rows)
}

fn history_table(rows: &[Value]) -> String {
    let rows: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                short_time(str_of(r, "ts")),
                cell(str_of(r, "action"), 12),
                cell(str_of(r, "target"), 60),
                opt_cell(r, "level", 4),
                r["until"].as_str().map_or_else(|| "-".into(), short_time),
                cell(str_of(r, "actor"), 24),
                cell(str_of(r, "note"), REASON_WIDTH),
            ]
        })
        .collect();
    table(
        &[
            "TIME (UTC)",
            "ACTION",
            "TARGET",
            "LEVEL",
            "UNTIL",
            "BY",
            "NOTE",
        ],
        &rows,
    )
}

/// The rule of an event, else `[type]` (quarantine / release events have
/// no rule).
fn rule_cell(e: &Value) -> String {
    match e["rule_id"].as_str() {
        Some(r) if !r.is_empty() => cell(r, 40),
        _ => format!("[{}]", cell(str_of(e, "type"), 40)),
    }
}

fn reason_cell(e: &Value) -> String {
    let r = e["reason_text"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| e["summary"].as_str())
        .unwrap_or("");
    cell(r, REASON_WIDTH)
}

/// `shield why <target>`: the principal is known, so no client column.
fn why_table(events: &[Value]) -> String {
    let rows: Vec<Vec<String>> = events
        .iter()
        .map(|e| {
            vec![
                short_time(str_of(e, "ts")),
                rule_cell(e),
                opt_cell(e, "category", 32),
                opt_cell(e, "severity", 10),
                opt_cell(e, "action", 16),
                opt_cell(e, "request_id", 40),
                reason_cell(e),
            ]
        })
        .collect();
    table(
        &[
            "TIME (UTC)",
            "RULE",
            "CATEGORY",
            "SEVERITY",
            "ACTION",
            "REQUEST",
            "REASON",
        ],
        &rows,
    )
}

fn client_cell(e: &Value) -> String {
    let ip = e["client_ip"]
        .as_str()
        .or_else(|| e["peer_ip"].as_str())
        .unwrap_or("-");
    let who = match (e["key_id"].as_str(), e["user_id"].as_str()) {
        (_, Some(u)) => format!(" user:{u}"),
        (Some(k), None) => format!(" key:{k}"),
        (None, None) => String::new(),
    };
    cell(&format!("{ip}{who}"), 60)
}

fn events_table(events: &[Value]) -> String {
    let rows: Vec<Vec<String>> = events
        .iter()
        .map(|e| {
            vec![
                short_time(str_of(e, "ts")),
                opt_cell(e, "type", 32),
                opt_cell(e, "severity", 10),
                opt_cell(e, "action", 16),
                opt_cell(e, "rule_id", 40),
                client_cell(e),
                opt_cell(e, "request_id", 40),
                reason_cell(e),
            ]
        })
        .collect();
    table(
        &[
            "TIME (UTC)",
            "TYPE",
            "SEVERITY",
            "ACTION",
            "RULE",
            "CLIENT",
            "REQUEST",
            "REASON",
        ],
        &rows,
    )
}

/// `in/out` tokens of an access record (`-` for an unknown side).
fn tokens_cell(r: &Value) -> String {
    let n = |k: &str| {
        r[k].as_u64()
            .map_or_else(|| "-".to_string(), |n| n.to_string())
    };
    match (r["prompt_tokens"].as_u64(), r["completion_tokens"].as_u64()) {
        (None, None) => "-".into(),
        _ => format!("{}/{}", n("prompt_tokens"), n("completion_tokens")),
    }
}

fn requests_table(rows: &[Value]) -> String {
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|r| {
            vec![
                short_time(str_of(r, "ts")),
                opt_cell(r, "verdict", 8),
                opt_cell(r, "status", 4),
                client_cell(r),
                opt_cell(r, "model", 40),
                opt_cell(r, "path", 40),
                tokens_cell(r),
                opt_cell(r, "latency_ms", 12),
                opt_cell(r, "request_id", 40),
            ]
        })
        .collect();
    table(
        &[
            "TIME (UTC)",
            "VERDICT",
            "STATUS",
            "CLIENT",
            "MODEL",
            "PATH",
            "TOKENS IN/OUT",
            "MS",
            "REQUEST",
        ],
        &cells,
    )
}

// ------------------------------------------------------------------ client

/// The admin token; never printed (`Debug` is redacted).
struct Token(String);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(<redacted>)")
    }
}

/// What the TLS handshake ran into (for the error message).
#[derive(Debug, Default)]
struct TlsTrace {
    /// The server asked for a client certificate and none was configured.
    cert_requested: AtomicBool,
    /// The server's certificate is not the pinned `admin.tls.cert`.
    pin_mismatch: AtomicBool,
}

/// How the admin listener's certificate is checked.
enum Trust {
    /// Exactly this certificate (`admin.tls.cert`).
    Pin(CertificateDer<'static>),
    /// Chains to these roots (`--ca`) and names the URL's host.
    Roots(rustls::RootCertStore),
    /// The operating system's trust store (rustls-platform-verifier:
    /// ca-certificates on Linux, the keychain on macOS) and the URL's host
    /// (`--url https://..` without `admin.tls` in the config).
    Public,
    /// Not checked (`--insecure`).
    Any,
}

/// A connection to the admin API.
struct Admin {
    rt: tokio::runtime::Runtime,
    client: reqwest::Client,
    base: Url,
    token: Token,
    /// For error messages.
    config_path: PathBuf,
    token_source: String,
    /// `Some(id)` when the token's hash is one of `admin.tokens`, `None`
    /// when it is none of them; unknown without a loaded config.
    token_match: Option<Option<String>>,
    /// `expires_at` of the matching configured token when it has passed.
    token_expired: Option<String>,
    pin_path: Option<PathBuf>,
    /// Why the `admin.tls.cert` of an implicit `./shield.yaml` was not
    /// taken as the pin for `--url` (others can change that file).
    unused_pin: Option<String>,
    has_identity: bool,
    /// The certificate is verified against `--ca`.
    verify_ca: bool,
    /// The certificate is verified against the OS trust store.
    system_trust: bool,
    trace: Arc<TlsTrace>,
    timeout: u64,
    /// The one-time code (`--otp` / `SHIELD_ADMIN_OTP`), 6 digits.
    otp: Option<String>,
    /// The code has not been sent yet: it goes with the first request only
    /// (a second use would be refused as a replay).
    otp_pending: AtomicBool,
    /// `admin.mfa.session_minutes` of the loaded config (for hints).
    mfa_session_minutes: Option<u32>,
}

impl Admin {
    fn connect(conn: &Conn, global_config: Option<&Path>) -> anyhow::Result<Self> {
        let flag = conn.config.as_deref().or(global_config);
        let config_path = crate::setup::resolve_config_path(flag);
        // A config found in the current directory must be one nobody else
        // can change (see the module docs) before the env token goes to
        // its `listen.admin`, and before its `admin.tls` decides how the
        // certificate of `--url` is verified. Its text is read from the
        // checked file.
        let mut untrusted = None;
        let loaded = if implicit_cwd_config(flag, &config_path)
            && (conn.url.is_some() || env_token().is_some())
        {
            match read_cwd_config(&config_path) {
                Ok((_, Some(why))) if conn.url.is_none() => {
                    return Err(cwd_config_refusal(&config_path, &why))
                }
                Ok((text, why)) => {
                    untrusted = why;
                    parse_config(&config_path, &text)
                }
                Err(source) => Err(config_read_error(&config_path, source)),
            }
        } else {
            load_config(&config_path)
        };
        let cfg = match loaded {
            Ok(c) => Some(c),
            // The URL is given: the config is only needed for the token file.
            Err(_) if conn.url.is_some() => None,
            Err(e) => return Err(e),
        };
        let (base, tls_cfg) = admin_url(conn, cfg.as_ref(), &config_path)?;
        // `--url` with an implicit config others can change: the file names
        // no certificate to trust (it still explains a refused token).
        let unused_pin = untrusted.filter(|_| tls_cfg.is_some());
        let tls_cfg = tls_cfg.filter(|_| unused_pin.is_none());
        let otp = otp_code(conn.otp.as_deref(), std::env::var(OTP_ENV).ok().as_deref())?;
        let (token, token_source) = read_token(&config_path)?;
        let matched = cfg.as_ref().map(|c| {
            let h = shield_proxy::hash_key(&token.0);
            c.admin
                .tokens
                .iter()
                .find(|t| t.sha256.trim().eq_ignore_ascii_case(&h))
        });
        let token_match = matched.map(|t| t.map(|t| t.id.clone()));
        // An expired token is answered like an unknown one (401).
        let token_expired = matched
            .flatten()
            .and_then(|t| t.expires_at)
            .filter(|at| *at <= now())
            .map(datetime::format_rfc3339);
        let timeout = conn.timeout.max(1);
        let trace = Arc::new(TlsTrace::default());
        let identity = match (&conn.client_cert, &conn.client_key) {
            (Some(c), Some(k)) => Some((c.as_path(), k.as_path())),
            _ => None,
        };
        let https = base.scheme() == "https";
        let mut pin_path = None;
        let trust = if !https || conn.insecure {
            Trust::Any
        } else if let Some(ca) = &conn.ca {
            Trust::Roots(read_roots(ca)?)
        } else if let Some(t) = tls_cfg {
            let leaf = CertificateDer::pem_file_iter(&t.cert)
                .ok()
                .and_then(|mut it| it.next())
                .and_then(Result::ok)
                .ok_or_else(|| {
                    anyhow!(
                        "cannot read the admin certificate {} (admin.tls.cert) to verify the admin \
                         listener: run this as a user who can read it, or pass --ca <CA.pem> \
                         (or --insecure)",
                        t.cert.display()
                    )
                })?;
            pin_path = Some(t.cert.clone());
            Trust::Pin(leaf)
        } else {
            Trust::Public
        };
        let client = build_client(&trust, identity, &trace, Duration::from_secs(timeout))?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok(Self {
            rt,
            client,
            base,
            token,
            config_path,
            token_source,
            token_match,
            token_expired,
            pin_path,
            unused_pin,
            has_identity: identity.is_some(),
            verify_ca: matches!(trust, Trust::Roots(_)),
            system_trust: matches!(trust, Trust::Public),
            trace,
            timeout,
            otp_pending: AtomicBool::new(otp.is_some()),
            otp,
            mfa_session_minutes: cfg.as_ref().map(|c| c.admin.mfa.session_minutes),
        })
    }

    /// `base` + path segments (each percent-encoded) + query.
    fn url(&self, segments: &[&str], query: &[(&str, String)]) -> Url {
        let mut u = self.base.clone();
        if let Ok(mut p) = u.path_segments_mut() {
            p.pop_if_empty().extend(segments);
        }
        if !query.is_empty() {
            let mut q = u.query_pairs_mut();
            for (k, v) in query {
                q.append_pair(k, v);
            }
        }
        u
    }

    fn get(&self, segments: &[&str], query: &[(&str, String)]) -> anyhow::Result<Value> {
        self.call(Method::GET, self.url(segments, query), None)
    }

    fn post(&self, segments: &[&str], body: &Value) -> anyhow::Result<Value> {
        self.call(Method::POST, self.url(segments, &[]), Some(body))
    }

    /// A POST whose 422 answer carries a report too (`/admin/reload`):
    /// `(status, body)` for 2xx and 422, an explained error otherwise.
    fn post_report(&self, segments: &[&str], body: &Value) -> anyhow::Result<(u16, Value)> {
        self.send(Method::POST, self.url(segments, &[]), Some(body), &[422])
    }

    /// Up to `limit` events (newest first), paging through the admin API;
    /// returns them with the cursor of the rest, if any.
    fn events(
        &self,
        filter: Vec<(&str, String)>,
        limit: u32,
    ) -> anyhow::Result<(Vec<Value>, Option<String>)> {
        self.paged(&["admin", "events"], filter, limit)
    }

    /// Up to `limit` items (newest first) of a paged admin list
    /// (`{"items": [...], "next_cursor": ...}`), with the cursor of the
    /// rest, if any.
    fn paged(
        &self,
        segments: &[&str],
        filter: Vec<(&str, String)>,
        limit: u32,
    ) -> anyhow::Result<(Vec<Value>, Option<String>)> {
        let limit = limit.clamp(1, MAX_EVENTS) as usize;
        let mut out: Vec<Value> = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut q = filter.clone();
            let want = (limit - out.len()).min(PAGE as usize);
            q.push(("limit", want.to_string()));
            if let Some(c) = &cursor {
                q.push(("cursor", c.clone()));
            }
            let v = self.get(segments, &q)?;
            out.extend(items(&v).iter().cloned());
            cursor = v["next_cursor"].as_str().map(str::to_string);
            if cursor.is_none() || out.len() >= limit {
                return Ok((out, cursor));
            }
        }
    }

    fn call(&self, method: Method, url: Url, body: Option<&Value>) -> anyhow::Result<Value> {
        self.send(method, url, body, &[]).map(|(_, v)| v)
    }

    /// Sends one request; `(status, JSON body)` for 2xx and the `also`
    /// statuses, an explained error for the rest.
    fn send(
        &self,
        method: Method,
        url: Url,
        body: Option<&Value>,
        also: &[u16],
    ) -> anyhow::Result<(u16, Value)> {
        self.rt.block_on(async {
            let mut req = self
                .client
                .request(method, url.clone())
                .bearer_auth(&self.token.0)
                .header(reqwest::header::ACCEPT, "application/json");
            if let Some(b) = body {
                req = req.json(b);
            }
            let otp = self
                .otp
                .as_deref()
                .filter(|_| self.otp_pending.load(Ordering::Relaxed));
            if let Some(code) = otp {
                req = req.header(OTP_HEADER, code);
            }
            let resp = req.send().await.map_err(|e| self.transport_error(&e))?;
            // Answered: the code was used (or refused); never send it again.
            self.otp_pending.store(false, Ordering::Relaxed);
            let status = resp.status().as_u16();
            let retry_after = resp
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string);
            let text = resp.text().await.map_err(|e| self.transport_error(&e))?;
            let parsed = serde_json::from_str::<Value>(&text);
            if (200..300).contains(&status) && parsed.is_err() && !text.trim().is_empty() {
                // Another program on the admin port (a web server, a
                // proxy): its page must not read as "nothing found".
                return Err(anyhow!(
                    "the admin API at {} answered HTTP {status} with something that is not JSON \
                     (the admin API answers JSON): another program may be listening there. Check \
                     listen.admin in {} and what listens on that port",
                    self.base,
                    self.config_path.display()
                ));
            }
            let v: Value = parsed.unwrap_or(Value::Null);
            if (200..300).contains(&status) || also.contains(&status) {
                return Ok((status, v));
            }
            Err(self.status_error(status, &v, retry_after.as_deref()))
        })
    }

    /// A non-2xx answer, explained.
    fn status_error(&self, status: u16, v: &Value, retry_after: Option<&str>) -> anyhow::Error {
        let msg = v["error"].as_str().unwrap_or("");
        let cfg = self.config_path.display();
        match status {
            401 if msg.starts_with("otp_") => anyhow!(
                "{}",
                otp_hint(
                    msg,
                    &self.token_source,
                    self.otp.is_some(),
                    self.mfa_session_minutes
                )
            ),
            401 => {
                let hint = match &self.token_match {
                    Some(Some(id)) if self.token_expired.is_some() => format!(
                        "; it matches admin.tokens id {id:?} in {cfg}, which expired at {}: \
                         issue a new token (`shield --hash-key`), replace the entry and its \
                         expires_at, run `shield reload` (or SIGHUP) and update the token file",
                        self.token_expired.as_deref().unwrap_or_default()
                    ),
                    Some(None) => format!(
                        "; its SHA-256 matches none of admin.tokens in {cfg} (`shield --hash-key` \
                         prints a token's hash)"
                    ),
                    Some(Some(id)) => format!(
                        "; it matches admin.tokens id {id:?} in {cfg}, so the running Shield uses \
                         another configuration or was not restarted after the token changed"
                    ),
                    None => String::new(),
                };
                anyhow!(
                    "the admin API rejected the admin token from {} (401 unauthorized){hint}. \
                     Repeated failures lock this address out of the admin API for a while",
                    self.token_source
                )
            }
            403 => match v["reason"].as_str().unwrap_or("") {
                "host_not_allowed" => anyhow!(
                    "the admin API refused the Host header of {} (403 host_not_allowed): use an IP \
                     address in --url, or add the name to admin.allowed_hosts",
                    self.base
                ),
                "client_certificate_not_allowed" => anyhow!(
                    "the admin API refused the client certificate (403): its identity is not in \
                     admin.tls.client_allowed_identities"
                ),
                "insufficient_role" => anyhow!(
                    "the admin token from {} has role {:?}, but this needs role {:?} or higher \
                     (403 insufficient_role; roles: auditor < operator < admin). Use a token with \
                     that role, or ask an administrator to change admin.tokens",
                    self.token_source,
                    v["role"].as_str().unwrap_or("?"),
                    v["required_role"].as_str().unwrap_or("?")
                ),
                "ip_not_allowed" => anyhow!(
                    "the admin API refused this machine's address (403 ip_not_allowed): it is not \
                     in admin.allowed_ips"
                ),
                "token_ip_not_allowed" => anyhow!(
                    "the admin token from {} may not be used from this machine's address (403 \
                     token_ip_not_allowed): it is not in the token's allowed_ips in admin.tokens",
                    self.token_source
                ),
                r => anyhow!(
                    "the admin API refused the request (403{}{})",
                    if r.is_empty() { "" } else { " " },
                    r
                ),
            },
            404 => anyhow!("{}", if msg.is_empty() { "not found" } else { msg }),
            429 => anyhow!("{}", lockout_hint(v, retry_after, &self.token_source)),
            503 => anyhow!("the admin API cannot do this now (503): {msg}"),
            s => anyhow!(
                "the admin API answered HTTP {s}{}{msg}",
                if msg.is_empty() { "" } else { ": " }
            ),
        }
    }

    /// A transport failure (no HTTP answer), explained.
    fn transport_error(&self, e: &reqwest::Error) -> anyhow::Error {
        let url = &self.base;
        if self.trace.pin_mismatch.load(Ordering::Relaxed) {
            let pin = self
                .pin_path
                .as_ref()
                .map_or_else(String::new, |p| format!(" ({})", p.display()));
            return anyhow!(
                "the admin listener at {url} presented a certificate other than admin.tls.cert{pin}. \
                 If the certificate file was replaced, the running Shield presents the old one \
                 until it reloads: send it SIGHUP (systemctl reload shield) or restart it; \
                 otherwise another program holds this port. --ca <CA.pem> verifies against a CA \
                 instead"
            );
        }
        if self.trace.cert_requested.load(Ordering::Relaxed) && !self.has_identity {
            return anyhow!(
                "the admin listener at {url} requires a client certificate (admin.tls.client_ca): \
                 pass --client-cert <PEM> and --client-key <PEM>"
            );
        }
        if io_kind(e) == Some(std::io::ErrorKind::ConnectionRefused) {
            let docker = if in_container() {
                ""
            } else {
                "\nIn Docker the admin port is not published: run the command inside the \
                 container, e.g. `docker compose exec shield shield blocks`."
            };
            return anyhow!(
                "cannot connect to the admin API at {url}: connection refused.\nIs Shield running \
                 with {}? (systemctl status shield / docker compose ps) If it is, its log says why \
                 the admin API did not start (\"admin API is NOT started\").{docker}",
                self.config_path.display()
            );
        }
        match rustls_error(e) {
            Some(rustls::Error::AlertReceived(alert)) if self.has_identity => {
                return anyhow!(
                    "the admin listener at {url} rejected the client certificate ({alert:?}): it \
                     must be issued by admin.tls.client_ca and not be expired"
                );
            }
            Some(rustls::Error::InvalidCertificate(why)) if self.verify_ca => {
                return anyhow!(
                    "the admin certificate at {url} does not verify against --ca ({why}). --ca \
                     also checks the host name in the URL; without --ca the configured \
                     admin.tls.cert is required instead"
                );
            }
            Some(rustls::Error::InvalidCertificate(why)) if self.system_trust => {
                let unused = self.unused_pin.as_ref().map_or_else(String::new, |reason| {
                    format!(
                        "\nThe admin.tls.cert named by ./{} was not used: that file was picked \
                         up from the current directory (no --config, no {}, no \
                         /etc/shield/shield.yaml), and {reason}. Whoever can change it could \
                         name their own certificate. If it is your config, name it explicitly \
                         (--config ./{})",
                        self.config_path.display(),
                        crate::setup::CONFIG_ENV,
                        self.config_path.display()
                    )
                });
                return anyhow!(
                    "the admin certificate at {url} is not trusted by this system's certificate \
                     store ({why}). Pass --ca <CA.pem> (the CA that issued it), or --config with \
                     admin.tls set so the configured admin.tls.cert is pinned, or --insecure{unused}"
                );
            }
            _ => {}
        }
        if e.is_timeout() {
            return anyhow!(
                "the admin API at {url} did not answer within {}s (--timeout)",
                self.timeout
            );
        }
        let detail = error_chain(e);
        if url.scheme() == "http" && !e.is_connect() {
            anyhow!(
                "request to the admin API at {url} failed: {detail}. If the admin listener uses \
                 TLS, enable admin.tls in the config or pass --url https://..."
            )
        } else {
            anyhow!("request to the admin API at {url} failed: {detail}")
        }
    }
}

/// The config, also when a `${VAR}` it references is not set in this
/// shell (e.g. `sudo shield ...` without the service's environment): the
/// admin settings rarely use variables, so missing ones are replaced by a
/// placeholder for this read.
fn load_config(path: &Path) -> anyhow::Result<Config> {
    let text = crate::fsafe::read_to_string_limited(path, crate::fsafe::MAX_CONFIG_BYTES)
        .map_err(|e| config_read_error(path, e))?;
    parse_config(path, &text)
}

/// [`load_config`] of text already read from `path`.
fn parse_config(path: &Path, text: &str) -> anyhow::Result<Config> {
    const PLACEHOLDER: &str = "unset-in-this-shell-for-shield-admin-commands";
    match crate::fsafe::parse_config(text) {
        Ok(c) => Ok(c),
        Err(e @ shield_config::ConfigError::Env(_)) => crate::fsafe::parse_config_with(text, |k| {
            Some(std::env::var(k).unwrap_or_else(|_| PLACEHOLDER.into()))
        })
        .map_err(|_| anyhow!("loading {}: {e}", path.display())),
        Err(e) => Err(anyhow!("loading {}: {e}", path.display())),
    }
}

fn config_read_error(path: &Path, source: std::io::Error) -> anyhow::Error {
    let e = shield_config::ConfigError::Io {
        path: path.display().to_string(),
        source,
    };
    anyhow!("loading {}: {e}", path.display())
}

/// `resolved` is the last-resort `./shield.yaml` of
/// [`crate::setup::resolve_config_path`]: no `--config`, no
/// `SHIELD_CONFIG`, no `/etc/shield/shield.yaml`.
pub(crate) fn implicit_cwd_config(flag: Option<&Path>, resolved: &Path) -> bool {
    flag.is_none()
        && std::env::var_os(crate::setup::CONFIG_ENV).is_none_or(|v| v.is_empty())
        && resolved == Path::new("shield.yaml")
}

/// Refusal to send `SHIELD_ADMIN_TOKEN` to the admin address of an
/// implicit `./shield.yaml` that others can change (`why`).
fn cwd_config_refusal(path: &Path, why: &str) -> anyhow::Error {
    let name = path.display();
    anyhow!(
        "refusing to send {TOKEN_ENV}: the admin address would come from ./{name}, which was \
         picked up from the current directory (no --config, no {}, no \
         /etc/shield/shield.yaml), and {why}. Whoever can change that file could point \
         listen.admin at their own server and collect the token. If it is your config, name it \
         explicitly (--config ./{name}), or give the admin address with --url <admin URL>",
        crate::setup::CONFIG_ENV
    )
}

/// Reads a config that was picked up from the current directory without
/// being named (`./shield.yaml`) and says why a secret from the
/// environment must not be sent on its strength: `Some(why)` when the
/// file is owned by someone other than this user or root, or group or
/// others can write it, or its directory is owned by someone other than
/// this user or root, or others can write it (sticky or not). The checks
/// use the opened file (`fstat`), and the text is read from that same
/// file, so a swap after the check is not read. A path that is not a
/// regular file is an error. A system without these checks gives
/// `Some(why)` for every such file: what cannot be checked is not trusted.
pub(crate) fn read_cwd_config(path: &Path) -> std::io::Result<(String, Option<String>)> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    // A FIFO in place of the file must not block the command.
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    let f = opts.open(path)?;
    let md = f.metadata()?;
    if !md.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let max = crate::fsafe::MAX_CONFIG_BYTES;
    if md.len() > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("larger than {max} bytes"),
        ));
    }
    let why = untrusted_cwd_config(path, &f)?;
    let mut text = String::new();
    f.take(max + 1).read_to_string(&mut text)?;
    if text.len() as u64 > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("larger than {max} bytes"),
        ));
    }
    Ok((text, why))
}

#[cfg(unix)]
fn untrusted_cwd_config(path: &Path, f: &std::fs::File) -> std::io::Result<Option<String>> {
    use std::os::unix::fs::MetadataExt;
    let me = rustix::process::geteuid().as_raw();
    let md = f.metadata()?;
    if let Some(why) = cwd_file_problem(md.uid(), md.mode(), me) {
        return Ok(Some(why));
    }
    let dir = std::path::absolute(path)?
        .parent()
        .map_or_else(|| PathBuf::from("/"), Path::to_path_buf);
    Ok(match std::fs::metadata(&dir) {
        Ok(d) => cwd_dir_problem(&dir, d.uid(), d.mode(), me),
        Err(e) => Some(format!(
            "its directory {} cannot be checked ({e})",
            dir.display()
        )),
    })
}

/// No owner or mode to check here: the file is never trusted (the caller
/// names it with `--config`, or gives `--url`).
#[cfg(not(unix))]
fn untrusted_cwd_config(_: &Path, _: &std::fs::File) -> std::io::Result<Option<String>> {
    Ok(Some(unchecked_cwd_config()))
}

/// Why an implicit `./shield.yaml` is not trusted on a system where its
/// owner and mode cannot be checked.
#[cfg(any(not(unix), test))]
fn unchecked_cwd_config() -> String {
    "this system has no check of who owns the file and who can write it".into()
}

/// Why a config file owned by `uid` with `mode` cannot be trusted by the
/// user `me` (see [`read_cwd_config`]).
#[cfg(unix)]
fn cwd_file_problem(uid: u32, mode: u32, me: u32) -> Option<String> {
    if uid != me && uid != 0 {
        return Some(format!(
            "it is owned by uid {uid}, not by you (uid {me}) or root"
        ));
    }
    if mode & 0o022 != 0 {
        return Some(format!(
            "it is writable by its group or by others (mode {:04o})",
            mode & 0o7777
        ));
    }
    None
}

/// Why the directory `dir` (owned by `uid`, `mode`) of such a config
/// cannot be trusted by the user `me`. A group-writable directory is
/// accepted (the file itself is checked).
#[cfg(unix)]
fn cwd_dir_problem(dir: &Path, uid: u32, mode: u32, me: u32) -> Option<String> {
    if uid != me && uid != 0 {
        return Some(format!(
            "its directory {} is owned by uid {uid}, not by you (uid {me}) or root",
            dir.display()
        ));
    }
    if mode & 0o002 != 0 {
        return Some(format!(
            "its directory {} is writable by all users (mode {:04o})",
            dir.display(),
            mode & 0o7777
        ));
    }
    None
}

/// The admin base URL and the `admin.tls` section that applies to it.
fn admin_url<'a>(
    conn: &Conn,
    cfg: Option<&'a Config>,
    config_path: &Path,
) -> anyhow::Result<(Url, Option<&'a shield_config::TlsConfig>)> {
    let tls = cfg.and_then(|c| c.admin.tls.as_ref().filter(|t| t.enabled));
    if let Some(u) = &conn.url {
        let url = Url::parse(u.trim()).with_context(|| format!("--url {u:?}"))?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            bail!("--url {u:?}: expected http(s)://<host>:<port>");
        }
        return Ok((url, tls));
    }
    let cfg = cfg.ok_or_else(|| anyhow!("no config at {}", config_path.display()))?;
    let Some(addr) = cfg.listen.admin else {
        bail!(
            "the admin API is disabled: listen.admin is not set in {}. Add `listen: {{ admin: \
             \"127.0.0.1:9000\" }}` and an admin token (`shield init` writes both), then restart \
             Shield",
            config_path.display()
        );
    };
    if let Some((_, why)) = cfg
        .disabled_components()
        .into_iter()
        .find(|(c, _)| *c == "admin")
    {
        bail!("the admin API is not running: {why}");
    }
    let ip = match addr.ip() {
        IpAddr::V4(v) if v.is_unspecified() => IpAddr::from([127, 0, 0, 1]),
        IpAddr::V6(v) if v.is_unspecified() => IpAddr::from([0, 0, 0, 0, 0, 0, 0, 1]),
        ip => ip,
    };
    let host = match ip {
        IpAddr::V6(v) => format!("[{v}]"),
        IpAddr::V4(v) => v.to_string(),
    };
    let scheme = if tls.is_some() { "https" } else { "http" };
    let url = Url::parse(&format!("{scheme}://{host}:{}/", addr.port()))?;
    Ok((url, tls))
}

/// The one-time code: `--otp`, else `SHIELD_ADMIN_OTP` (blank = none),
/// without the spaces authenticator apps show ("123 456"); it must be 6
/// ASCII digits (checked here: a malformed code would count as a failed
/// login at the admin API). Never echoed.
fn otp_code(flag: Option<&str>, env: Option<&str>) -> anyhow::Result<Option<String>> {
    let (raw, from) = match (flag, env) {
        (Some(f), _) => (f, "--otp"),
        (None, Some(e)) if !e.trim().is_empty() => (e, OTP_ENV),
        _ => return Ok(None),
    };
    let code: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        bail!(
            "{from} must be the 6-digit one-time code from the authenticator app (e.g. --otp \
             123456)"
        );
    }
    Ok(Some(code))
}

/// The explanation of a 401 about the second factor (`otp_required`,
/// `otp_invalid`, `otp_unavailable`). Never shows the token or the code.
/// A 429 of the admin API, explained: the one-time codes of this token are
/// locked (`"reason": "otp_locked"`, wrong codes from any address), or this
/// address is locked out (failed authentications from it, or from many
/// other addresses at once when it has not authenticated lately), and how
/// long to wait (`Retry-After`, in seconds).
fn lockout_hint(v: &Value, retry_after: Option<&str>, token_source: &str) -> String {
    let wait = retry_after
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .map_or_else(|| "a minute".to_string(), |s| format!("{s} s"));
    match v["reason"].as_str() {
        Some("otp_locked") => format!(
            "the admin API refuses one-time codes for the admin token from {token_source} for \
             now (429 otp_locked): too many wrong or reused codes were entered for this token, \
             from any address. Wait {wait} (Retry-After), then run the command again with the \
             next code; the lock doubles if it happens again (at most 15 minutes). Other tokens \
             and open sessions are not affected. If nobody here entered those codes, someone else \
             has this token: replace it"
        ),
        _ => format!(
            "the admin API locked this address out after too many failed authentications (429): \
             wait {wait} (Retry-After), then try again with a valid token. If nobody at this \
             address entered a wrong token: so many other addresses are failing that further \
             ones share one limit, and this address has not authenticated in the last 7 days. \
             Run the command on the Shield host itself, which other addresses cannot lock out"
        ),
    }
}

fn otp_hint(
    error: &str,
    token_source: &str,
    code_sent: bool,
    session_minutes: Option<u32>,
) -> String {
    let session = match session_minutes {
        Some(m) => format!("{m} minute{}", if m == 1 { "" } else { "s" }),
        None => "admin.mfa.session_minutes (15 by default)".to_string(),
    };
    match error {
        "otp_required" => format!(
            "the admin token from {token_source} needs a one-time code (401 otp_required){}: \
             pass --otp <CODE> (or set {OTP_ENV}) with the current 6-digit code of this token \
             from the authenticator app. One accepted code lets this address use the token \
             without a code for {session}",
            if code_sent {
                "; the session of the code sent earlier has ended"
            } else {
                ""
            }
        ),
        "otp_invalid" => "the admin API refused the one-time code (401 otp_invalid): it is \
             wrong or was already used (each code works once). Wait for the next code in the \
             authenticator app and pass it with --otp; if codes keep failing, check the clock of \
             this machine and of the phone. Wrong codes count as failed logins: repeated failures \
             lock this address out of the admin API for a while"
            .to_string(),
        "otp_unavailable" => format!(
            "the admin API cannot check the second factor of the admin token from \
             {token_source} (401 otp_unavailable): the totp_secret_file of its admin.tokens \
             entry is missing or unusable, so the token is refused. The Shield log says why; \
             fix the file (base32, mode 0600) and reload the configuration (`systemctl reload \
             shield`, SIGHUP, or `shield reload` with another admin token)"
        ),
        other => format!("the admin API refused the request (401 {other})"),
    }
}

/// `SHIELD_ADMIN_TOKEN` (trimmed), when set and not blank.
fn env_token() -> Option<Token> {
    let t = std::env::var(TOKEN_ENV).ok()?;
    let t = t.trim();
    (!t.is_empty()).then(|| Token(t.to_string()))
}

/// The token: `SHIELD_ADMIN_TOKEN`, else `secrets/admin-token` next to
/// the config. Returns it with a description of where it came from.
fn read_token(config_path: &Path) -> anyhow::Result<(Token, String)> {
    if let Some(t) = env_token() {
        return Ok((t, TOKEN_ENV.to_string()));
    }
    let file = std::path::absolute(config_path)?
        .parent()
        .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        .join("secrets")
        .join("admin-token");
    let text = match crate::fsafe::read_to_string_limited(&file, crate::fsafe::MAX_SECRET_BYTES) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!(
            "no admin token: {} does not exist and {TOKEN_ENV} is not set. `shield init` and \
             `shield start` write the token to that file; otherwise set {TOKEN_ENV} in the \
             environment (never on the command line)",
            file.display()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => bail!(
            "cannot read the admin token {}: permission denied. Run as its owner (e.g. with sudo, \
             or `docker compose exec shield shield ...` in Docker) or set {TOKEN_ENV}",
            file.display()
        ),
        Err(e) => bail!("cannot read the admin token {}: {e}", file.display()),
    };
    let t = text.trim();
    if t.is_empty() {
        bail!("the admin token file {} is empty", file.display());
    }
    Ok((Token(t.to_string()), file.display().to_string()))
}

fn read_roots(ca: &Path) -> anyhow::Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(ca)
        .and_then(|it| it.collect::<Result<Vec<_>, _>>())
        .map_err(|e| anyhow!("--ca {}: {e}", ca.display()))?;
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        bail!("--ca {}: no usable certificate", ca.display());
    }
    Ok(roots)
}

fn build_client(
    trust: &Trust,
    identity: Option<(&Path, &Path)>,
    trace: &Arc<TlsTrace>,
    timeout: Duration,
) -> anyhow::Result<reqwest::Client> {
    // reqwest is built without a crypto provider of its own: the helper
    // installs rustls' ring provider first. Without it, building a client
    // that uses reqwest's own TLS settings (`Trust::Public`: the OS trust
    // store, optionally with --client-cert) panics.
    let builder = shield_proxy::tls::http_client_builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        .user_agent(concat!("shield-cli/", env!("CARGO_PKG_VERSION")))
        .no_proxy();
    let builder = match trust {
        Trust::Public => match identity {
            Some((cert, key)) => {
                let mut pem = std::fs::read(cert)
                    .map_err(|e| anyhow!("--client-cert {}: {e}", cert.display()))?;
                pem.extend_from_slice(b"\n");
                pem.extend_from_slice(
                    &std::fs::read(key)
                        .map_err(|e| anyhow!("--client-key {}: {e}", key.display()))?,
                );
                builder.identity(reqwest::Identity::from_pem(&pem)?)
            }
            None => builder,
        },
        _ => builder.use_preconfigured_tls(tls_config(trust, identity, trace)?),
    };
    Ok(builder.build()?)
}

fn tls_config(
    trust: &Trust,
    identity: Option<(&Path, &Path)>,
    trace: &Arc<TlsTrace>,
) -> anyhow::Result<rustls::ClientConfig> {
    let provider = shield_tls::shared_crypto_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let builder = match trust {
        Trust::Roots(roots) => builder.with_root_certificates(roots.clone()),
        Trust::Pin(der) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ServerCheck {
                pin: Some(der.clone()),
                provider,
                trace: trace.clone(),
            })),
        Trust::Any | Trust::Public => {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(ServerCheck {
                    pin: None,
                    provider,
                    trace: trace.clone(),
                }))
        }
    };
    Ok(match identity {
        Some((cert, key)) => {
            let certs = CertificateDer::pem_file_iter(cert)
                .and_then(|it| it.collect::<Result<Vec<_>, _>>())
                .map_err(|e| anyhow!("--client-cert {}: {e}", cert.display()))?;
            let key = PrivateKeyDer::from_pem_file(key)
                .map_err(|e| anyhow!("--client-key {}: {e}", key.display()))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| anyhow!("--client-cert {} / --client-key: {e}", cert.display()))?
        }
        None => builder.with_client_cert_resolver(Arc::new(NoClientCert(trace.clone()))),
    })
}

/// Server certificate check: the pinned certificate (or any, `--insecure`)
/// and a valid handshake signature (the server holds its key).
#[derive(Debug)]
struct ServerCheck {
    pin: Option<CertificateDer<'static>>,
    provider: Arc<CryptoProvider>,
    trace: Arc<TlsTrace>,
}

impl ServerCertVerifier for ServerCheck {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match &self.pin {
            Some(pin) if pin.as_ref() != end_entity.as_ref() => {
                self.trace.pin_mismatch.store(true, Ordering::Relaxed);
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::ApplicationVerificationFailure,
                ))
            }
            _ => Ok(ServerCertVerified::assertion()),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// No client certificate configured: records the server's request for
/// one (for the error message) and answers without.
#[derive(Debug)]
struct NoClientCert(Arc<TlsTrace>);

impl ResolvesClientCert for NoClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.0.cert_requested.store(true, Ordering::Relaxed);
        None
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// The `io::ErrorKind` somewhere in an error's source chain.
fn io_kind(e: &(dyn std::error::Error + 'static)) -> Option<std::io::ErrorKind> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(c) = cur {
        if let Some(io) = c.downcast_ref::<std::io::Error>() {
            return Some(io.kind());
        }
        cur = c.source();
    }
    None
}

/// The TLS error somewhere in an error's source chain, also inside
/// (nested) `io::Error`s, whose `source()` skips the wrapped error itself.
fn rustls_error<'a>(e: &'a (dyn std::error::Error + 'static)) -> Option<&'a rustls::Error> {
    if let Some(r) = e.downcast_ref::<rustls::Error>() {
        return Some(r);
    }
    if let Some(inner) = e
        .downcast_ref::<std::io::Error>()
        .and_then(std::io::Error::get_ref)
    {
        if let Some(r) = rustls_error(inner) {
            return Some(r);
        }
    }
    e.source().and_then(rustls_error)
}

/// `outer: inner: ...` without repeats.
fn error_chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        let m = c.to_string();
        if !s.contains(&m) {
            s.push_str(": ");
            s.push_str(&m);
        }
        cur = c.source();
    }
    s
}

/// Running inside a container (Docker / Podman).
fn in_container() -> bool {
    Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists()
}

#[cfg(test)]
mod tests {
    /// Another program answering 200 with a page on the admin port is an
    /// error, not "No active blocks." with exit status 0.
    #[test]
    fn a_non_json_answer_is_an_error_not_an_empty_list() {
        use std::io::{Read as _, Write as _};
        let dir = tempfile::tempdir().unwrap();
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::fs::create_dir(dir.path().join("secrets")).unwrap();
        std::fs::write(
            dir.path().join("secrets/admin-token"),
            "shield-admin-0123456789abcdef\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("shield.yaml"),
            format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ required: false }}\nlisten: {{ admin: '{addr}' }}\n"
            ),
        )
        .unwrap();
        std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut s, _) = l.accept().unwrap();
                let mut buf = vec![0u8; 8192];
                let _ = s.read(&mut buf);
                let body = "<html>Welcome to nginx</html>";
                let _ = s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            }
        });
        let conn = Conn {
            config: Some(dir.path().join("shield.yaml")),
            url: None,
            client_cert: None,
            client_key: None,
            ca: None,
            insecure: false,
            timeout: 3,
            otp: None,
        };
        let admin = Admin::connect(&conn, None).unwrap();
        let err = admin
            .get(&["admin", "blocks"], &[])
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("not JSON") && err.contains("another program"),
            "{err}"
        );
        let code = blocks(BlocksArgs { json: false, conn }, None);
        assert_eq!(code, 1);
    }

    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90"), Ok(90));
        assert_eq!(parse_duration("30s"), Ok(30));
        assert_eq!(parse_duration("15m"), Ok(900));
        assert_eq!(parse_duration("24h"), Ok(86_400));
        assert_eq!(parse_duration("7d"), Ok(604_800));
        assert_eq!(parse_duration("2w"), Ok(1_209_600));
        assert_eq!(parse_duration("1h30m"), Ok(5400));
        for bad in [
            "",
            "0",
            "0h",
            "h",
            "1x",
            "1h30",
            "-1h",
            "1.5h",
            "99999999999999999999w",
        ] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
        assert_eq!(human_secs(40), "40s");
        assert_eq!(human_secs(300), "5m");
        assert_eq!(human_secs(7200), "2h");
        assert_eq!(human_secs(86_340), "23h59m");
        assert_eq!(human_secs(86_400), "1d");
        assert_eq!(human_secs(93_600), "1d2h");
    }

    #[test]
    fn targets() {
        let t = |s: &str| Target::parse(s).unwrap();
        assert_eq!(t("203.0.113.7").principal.to_string(), "ip:203.0.113.7");
        assert_eq!(t("ip:203.0.113.7").principal.to_string(), "ip:203.0.113.7");
        assert_eq!(t("[2001:db8::1]").principal.to_string(), "ip:2001:db8::1");
        assert_eq!(t("::ffff:10.0.0.1").principal.to_string(), "ip:10.0.0.1");
        assert_eq!(t("key:team-a").principal.to_string(), "key:team-a");
        assert_eq!(
            t("user:bob@example.com").principal.to_string(),
            "user:bob@example.com"
        );
        assert_eq!(t("unauth-ip:10.0.0.2").principal.to_string(), "ip:10.0.0.2");
        assert_eq!(
            t("key-ip:10.0.0.2/team-a").principal.to_string(),
            "key:team-a"
        );
        for bad in ["", "bob", "ip:nope", "key:", "host:x", "key-ip:10.0.0.2/"] {
            assert!(Target::parse(bad).is_err(), "{bad}");
        }
        // IPv6 blocks are per /64.
        let v6 = t("2001:db8:1:2:3:4:5:6");
        assert_eq!(v6.block_key(), "ip:2001:db8:1:2::");
        assert_eq!(v6.event_filter(), ("ip", "2001:db8:1:2:3:4:5:6".into()));
        assert!(v6.covers(&json!({"target": "ip:2001:db8:1:2::", "scope": "all"})));
        // An IP covers a key blocked from it; a key covers its own blocks.
        let ip = t("10.0.0.2");
        assert!(ip.covers(&json!({"target": "key:k", "scope": "key_from_ip", "ip": "10.0.0.2"})));
        assert!(!ip.covers(&json!({"target": "ip:10.0.0.3", "scope": "all"})));
        assert_eq!(
            ip.history_keys(),
            vec!["ip:10.0.0.2".to_string(), "unauth-ip:10.0.0.2".into()]
        );
        let key = t("key:k");
        assert!(key.covers(&json!({"target": "key:k", "scope": "key_from_ip", "ip": "10.0.0.2"})));
        assert!(!key.covers(&json!({"target": "key:other", "scope": "all"})));
        assert_eq!(key.event_filter(), ("key_id", "k".into()));
    }

    #[test]
    fn request_ids() {
        let want = "req_0193a5c27d1e7b3a9c4f2e8d1a6b5c40";
        for s in [
            "0193a5c2-7d1e-7b3a-9c4f-2e8d1a6b5c40",
            "0193A5C2-7D1E-7B3A-9C4F-2E8D1A6B5C40",
            "0193a5c27d1e7b3a9c4f2e8d1a6b5c40",
            want,
        ] {
            assert_eq!(normalize_request_id(s).unwrap(), want, "{s}");
        }
        assert!(normalize_request_id("req_123").is_err());
        assert!(normalize_request_id("evt_0193a5c27d1e7b3a9c4f2e8d1a6b5c40").is_err());
    }

    #[test]
    fn notes() {
        assert_eq!(check_text("--note", "  ok ").unwrap(), "ok");
        assert!(check_text("--note", "   ").is_err());
        assert!(check_text("--note", &"x".repeat(501)).is_err());
    }

    #[test]
    fn tables() {
        let now = datetime::parse_rfc3339("2026-12-08T10:00:00Z").unwrap();
        let out = blocks_table(
            &[
                json!({"target": "ip:203.0.113.7", "scope": "all", "level": 2,
                       "until": "2026-12-08T11:59:00Z", "strike_count": 3}),
                json!({"target": "key:k", "scope": "key_from_ip", "ip": "10.0.0.2",
                       "level": 1, "until": null, "strike_count": 5}),
            ],
            now,
        );
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3, "{out}");
        assert!(lines[0].starts_with("TARGET"), "{out}");
        assert!(
            lines[1].contains("ip:203.0.113.7")
                && lines[1].contains("2026-12-08 11:59:00 UTC (in 1h59m)")
                && lines[1].ends_with('3'),
            "{out}"
        );
        assert!(lines[2].contains("key from 10.0.0.2") && lines[2].contains("indefinite"));
        // Columns line up.
        assert_eq!(lines[0].find("SCOPE"), lines[1].find("all"));
        // Client-controlled text cannot inject lines or escape sequences.
        assert_eq!(cell("a\nb\x1b[31m", 80), "a b [31m");
        assert_eq!(cell(&"x".repeat(100), 10), "xxxxxxx...");
        assert_eq!(cell("", 10), "-");
        assert_eq!(shell_arg("ip:2001:db8::1"), "ip:2001:db8::1");
        assert_eq!(shell_arg("user:o'neil x"), "'user:o'\\''neil x'");
        assert_eq!(
            short_time("2026-12-08T10:00:00.123Z"),
            "2026-12-08 10:00:00"
        );
        assert_eq!(
            until_text("2026-12-08T09:00:00Z", now),
            "2026-12-08 09:00:00 UTC (expired)"
        );
        assert_eq!(
            rule_cell(&json!({"type": "principal.quarantined", "rule_id": null})),
            "[principal.quarantined]"
        );
    }

    #[test]
    fn requests_table_lines() {
        let out = requests_table(&[
            json!({"request_id": "req_01", "ts": "2026-12-08T10:00:01.500Z", "key_id": "team-a",
                   "user_id": "kim", "client_ip": "10.0.0.7", "model": "llama3",
                   "path": "/v1/chat/completions", "prompt_tokens": 120,
                   "completion_tokens": 40, "latency_ms": 812, "status": 200,
                   "verdict": "allow"}),
            json!({"request_id": "req_02", "ts": "2026-12-08T10:00:00Z", "key_id": null,
                   "user_id": null, "client_ip": "203.0.113.7", "model": null,
                   "path": "/v1/chat/completions\n\x1b[31mforged", "prompt_tokens": null,
                   "completion_tokens": null, "latency_ms": 3, "status": 403,
                   "verdict": "block"}),
        ]);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 3, "{out}");
        assert!(lines[0].starts_with("TIME (UTC)"), "{out}");
        for want in [
            "2026-12-08 10:00:01",
            "allow",
            "200",
            "10.0.0.7 user:kim",
            "llama3",
            "120/40",
            "812",
            "req_01",
        ] {
            assert!(lines[1].contains(want), "missing {want:?} in {out}");
        }
        // No model, no tokens, no identity: dashes; client text cannot add
        // a line or an escape sequence.
        assert!(
            lines[2].contains("block") && lines[2].contains("403"),
            "{out}"
        );
        assert!(lines[2].contains("203.0.113.7"), "{out}");
        for column in ["MODEL", "TOKENS IN/OUT"] {
            let at = lines[0].find(column).unwrap();
            assert!(lines[2][at..].starts_with("- "), "{column}: {out}");
        }
        assert!(!out.contains('\x1b'), "{out:?}");
        assert_eq!(lines[0].find("VERDICT"), lines[1].find("allow"));
        assert_eq!(
            tokens_cell(&json!({"prompt_tokens": 5, "completion_tokens": null})),
            "5/-"
        );
    }

    /// Client-controlled values (key / user ids, reasons quoting the
    /// request) must not reorder or hide text on the operator's terminal:
    /// bidi overrides / isolates and zero-width characters are replaced
    /// like control characters, in table cells and suggested commands.
    #[test]
    fn bidi_and_zero_width_characters_are_neutralised() {
        // "user:alice" displayed, "user:evil" released (RLO trick).
        let spoof = "user:\u{202e}ecila\u{2066}x\u{200b}y\u{feff}";
        let c = cell(spoof, 80);
        assert!(
            !c.chars()
                .any(shield_history::record::is_unsafe_display_char),
            "{c:?}"
        );
        assert_eq!(c, "user: ecila x y ");
        let a = shell_arg(spoof);
        assert!(
            !a.chars()
                .any(shield_history::record::is_unsafe_display_char),
            "{a:?}"
        );
        assert!(a.starts_with('\''), "{a}");
    }

    /// Where owner and mode cannot be checked, an implicit `./shield.yaml`
    /// is refused with a reason that fits the refusal's sentence.
    #[test]
    fn cwd_config_is_not_trusted_without_an_ownership_check() {
        let why = unchecked_cwd_config();
        let msg = cwd_config_refusal(Path::new("shield.yaml"), &why).to_string();
        assert!(
            msg.contains("and this system has no check of who owns the file"),
            "{msg}"
        );
        assert!(msg.contains("--config ./shield.yaml"), "{msg}");
        assert!(msg.contains("--url"), "{msg}");
    }

    /// The trust rule for an implicit `./shield.yaml` (owner checks with
    /// fake uids: tests cannot chown).
    #[cfg(unix)]
    #[test]
    fn cwd_config_owner_and_mode_rule() {
        let me = 501;
        // Owned by this user or root, not writable by group / others.
        for (uid, mode) in [
            (me, 0o100600),
            (me, 0o100644),
            (0, 0o100644),
            (me, 0o100400),
        ] {
            assert_eq!(cwd_file_problem(uid, mode, me), None, "{uid} {mode:o}");
        }
        assert_eq!(
            cwd_file_problem(1002, 0o100600, me).as_deref(),
            Some("it is owned by uid 1002, not by you (uid 501) or root")
        );
        for mode in [0o100664, 0o100620, 0o100666, 0o100602] {
            let why = cwd_file_problem(me, mode, me).unwrap();
            assert!(
                why.starts_with("it is writable by its group or by others (mode 06"),
                "{why}"
            );
        }
        // Root running the command: root-owned files are its own.
        assert_eq!(cwd_file_problem(0, 0o100600, 0), None);
        assert!(cwd_file_problem(501, 0o100600, 0).is_some());

        let d = Path::new("/work/dir");
        for (uid, mode) in [(me, 0o40755), (me, 0o40775), (0, 0o40755), (me, 0o40700)] {
            assert_eq!(cwd_dir_problem(d, uid, mode, me), None, "{uid} {mode:o}");
        }
        assert_eq!(
            cwd_dir_problem(d, 1002, 0o40755, me).as_deref(),
            Some("its directory /work/dir is owned by uid 1002, not by you (uid 501) or root")
        );
        // World-writable, sticky (/tmp) or not.
        assert_eq!(
            cwd_dir_problem(Path::new("/tmp"), 0, 0o41777, me).as_deref(),
            Some("its directory /tmp is writable by all users (mode 1777)")
        );
        assert!(cwd_dir_problem(d, me, 0o40777, me).is_some());
    }

    #[test]
    fn only_the_last_resort_cwd_config_is_implicit() {
        // (The test environment does not set SHIELD_CONFIG.)
        if std::env::var_os(crate::setup::CONFIG_ENV).is_some_and(|v| !v.is_empty()) {
            return;
        }
        assert!(implicit_cwd_config(None, Path::new("shield.yaml")));
        assert!(!implicit_cwd_config(
            Some(Path::new("shield.yaml")),
            Path::new("shield.yaml")
        ));
        assert!(!implicit_cwd_config(
            None,
            Path::new("/etc/shield/shield.yaml")
        ));
        assert!(!implicit_cwd_config(None, Path::new("./shield.yaml")));
    }

    #[test]
    fn token_is_redacted() {
        assert_eq!(format!("{:?}", Token("secret".into())), "Token(<redacted>)");
    }

    #[test]
    fn otp_codes_from_flag_or_environment() {
        assert_eq!(otp_code(None, None).unwrap(), None);
        assert_eq!(otp_code(None, Some("  ")).unwrap(), None);
        assert_eq!(
            otp_code(Some("123456"), None).unwrap().as_deref(),
            Some("123456")
        );
        // As the app shows it; the flag wins over the environment.
        assert_eq!(
            otp_code(Some(" 123 456 "), Some("999999"))
                .unwrap()
                .as_deref(),
            Some("123456")
        );
        assert_eq!(
            otp_code(None, Some("012345\n")).unwrap().as_deref(),
            Some("012345")
        );
        // The message never depends on (echoes) what was given.
        let want = otp_code(Some("x"), None).unwrap_err().to_string();
        assert!(want.contains("--otp must be the 6-digit"), "{want}");
        for bad in ["12345", "1234567", "12a456", "", "١٢٣٤٥٦"] {
            let err = otp_code(Some(bad), None).unwrap_err().to_string();
            assert_eq!(err, want, "{bad:?}");
        }
        let err = otp_code(None, Some("abc")).unwrap_err().to_string();
        assert!(err.starts_with("SHIELD_ADMIN_OTP must be"), "{err}");
    }

    #[test]
    fn otp_flag_is_a_connection_option() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            conn: Conn,
        }
        let c = Cli::try_parse_from(["blocks", "--otp", "123456"]).unwrap();
        assert_eq!(c.conn.otp.as_deref(), Some("123456"));
        let c = Cli::try_parse_from(["blocks"]).unwrap();
        assert_eq!(c.conn.otp, None);
    }

    /// 429: a token whose one-time codes are locked is told apart from an
    /// address lockout, with the wait of `Retry-After`.
    #[test]
    fn lockout_hints() {
        let src = "/etc/shield/secrets/admin-token";
        let otp = serde_json::json!({
            "error": "too many failed authentication attempts",
            "reason": "otp_locked",
        });
        let h = lockout_hint(&otp, Some("120"), src);
        assert!(h.contains("429 otp_locked"), "{h}");
        assert!(h.contains("Wait 120 s"), "{h}");
        assert!(h.contains(src), "{h}");
        assert!(h.contains("from any address"), "{h}");
        assert!(!h.contains("locked this address"), "{h}");
        let addr = serde_json::json!({"error": "too many failed authentication attempts"});
        let h = lockout_hint(&addr, Some("42"), src);
        assert!(h.contains("locked this address out"), "{h}");
        assert!(h.contains("wait 42 s"), "{h}");
        // The lockout that other addresses cause, and the way in.
        assert!(h.contains("on the Shield host itself"), "{h}");
        assert!(!h.contains('\n'), "{h}");
        // No or an unusable Retry-After (an HTTP date, garbage).
        for ra in [None, Some(""), Some("Wed, 21 Oct 2026 07:28:00 GMT")] {
            assert!(
                lockout_hint(&addr, ra, src).contains("wait a minute"),
                "{ra:?}"
            );
            assert!(
                lockout_hint(&otp, ra, src).contains("Wait a minute"),
                "{ra:?}"
            );
        }
        assert!(!lockout_hint(&otp, Some("1"), src).contains('\n'));
    }

    #[test]
    fn otp_hints() {
        let src = "$SHIELD_ADMIN_TOKEN";
        let h = otp_hint("otp_required", src, false, Some(15));
        assert!(h.contains("401 otp_required"), "{h}");
        assert!(h.contains("--otp <CODE>"), "{h}");
        assert!(h.contains("SHIELD_ADMIN_OTP"), "{h}");
        assert!(h.contains("for 15 minutes"), "{h}");
        assert!(h.contains(src), "{h}");
        assert!(!h.contains("ended"), "{h}");
        let h = otp_hint("otp_required", src, true, Some(1));
        assert!(h.contains("for 1 minute"), "{h}");
        assert!(h.contains("has ended"), "{h}");
        let h = otp_hint("otp_required", src, false, None);
        assert!(
            h.contains("admin.mfa.session_minutes (15 by default)"),
            "{h}"
        );
        let h = otp_hint("otp_invalid", src, true, Some(15));
        assert!(h.contains("401 otp_invalid"), "{h}");
        assert!(h.contains("already used"), "{h}");
        assert!(h.contains("lock this address out"), "{h}");
        let h = otp_hint("otp_unavailable", src, false, Some(15));
        assert!(h.contains("totp_secret_file"), "{h}");
        assert!(h.contains("Shield log"), "{h}");
        assert!(otp_hint("otp_other", src, false, None).contains("401 otp_other"));
        // One line each.
        for e in ["otp_required", "otp_invalid", "otp_unavailable"] {
            assert!(!otp_hint(e, src, false, Some(15)).contains('\n'));
        }
    }
}
