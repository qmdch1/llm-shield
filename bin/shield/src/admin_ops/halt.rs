//! `shield halt` and `shield resume`: the kill switch, through the admin
//! API like the other operator commands (same address, token, one-time
//! code and TLS rules, see the parent module).
//!
//! - `shield halt` (or `shield halt status`): what is halted.
//! - `shield halt <TARGET> --note <TEXT>`: halts `global` (the whole
//!   service) or one client (`key:<id>`, `user:<id>`, `ip:<address>` or a
//!   bare address), `--scope all` (default: every API request is refused)
//!   or `--scope agents` (only agent traffic), until released, `--for` a
//!   duration or `--until` a time. New requests are refused and responses
//!   in progress are ended.
//! - `shield resume <TARGET> --note <TEXT>`: releases the halt of the
//!   target. An instance whose halt record was damaged is halted fail-safe:
//!   there `resume global` releases the fail-safe halt only, and an
//!   operator's global halt in effect at the same time stays until
//!   `global` is released again.
//!
//! The `warnings` of the admin API's answers are printed with the text
//! output too.

use super::*;

/// What a halt refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Scope {
    /// Every API request.
    All,
    /// Agent traffic: requests that declare tools or carry tool calls or
    /// tool results, and egress connections.
    Agents,
}

impl Scope {
    fn as_str(self) -> &'static str {
        match self {
            Scope::All => "all",
            Scope::Agents => "agents",
        }
    }
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "Without a target: what is halted. A halt refuses new requests at \
                  once and ends the responses in progress; it lasts until `shield resume` unless \
                  --for/--until is given, and survives a restart.\n\nExamples:\n  shield halt\n  \
                  shield halt global --note \"incident 12: agents misbehaving\"\n  \
                  shield halt global --scope agents --note \"incident 12\"\n  \
                  shield halt key:team-a --for 2h --note \"key leaked\"\n  \
                  shield resume global --note \"incident 12 closed\""
)]
pub struct HaltArgs {
    /// `global` (the whole service), `key:<id>`, `user:<id>`, `ip:<addr>` or
    /// a bare IP address; omit it (or give `status`) to show what is halted.
    pub target: Option<String>,
    /// `all`: every API request is refused; `agents`: only agent traffic
    /// (tools declared, tool calls or tool results, built-in tools, egress
    /// connections), plain chat goes on.
    #[arg(long, value_enum, default_value_t = Scope::All)]
    pub scope: Scope,
    /// Halt for this long (e.g. 30m, 2h, 1d); default: until released.
    #[arg(long = "for", value_name = "DURATION", value_parser = parse_duration, conflicts_with = "until")]
    pub duration: Option<u64>,
    /// Halt until this time (RFC 3339, e.g. 2026-12-31T00:00:00Z).
    #[arg(long, value_name = "RFC3339", value_parser = parse_time)]
    pub until: Option<UtcDateTime>,
    /// Why (required to halt; kept in the halt record and in the reason of
    /// the `system.halted` event).
    #[arg(long, value_name = "TEXT")]
    pub note: Option<String>,
    /// Print the admin API's JSON instead of text.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub conn: Conn,
}

#[derive(Debug, clap::Args)]
#[command(after_help = "Example:\n  shield resume global --note \"incident 12 closed\"")]
pub struct ResumeArgs {
    /// `global`, `key:<id>`, `user:<id>`, `ip:<addr>` or a bare IP address.
    pub target: String,
    /// Why it is released (required; kept in the reason of the
    /// `system.resumed` event).
    #[arg(long, value_name = "TEXT")]
    pub note: String,
    /// Print the admin API's JSON instead of text.
    #[arg(long)]
    pub json: bool,
    #[command(flatten)]
    pub conn: Conn,
}

/// `global`, or the principal of a block target.
fn halt_target(s: &str) -> anyhow::Result<String> {
    let s = s.trim();
    if s == "global" {
        return Ok(s.to_string());
    }
    Target::parse(s)
        .map(|t| t.principal.to_string())
        .map_err(|_| {
            anyhow!(
                "invalid target {s:?}: use global, ip:<address>, key:<id>, user:<id> or a bare IP \
             address"
            )
        })
}

/// `shield halt`: show, or engage.
pub fn halt(args: HaltArgs, global_config: Option<&Path>) -> i32 {
    finish((|| {
        let target = match args.target.as_deref().map(str::trim) {
            None | Some("status") => {
                if args.note.is_some() || args.duration.is_some() || args.until.is_some() {
                    bail!("name what to halt: shield halt global|key:<id>|user:<id>|ip:<addr> --note ...");
                }
                let admin = Admin::connect(&args.conn, global_config)?;
                let v = admin.get(&["admin", "halts"], &[])?;
                if args.json {
                    return print_json(&v);
                }
                print!("{}", status_text(&v, now()));
                return Ok(());
            }
            Some(t) => halt_target(t)?,
        };
        let Some(note) = &args.note else {
            bail!("--note is required: it is kept as the reason for the change");
        };
        let note = check_text("--note", note)?;
        let admin = Admin::connect(&args.conn, global_config)?;
        let mut body = json!({ "target": target, "scope": args.scope.as_str(), "note": note });
        if let Some(s) = args.duration {
            body["duration_secs"] = json!(s);
        }
        if let Some(u) = args.until {
            body["until"] = json!(datetime::format_rfc3339(u));
        }
        let v = admin.post(&["admin", "halts"], &body)?;
        if args.json {
            return print_json(&v);
        }
        print!("{}", engaged_text(&v, now()));
        Ok(())
    })())
}

/// `shield resume`: release a halt.
pub fn resume(args: ResumeArgs, global_config: Option<&Path>) -> i32 {
    finish((|| {
        let target = halt_target(&args.target)?;
        let note = check_text("--note", &args.note)?;
        let admin = Admin::connect(&args.conn, global_config)?;
        let url = admin.url(&["admin", "halts", &target, "release"], &[]);
        let (status, v) = admin.send(Method::POST, url, Some(&json!({ "note": note })), &[404])?;
        if args.json {
            return print_json(&v);
        }
        if status == 404 {
            println!("{} was not halted: nothing to release.", cell(&target, 200));
            return Ok(());
        }
        print!("{}", released_text(&v, &target, &note));
        Ok(())
    })())
}

fn scope_text(scope: &str, origin: &str) -> String {
    let what = match scope {
        "all" => "all requests",
        "agents" => "agent traffic",
        other => return cell(other, 40),
    };
    match origin {
        "auto" => format!("{what}, automatic"),
        "failsafe" => format!("{what}, fail-safe: the halt record was damaged"),
        _ => what.to_string(),
    }
}

fn until_of(v: &Value, now: UtcDateTime) -> String {
    match v["until"].as_str() {
        Some(u) => format!("until {}", until_text(u, now)),
        None => "until released".into(),
    }
}

/// The `warnings` of an answer of the admin API, one line each.
fn warning_lines(v: &Value) -> String {
    v["warnings"]
        .as_array()
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(Value::as_str)
        .map(|w| format!("Warning: {}\n", cell(w, 1000)))
        .collect()
}

/// The text answer of `shield resume <TARGET>` when a halt was released.
fn released_text(v: &Value, target: &str, note: &str) -> String {
    let name = cell(v["released"].as_str().unwrap_or(target), 200);
    let mut out = String::new();
    for r in v["records"].as_array().map_or(&[][..], Vec::as_slice) {
        out.push_str(&format!(
            "Released the halt of {name} ({}).\n",
            scope_text(str_of(r, "scope"), str_of(r, "origin"))
        ));
    }
    out.push_str(&format!("Audit note: {note:?}\n"));
    match v["persistence"].as_str() {
        Some("failed") => out.push_str(
            "Warning: the halt record could not be written (see the Shield log): this is in \
             effect now, but a restart before the next successful write would lose it.\n",
        ),
        Some("memory_only") => out
            .push_str("Note: the history is in memory, so halts are not kept across a restart.\n"),
        Some("copy_pending") => out.push_str(COPY_PENDING),
        _ => {}
    }
    out.push_str(&warning_lines(v));
    out
}

/// Said when the copy of the halt record in the history database was not
/// confirmed in time (`persistence: copy_pending`).
const COPY_PENDING: &str = "Note: the halt record is written, but its copy in the history \
                            database is not yet (the database is slow or cannot be written; see \
                            `shield doctor` and the Shield log); it is written once it can be, \
                            and until then a rollback of the record file is not detected.\n";

/// The text answer of `shield halt <TARGET>`.
fn engaged_text(v: &Value, now: UtcDateTime) -> String {
    let target = cell(str_of(v, "target"), 200);
    let scope = str_of(v, "scope");
    let what = if target == "global" {
        match scope {
            "agents" => "agent traffic of every client is refused (plain chat goes on)".to_string(),
            _ => "every API request is refused".to_string(),
        }
    } else {
        match scope {
            "agents" => format!("agent traffic of {target} is refused"),
            _ => format!("every API request of {target} is refused"),
        }
    };
    let mut out = format!("Halted {target}: {what}, {}.\n", until_of(v, now));
    if v["replaced"].is_object() {
        out.push_str(&format!(
            "It replaces the earlier halt of {target} ({}).\n",
            scope_text(str_of(&v["replaced"], "scope"), "")
        ));
    }
    out.push_str("Responses in progress that it covers were ended.\n");
    out.push_str(&format!(
        "Resume: shield resume {} --note \"<why>\"\n",
        shell_arg(&target)
    ));
    match v["persistence"].as_str() {
        Some("failed") => out.push_str(
            "Warning: the halt record could not be written (see the Shield log): the halt is in \
             effect now, but a restart before the next successful write would lose it.\n",
        ),
        Some("memory_only") => {
            out.push_str("Note: the history is in memory, so this halt ends at a restart.\n")
        }
        Some("copy_pending") => out.push_str(COPY_PENDING),
        _ => {}
    }
    if v["audit_logged"].as_bool() == Some(false) {
        out.push_str(
            "Warning: the admin audit log could not be written; the halt was applied because it \
             keeps the halt in effect (its record is in the Shield log and goes to the SIEM if \
             one is configured).\n",
        );
    }
    out.push_str(&warning_lines(v));
    out
}

/// The text answer of `shield halt` (status).
fn status_text(v: &Value, now: UtcDateTime) -> String {
    let list = items(v);
    let stats = &v["stats"];
    let mut out = String::new();
    if stats["failsafe"].as_bool() == Some(true) {
        out.push_str(
            "FAIL-SAFE: the halt record could not be read or verified at startup, so every \
             request is refused until it is released: shield resume global --note \"<why>\"\n",
        );
    }
    if list.is_empty() {
        out.push_str("Nothing is halted.\n");
    } else {
        out.push_str(&format!("{} halt(s) in effect:\n", list.len()));
        for h in list {
            let by = match str_of(h, "origin") {
                "auto" => match crate::halt::auto_name(str_of(h, "actor")) {
                    Some(n) => format!("the {n}"),
                    None => format!("Shield ({})", cell(str_of(h, "actor"), 60)),
                },
                "failsafe" => "Shield (halt record damaged)".to_string(),
                _ => cell(str_of(h, "actor"), 60),
            };
            out.push_str(&format!(
                "  {}  {}, {}, since {} by {}",
                cell(str_of(h, "target"), 120),
                scope_text(str_of(h, "scope"), ""),
                until_of(h, now),
                short_time(str_of(h, "since")),
                by
            ));
            if let Some(n) = h["note"].as_str() {
                out.push_str(&format!(": {}", cell(n, 120)));
            }
            out.push('\n');
        }
    }
    let refused = &stats["refused"];
    let total: u64 = [
        "global_all",
        "global_agents",
        "principal_all",
        "principal_agents",
    ]
    .iter()
    .filter_map(|k| refused[*k].as_u64())
    .sum();
    if total > 0 {
        out.push_str(&format!(
            "Requests and connections refused by halts since Shield started: {total}\n"
        ));
    }
    if stats["persistence"].as_str() == Some("failed") {
        out.push_str(
            "Warning: the halt record could not be written (see the Shield log); a restart now \
             would lose the latest changes.\n",
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        assert_eq!(halt_target(" global ").unwrap(), "global");
        assert_eq!(halt_target("203.0.113.7").unwrap(), "ip:203.0.113.7");
        assert_eq!(halt_target("key:team-a").unwrap(), "key:team-a");
        for bad in ["", "Global", "all", "host:x"] {
            assert!(halt_target(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn texts() {
        let now = datetime::parse_rfc3339("2026-12-21T10:00:00Z").unwrap();
        let v = json!({"target": "global", "scope": "agents", "until": null,
            "replaced": {"target": "global", "scope": "all"}, "persistence": "saved"});
        let t = engaged_text(&v, now);
        assert!(
            t.starts_with("Halted global: agent traffic of every client is refused"),
            "{t}"
        );
        assert!(
            t.contains("until released") && t.contains("replaces the earlier halt"),
            "{t}"
        );
        assert!(t.contains("shield resume global --note"), "{t}");
        let v = json!({"target": "key:a b", "scope": "all", "until": "2026-12-21T12:00:00Z",
            "persistence": "memory_only"});
        let t = engaged_text(&v, now);
        assert!(
            t.contains("in 2h") && t.contains("shield resume 'key:a b'"),
            "{t}"
        );
        assert!(t.contains("ends at a restart"), "{t}");
        assert!(!t.contains("Warning"), "{t}");

        // Engaged without its audit row, with a warning of the server.
        let v = json!({"target": "key:team-a", "scope": "all", "until": null,
            "persistence": "saved", "audit_logged": false,
            "warnings": ["egress connections\u{202e} without a token pass"]});
        let t = engaged_text(&v, now);
        assert!(
            t.contains("Warning: the admin audit log could not be written")
                && t.contains("keeps the halt in effect")
                && t.contains("SIEM"),
            "{t}"
        );
        assert!(
            t.ends_with("Warning: egress connections  without a token pass\n"),
            "{t}"
        );

        // Releasing the fail-safe halt leaves an operator's global halt.
        let v = json!({"released": "global", "persistence": "saved",
            "records": [{"target": "global", "scope": "all", "origin": "failsafe"}],
            "still_halted": {"target": "global", "scope": "all", "actor": "alice"},
            "warnings": ["the fail-safe halt is released; the global halt engaged by alice \
                (scope all) is still in effect: release global again to lift it"]});
        let t = released_text(&v, "global", "checked");
        assert!(
            t.starts_with(
                "Released the halt of global (all requests, fail-safe: the halt record was \
                 damaged).\nAudit note: \"checked\"\n"
            ),
            "{t}"
        );
        assert!(
            t.ends_with("is still in effect: release global again to lift it\n"),
            "{t}"
        );
        let v = json!({"released": "key:team-a", "persistence": "memory_only",
            "records": [{"scope": "agents", "origin": "manual"}]});
        let t = released_text(&v, "key:team-a", "done");
        assert!(
            t.starts_with("Released the halt of key:team-a (agent traffic)."),
            "{t}"
        );
        assert!(
            t.contains("not kept across a restart") && !t.contains("Warning"),
            "{t}"
        );

        let v = json!({"items": [], "stats": {"failsafe": false, "refused": {}}});
        assert_eq!(status_text(&v, now), "Nothing is halted.\n");
        let v = json!({"items": [{"target": "key:team-a", "scope": "agents", "origin": "auto",
                "since": "2026-12-21T09:00:00Z", "until": null, "actor": "circuit_breaker",
                "note": "3 critical findings\u{202e} in 10m"},
                {"target": "user:u", "scope": "agents", "origin": "auto",
                "since": "2026-12-21T09:30:00Z", "until": null, "actor": "autonomy_budget"}],
            "stats": {"failsafe": true, "persistence": "saved",
                "refused": {"global_all": 2, "principal_agents": 5}}});
        let t = status_text(&v, now);
        assert!(t.starts_with("FAIL-SAFE"), "{t}");
        assert!(
            t.contains("key:team-a  agent traffic, until released"),
            "{t}"
        );
        assert!(
            t.contains("by the circuit breaker: 3 critical findings  in 10m"),
            "{t}"
        );
        assert!(t.contains("by the autonomy budget"), "{t}");
        assert!(
            t.contains("refused by halts since Shield started: 7"),
            "{t}"
        );
    }
}
