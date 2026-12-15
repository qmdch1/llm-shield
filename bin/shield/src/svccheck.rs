//! `shield --check --service`: would the installed service start with this
//! binary and this configuration?
//!
//! The check is `shield --check` run the way systemd starts the service:
//!
//! - the unit is the installed one (`shield setup` finds it the same way,
//!   [`Layout::units`]) with its drop-ins, or the file `--unit` names (an
//!   installer passes the unit it is about to install);
//! - the binary is this one (an installer runs the staged file before it
//!   replaces the installed binary), not the one `ExecStart=` names;
//! - the configuration is the one `ExecStart=` names (`--config` overrides
//!   it);
//! - it runs as the unit's `User=` (`runuser`, which also gives it the
//!   account's groups), with a clean environment: systemd's `PATH` plus
//!   what `Environment=` and the files of `EnvironmentFile=` give the
//!   service, parsed the way systemd reads them (systemd.syntax(7),
//!   systemd.exec(5)), drop-ins included, later assignments winning,
//!   `UnsetEnvironment=` applied last. Nothing of the caller's own
//!   environment reaches it. The variables are passed in the child's
//!   environment, never as arguments (the process list shows arguments to
//!   every account; an `EnvironmentFile` holds secrets).
//!
//! It reads the unit, its drop-ins, the environment files and (through the
//! check) the configuration and the files it names; it writes nothing.
//! Exit status 0: the service would start; 1: it would refuse (the
//! `error:` lines say why); 2: the check could not be made that way (not
//! root, no unit, no `runuser`, ...), with one line that says what to do.
//! The check is stopped after [`LIMIT`].

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::provision::{Host, Layout, Output, UnitInfo};

/// The unit's name (specifiers `%n`, `%N`, `%p`).
const UNIT_FILE_NAME: &str = "shield.service";
/// Longest a check may take (the media models' SHA-256 of about 1 GB is
/// the slow part); then it is stopped and the outcome is "not checked".
pub const LIMIT: Duration = Duration::from_secs(240);
/// The `PATH` systemd gives services.
pub const SERVICE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// Largest environment file read.
const MAX_ENV_FILE: u64 = 1 << 20;

// ------------------------------------------------------------ unit files

/// The `[Service]` assignments of unit files, in order, read the way
/// systemd reads unit files (systemd.syntax(7)): lines starting with `#`
/// or `;` are comments (also between continued lines), a line ending in an
/// unescaped backslash continues on the next one (the backslash becomes a
/// space), white space around the key and the value is dropped, lines
/// without `=` are ignored.
pub fn service_settings<'a>(texts: impl IntoIterator<Item = &'a str>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for text in texts {
        let mut in_service = false;
        let mut pending: Option<String> = None;
        let mut take = |line: &str, out: &mut Vec<(String, String)>| {
            let line = line.trim();
            if line.is_empty() {
                return;
            }
            if line.starts_with('[') {
                in_service = line == "[Service]";
                return;
            }
            if let Some((k, v)) = line.split_once('=').filter(|_| in_service) {
                out.push((k.trim().to_string(), v.trim().to_string()));
            }
        };
        for raw in text.split('\n') {
            let raw = raw.strip_suffix('\r').unwrap_or(raw);
            let lead = raw.trim_start();
            if lead.starts_with('#') || lead.starts_with(';') {
                continue;
            }
            let mut line = match pending.take() {
                Some(mut p) => {
                    p.push_str(raw);
                    p
                }
                None => raw.to_string(),
            };
            let trailing = line.chars().rev().take_while(|c| *c == '\\').count();
            if trailing % 2 == 1 {
                line.pop();
                line.push(' ');
                pending = Some(line);
                continue;
            }
            take(&line, &mut out);
        }
        if let Some(p) = pending {
            take(&p, &mut out);
        }
    }
    out
}

/// Words of a setting value, unquoted and unescaped the way systemd does
/// for `Environment=` (systemd.syntax(7), "Quoting"): separated by white
/// space, `'...'` and `"..."` anywhere in a word, C escapes (`\n`, `\s`,
/// `\x41`, `\101`, `é`, ...) inside and outside quotes. A syntax
/// error (an unknown escape, an unterminated quote) ends the value there,
/// as systemd ignores the rest of the line: the words before it and the
/// error are returned.
pub fn unquote_words(value: &str) -> (Vec<String>, Option<String>) {
    let mut words = Vec::new();
    let mut chars = value.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_ascii_whitespace()) {
            chars.next();
        }
        if chars.peek().is_none() {
            return (words, None);
        }
        let mut word: Vec<u8> = Vec::new();
        let mut quote: Option<char> = None;
        loop {
            let Some(c) = chars.next() else {
                if quote.is_some() {
                    return (words, Some("unterminated quote".into()));
                }
                break;
            };
            if c == '\\' {
                match unescape_one(&mut chars) {
                    Ok(bytes) => word.extend(bytes),
                    Err(e) => return (words, Some(e)),
                }
            } else if let Some(q) = quote {
                if c == q {
                    quote = None;
                } else {
                    push_char(&mut word, c);
                }
            } else if c == '\'' || c == '"' {
                quote = Some(c);
            } else if c.is_ascii_whitespace() {
                break;
            } else {
                push_char(&mut word, c);
            }
        }
        // Bytes from `\x..` / octal escapes that do not form UTF-8 make an
        // assignment systemd ignores: so is the word.
        if let Ok(w) = String::from_utf8(word) {
            words.push(w);
        }
    }
}

fn push_char(word: &mut Vec<u8>, c: char) {
    let mut buf = [0u8; 4];
    word.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
}

/// One C escape after a backslash (systemd's `cunescape_one`).
fn unescape_one(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Result<Vec<u8>, String> {
    let c = chars.next().ok_or("a backslash at the end of the value")?;
    let simple = match c {
        'a' => Some(0x07),
        'b' => Some(0x08),
        'f' => Some(0x0c),
        'n' => Some(b'\n'),
        'r' => Some(b'\r'),
        't' => Some(b'\t'),
        'v' => Some(0x0b),
        '\\' => Some(b'\\'),
        '"' => Some(b'"'),
        '\'' => Some(b'\''),
        's' => Some(b' '),
        _ => None,
    };
    if let Some(b) = simple {
        return Ok(vec![b]);
    }
    let mut digits = |n: usize, radix: u32| -> Result<u32, String> {
        let mut v = 0u32;
        for _ in 0..n {
            let d = chars
                .next()
                .and_then(|d| d.to_digit(radix))
                .ok_or_else(|| format!("invalid escape \\{c}"))?;
            v = v * radix + d;
        }
        Ok(v)
    };
    let (v, byte) = match c {
        'x' => (digits(2, 16)?, true),
        'u' => (digits(4, 16)?, false),
        'U' => (digits(8, 16)?, false),
        '0'..='7' => {
            let rest = digits(2, 8)?;
            (c.to_digit(8).unwrap_or(0) * 64 + rest, true)
        }
        _ => return Err(format!("unknown escape \\{c}")),
    };
    if v == 0 {
        return Err("an escaped NUL".into());
    }
    if byte {
        return u8::try_from(v)
            .map(|b| vec![b])
            .map_err(|_| format!("invalid escape \\{c}"));
    }
    let ch = char::from_u32(v).ok_or_else(|| format!("invalid escape \\{c}"))?;
    let mut out = Vec::new();
    push_char(&mut out, ch);
    Ok(out)
}

/// What a unit specifier stands for. `None`: not reproduced here.
fn specifier(c: char, user: &str, uid: Option<u32>) -> Option<String> {
    let name = UNIT_FILE_NAME.trim_end_matches(".service");
    Some(match c {
        '%' => "%".into(),
        'n' => UNIT_FILE_NAME.into(),
        'N' | 'p' | 'P' | 'j' | 'J' => name.into(),
        'i' | 'I' => String::new(),
        'u' => user.into(),
        'U' => uid?.to_string(),
        'S' => "/var/lib".into(),
        'C' => "/var/cache".into(),
        'L' => "/var/log".into(),
        't' => "/run".into(),
        'E' => "/etc".into(),
        'T' => "/tmp".into(),
        'V' => "/var/tmp".into(),
        _ => return None,
    })
}

/// `text` with its specifiers resolved; `Err(c)`: `%c` is not reproduced.
fn specifiers(text: &str, user: &str, uid: Option<u32>) -> Result<String, char> {
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            // A trailing `%` stays.
            None => out.push('%'),
            Some(s) => out.push_str(&specifier(s, user, uid).ok_or(s)?),
        }
    }
    Ok(out)
}

/// A valid environment variable name (systemd's `env_name_is_valid`).
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A value systemd accepts: no control character but tab and newline.
fn valid_value(value: &str) -> bool {
    !value
        .chars()
        .any(|c| c.is_control() && c != '\t' && c != '\n')
}

/// `NAME=VALUE` split, when both are valid.
fn assignment(word: &str) -> Option<(String, String)> {
    let (k, v) = word.split_once('=')?;
    (valid_name(k) && valid_value(v)).then(|| (k.to_string(), v.to_string()))
}

/// The assignments of an environment file, the way systemd reads them
/// (systemd.exec(5), `EnvironmentFile=`): one `NAME=VALUE` per line; empty
/// lines, lines without `=` and lines starting with `#` or `;` are
/// ignored; an unquoted value keeps its inner white space, a backslash
/// keeps the next character and continues the line before a newline;
/// `'...'` is verbatim and `"..."` knows `\"`, `\\`, `` \` ``, `\$` and
/// the continuation, both may span lines; white space around the value
/// and after the name is dropped. Invalid names are ignored.
pub fn parse_env_file(text: &str) -> Vec<(String, String)> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum S {
        PreKey,
        Key,
        PreValue,
        Value,
        ValueEscape,
        Single,
        Double,
        DoubleEscape,
        Comment,
        CommentEscape,
    }
    let newline = |c: char| c == '\n' || c == '\r';
    let space = |c: char| c == ' ' || c == '\t' || newline(c);
    let mut out: Vec<(String, String)> = Vec::new();
    let mut state = S::PreKey;
    let mut key = String::new();
    let mut key_ws: Option<usize> = None;
    let mut value = String::new();
    let mut value_ws: Option<usize> = None;
    let push = |key: &mut String,
                key_ws: Option<usize>,
                value: &mut String,
                out: &mut Vec<(String, String)>| {
        if let Some(n) = key_ws {
            key.truncate(n);
        }
        if valid_name(key) && valid_value(value) {
            out.push((std::mem::take(key), std::mem::take(value)));
        }
        key.clear();
        value.clear();
    };
    for c in text.chars() {
        match state {
            S::PreKey => {
                if c == '#' || c == ';' {
                    state = S::Comment;
                } else if !space(c) {
                    state = S::Key;
                    key_ws = None;
                    key.push(c);
                }
            }
            S::Key => {
                if newline(c) {
                    state = S::PreKey;
                    key.clear();
                } else if c == '=' {
                    state = S::PreValue;
                    value_ws = None;
                } else {
                    if !space(c) {
                        key_ws = None;
                    } else if key_ws.is_none() {
                        key_ws = Some(key.len());
                    }
                    key.push(c);
                }
            }
            S::PreValue => {
                if newline(c) {
                    state = S::PreKey;
                    push(&mut key, key_ws, &mut value, &mut out);
                } else if c == '\'' {
                    state = S::Single;
                } else if c == '"' {
                    state = S::Double;
                } else if c == '\\' {
                    state = S::ValueEscape;
                } else if !space(c) {
                    state = S::Value;
                    value.push(c);
                }
            }
            S::Value => {
                if newline(c) {
                    state = S::PreKey;
                    if let Some(n) = value_ws {
                        value.truncate(n);
                    }
                    push(&mut key, key_ws, &mut value, &mut out);
                } else if c == '\\' {
                    state = S::ValueEscape;
                    value_ws = None;
                } else {
                    if !space(c) {
                        value_ws = None;
                    } else if value_ws.is_none() {
                        value_ws = Some(value.len());
                    }
                    value.push(c);
                }
            }
            S::ValueEscape => {
                state = S::Value;
                if !newline(c) {
                    value.push(c);
                }
            }
            S::Single => {
                if c == '\'' {
                    state = S::PreValue;
                } else {
                    value.push(c);
                }
            }
            S::Double => {
                if c == '"' {
                    state = S::PreValue;
                } else if c == '\\' {
                    state = S::DoubleEscape;
                } else {
                    value.push(c);
                }
            }
            S::DoubleEscape => {
                state = S::Double;
                if matches!(c, '"' | '\\' | '`' | '$') {
                    value.push(c);
                } else if c != '\n' {
                    value.push('\\');
                    value.push(c);
                }
            }
            S::Comment => {
                if c == '\\' {
                    state = S::CommentEscape;
                } else if newline(c) {
                    state = S::PreKey;
                }
            }
            S::CommentEscape => {
                state = if newline(c) { S::PreKey } else { S::Comment };
            }
        }
    }
    match state {
        S::Value => {
            if let Some(n) = value_ws {
                value.truncate(n);
            }
            push(&mut key, key_ws, &mut value, &mut out);
        }
        S::PreValue | S::ValueEscape | S::Single | S::Double | S::DoubleEscape => {
            push(&mut key, key_ws, &mut value, &mut out)
        }
        _ => {}
    }
    out
}

// ------------------------------------------------------ the environment

/// The environment settings of a unit and its drop-ins, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnitEnv {
    /// `Environment=` assignments that apply (after the last reset).
    pub assignments: Vec<(String, String)>,
    /// `EnvironmentFile=` entries that apply: the path and whether it may
    /// be missing (a leading `-`).
    pub files: Vec<(String, bool)>,
    /// `UnsetEnvironment=` words that apply.
    pub unset: Vec<String>,
    /// Settings systemd would ignore or this check does not reproduce
    /// (shown, never with a value).
    pub notes: Vec<String>,
    /// A setting this check cannot reproduce faithfully.
    pub unsupported: Option<String>,
}

impl UnitEnv {
    /// From the `[Service]` assignments ([`service_settings`]) of a unit
    /// running as `user` (uid `uid`, for the specifiers `%u`, `%U`).
    pub fn parse(settings: &[(String, String)], user: &str, uid: Option<u32>) -> Self {
        let mut env = Self::default();
        for (key, value) in settings {
            match key.as_str() {
                "Environment" if value.is_empty() => env.assignments.clear(),
                "Environment" => {
                    let (words, err) = unquote_words(value);
                    for w in words {
                        match specifiers(&w, user, uid) {
                            Ok(w) => match assignment(&w) {
                                Some(a) => env.assignments.push(a),
                                None => env.notes.push(format!(
                                    "an invalid Environment= assignment is ignored (as systemd \
                                     does): {}",
                                    name_of(&w)
                                )),
                            },
                            Err(s) => {
                                env.unsupported.get_or_insert(format!(
                                    "Environment= of {} uses the specifier %{s}, which this check \
                                     does not resolve",
                                    name_of(&w)
                                ));
                            }
                        }
                    }
                    if let Some(e) = err {
                        env.notes.push(format!(
                            "the rest of an Environment= line is ignored (as systemd does): {e}"
                        ));
                    }
                }
                "EnvironmentFile" if value.is_empty() => env.files.clear(),
                "EnvironmentFile" => match specifiers(value, user, uid) {
                    Ok(v) => {
                        let (optional, path) = match v.strip_prefix('-') {
                            Some(p) => (true, p.to_string()),
                            None => (false, v.clone()),
                        };
                        if !path.starts_with('/') {
                            env.notes.push(format!(
                                "EnvironmentFile={v} is not an absolute path and is ignored (as \
                                 systemd does)"
                            ));
                        } else if path.contains(['*', '?', '[']) {
                            env.unsupported.get_or_insert(format!(
                                "EnvironmentFile={v} is a wildcard pattern, which this check does \
                                 not expand"
                            ));
                        } else {
                            env.files.push((path, optional));
                        }
                    }
                    Err(s) => {
                        env.unsupported.get_or_insert(format!(
                            "EnvironmentFile={value} uses the specifier %{s}, which this check does \
                             not resolve"
                        ));
                    }
                },
                "UnsetEnvironment" if value.is_empty() => env.unset.clear(),
                "UnsetEnvironment" => {
                    let (words, _) = unquote_words(value);
                    env.unset.extend(
                        words
                            .into_iter()
                            .filter_map(|w| specifiers(&w, user, uid).ok()),
                    );
                }
                "PassEnvironment" if !value.is_empty() => env.notes.push(
                    "PassEnvironment= (variables of systemd's own environment) is not reproduced"
                        .into(),
                ),
                _ => {}
            }
        }
        env
    }

    /// Reads the environment files (as this process: root, like systemd)
    /// and assembles the environment the service gets.
    pub fn resolve(&self) -> Result<ServiceEnv, EnvProblem> {
        if let Some(u) = &self.unsupported {
            return Err(EnvProblem::Unsupported(u.clone()));
        }
        let mut vars: BTreeMap<String, String> = BTreeMap::new();
        vars.insert("PATH".into(), SERVICE_PATH.into());
        let mut from_unit: Vec<&str> = Vec::new();
        for (k, v) in &self.assignments {
            vars.insert(k.clone(), v.clone());
            if !from_unit.contains(&k.as_str()) {
                from_unit.push(k);
            }
        }
        let mut files = Vec::new();
        let mut skipped = Vec::new();
        for (path, optional) in &self.files {
            match read_env_file(Path::new(path)) {
                Ok(text) => {
                    let found = parse_env_file(&text);
                    files.push((PathBuf::from(path), found.len()));
                    vars.extend(found);
                }
                Err(_) if *optional => skipped.push(PathBuf::from(path)),
                Err(e) => {
                    return Err(EnvProblem::Refused(format!(
                        "the unit's EnvironmentFile={path} cannot be read ({e}): systemd does not \
                         start the service without it (write EnvironmentFile=-{path} if it may be \
                         missing)"
                    )))
                }
            }
        }
        for u in &self.unset {
            match u.split_once('=') {
                Some((k, v)) => {
                    if vars.get(k).is_some_and(|x| x == v) {
                        vars.remove(k);
                    }
                }
                None => {
                    vars.remove(u);
                }
            }
        }
        let from_unit = from_unit.iter().filter(|k| vars.contains_key(**k)).count();
        Ok(ServiceEnv {
            vars,
            from_unit,
            files,
            skipped,
            notes: self.notes.clone(),
        })
    }
}

/// The name of an assignment word (never its value).
fn name_of(word: &str) -> String {
    let name = word.split_once('=').map_or(word, |(k, _)| k);
    if name.chars().count() > 40 {
        format!("{}...", name.chars().take(40).collect::<String>())
    } else {
        name.to_string()
    }
}

/// An environment file, as systemd reads it: links followed, a regular
/// file only (a FIFO must not block the check).
fn read_env_file(path: &Path) -> std::io::Result<String> {
    use std::io::Read as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    let f = opts.open(path)?;
    let md = f.metadata()?;
    if !md.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    if md.len() > MAX_ENV_FILE {
        return Err(std::io::Error::other(format!(
            "larger than {MAX_ENV_FILE} bytes"
        )));
    }
    let mut buf = Vec::new();
    f.take(MAX_ENV_FILE).read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Why the unit's environment cannot be assembled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvProblem {
    /// systemd would not start the service (a required file is missing).
    Refused(String),
    /// This check cannot reproduce it.
    Unsupported(String),
}

/// The environment the service gets.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceEnv {
    /// Every variable, `PATH` included.
    pub vars: BTreeMap<String, String>,
    /// How many variables `Environment=` sets.
    pub from_unit: usize,
    /// The environment files read, with how many assignments each has.
    pub files: Vec<(PathBuf, usize)>,
    /// Optional files (`-`) that do not exist or cannot be read.
    pub skipped: Vec<PathBuf>,
    pub notes: Vec<String>,
}

impl ServiceEnv {
    /// The variables as a list for a child's environment.
    pub fn list(&self) -> Vec<(String, String)> {
        self.vars
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// A variable for `${VAR}` in the configuration.
    pub fn get(&self, name: &str) -> Option<String> {
        self.vars.get(name).cloned()
    }

    /// Whether the unit gives any variable (beyond `PATH`).
    pub fn is_empty(&self) -> bool {
        self.from_unit == 0 && self.files.iter().all(|(_, n)| *n == 0)
    }

    /// Where the variables come from, without a value: "1 variable from
    /// Environment=, 2 from /etc/shield/shield.env".
    pub fn describe(&self) -> String {
        let mut parts = vec![format!(
            "{} variable{} from Environment=",
            self.from_unit,
            if self.from_unit == 1 { "" } else { "s" }
        )];
        for (p, n) in &self.files {
            parts.push(format!("{n} from {}", p.display()));
        }
        for p in &self.skipped {
            parts.push(format!("-{} not present (optional)", p.display()));
        }
        parts.join(", ")
    }
}

/// A configuration file loaded with `${VAR}` taken from `env` (the
/// service's environment, not this process's).
pub fn load_config_with(
    path: &Path,
    env: &ServiceEnv,
) -> Result<shield_config::Config, shield_config::ConfigError> {
    let text = crate::fsafe::read_to_string_limited(path, crate::fsafe::MAX_CONFIG_BYTES).map_err(
        |source| shield_config::ConfigError::Io {
            path: path.display().to_string(),
            source,
        },
    )?;
    crate::fsafe::parse_config_with(&text, |k| env.get(k))
}

// ------------------------------------------------------------- the check

/// What a check run as the service account answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Exit status 0: the service would start.
    Accepted(Output),
    /// Exit status 1 with Shield's reasons: it would refuse.
    Refused(Output),
    /// It could not be made: why.
    Unchecked(String),
}

/// The command line of the check (no value of the environment in it).
pub fn check_args<'a>(user: &'a str, exe: &'a str, config: &'a str) -> [&'a str; 7] {
    ["-u", user, "--", exe, "--check", "--config", config]
}

/// Runs `exe --check --config CONFIG` as `user` with exactly the
/// service's environment, stopped after `limit`. `Err(NotFound)`: no
/// `runuser`.
pub fn run_check<H: Host>(
    host: &mut H,
    exe: &Path,
    user: &str,
    config: &Path,
    env: &ServiceEnv,
    limit: Duration,
) -> std::io::Result<Verdict> {
    let exe_s = exe.to_string_lossy();
    let config_s = config.to_string_lossy();
    let args = check_args(user, &exe_s, &config_s);
    let o = match host.run_env("runuser", &args, &env.list(), limit) {
        Ok(o) => o,
        Err(e) if e.kind() == std::io::ErrorKind::TimedOut => {
            return Ok(Verdict::Unchecked(format!(
                "the check did not finish within {} s and was stopped",
                limit.as_secs()
            )))
        }
        Err(e) => return Err(e),
    };
    let shield_said = o
        .stderr
        .lines()
        .any(|l| l.starts_with("error:") || l.starts_with("Error:"));
    Ok(match o.code {
        Some(0) => Verdict::Accepted(o),
        Some(1) if shield_said => Verdict::Refused(o),
        code => {
            let last = o
                .stderr
                .lines()
                .rfind(|l| !l.trim().is_empty())
                .unwrap_or("")
                .trim()
                .to_string();
            Verdict::Unchecked(format!(
                "runuser -u {user} -- {} --check ended with {}{}",
                exe.display(),
                code.map_or("a signal".into(), |c| format!("exit status {c}")),
                if last.is_empty() {
                    String::new()
                } else {
                    format!(": {last}")
                }
            ))
        }
    })
}

/// The reasons of a refusal as `error:` lines: Shield's own `error:`
/// lines, else its `Error:` with the causes (a configuration that does not
/// load), one line per listed problem.
pub fn error_lines(stderr: &str) -> Vec<String> {
    let own: Vec<String> = stderr
        .lines()
        .filter(|l| l.starts_with("error:"))
        .map(str::to_string)
        .collect();
    if !own.is_empty() {
        return own;
    }
    let mut head = None;
    let mut causes = Vec::new();
    let mut items = Vec::new();
    let mut in_causes = false;
    for l in stderr.lines() {
        if let Some(h) = l.strip_prefix("Error: ") {
            head = Some(h.trim().to_string());
            in_causes = false;
        } else if l.trim() == "Caused by:" {
            in_causes = true;
        } else if in_causes && !l.trim().is_empty() {
            let t = l.trim();
            let t = t
                .split_once(": ")
                .filter(|(n, _)| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
                .map_or(t, |(_, rest)| rest);
            match t.strip_prefix("- ") {
                Some(item) => items.push(item.to_string()),
                None => causes.push(t.trim_end_matches(':').to_string()),
            }
        }
    }
    if !items.is_empty() {
        return items.into_iter().map(|i| format!("error: {i}")).collect();
    }
    match head {
        Some(h) => {
            let mut line = format!("error: {h}");
            for c in causes {
                line.push_str(": ");
                line.push_str(&c);
            }
            vec![line]
        }
        None => Vec::new(),
    }
}

/// What `shield --check --service` was asked.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// `--config`: instead of the unit's.
    pub config: Option<PathBuf>,
    /// `--unit`: instead of the installed unit.
    pub unit: Option<PathBuf>,
    pub limit: Option<Duration>,
}

/// The result of `shield --check --service`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// 0, 1 or 2.
    pub code: i32,
    /// How the check was run (no value).
    pub header: Option<String>,
    /// What the check printed.
    pub output: Option<Output>,
    /// Further lines: the `error:` lines a refusal lacks, the reason the
    /// check could not be made, notes.
    pub lines: Vec<String>,
}

impl Outcome {
    fn unchecked(why: impl std::fmt::Display, todo: &str) -> Self {
        Self {
            code: 2,
            header: None,
            output: None,
            lines: vec![format!("service check: NOT checked: {why}. {todo}")],
        }
    }
}

/// `shield --check --service` against `host` and `layout`.
pub fn check_service<H: Host>(host: &mut H, layout: &Layout, req: &Request) -> Outcome {
    let by_hand = "Check the file itself instead: shield --check --config FILE (as the service \
                   account)";
    if !host.is_linux() {
        return Outcome::unchecked(
            "this is not Linux (it needs systemd's unit and runuser)",
            by_hand,
        );
    }
    if !host.is_root() {
        return Outcome::unchecked(
            "it needs root (to read the unit's environment files and run the check as the \
             service account)",
            "Run it as root: sudo shield --check --service",
        );
    }
    // The unit.
    let unit = match &req.unit {
        Some(u) => u.clone(),
        None => match layout.units.iter().find(|p| p.exists()) {
            Some(u) => u.clone(),
            None => {
                let list: Vec<String> = layout
                    .units
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                return Outcome::unchecked(
                    format!("there is no installed shield.service ({})", list.join(", ")),
                    "Install the package or run shield setup; or check the file itself: shield \
                     --check --config FILE",
                );
            }
        },
    };
    if std::fs::canonicalize(&unit).is_ok_and(|p| p == Path::new("/dev/null")) {
        return Outcome::unchecked(
            format!("the unit {} is masked", unit.display()),
            "Unmask it (systemctl unmask shield) and run the check again",
        );
    }
    let texts = match unit_texts(&unit, &layout.drop_in_dirs) {
        Ok(t) => t,
        Err(e) => {
            return Outcome::unchecked(
                format!("cannot read the unit {}: {e}", unit.display()),
                "Correct the unit file and run the check again",
            )
        }
    };
    let drop_ins = texts.len() - 1;
    let info = UnitInfo::parse(texts.iter().map(String::as_str));
    let settings = service_settings(texts.iter().map(String::as_str));
    let Some(user) = info.user.clone() else {
        return Outcome::unchecked(
            format!(
                "the unit {} has no User= (it would run Shield as root)",
                unit.display()
            ),
            "Use the shipped unit (deploy/systemd/shield.service); shield setup installs it",
        );
    };
    let Some(account) = host.account(&user) else {
        return Outcome::unchecked(
            format!(
                "the account {user} (User= of {}) does not exist",
                unit.display()
            ),
            "Create it (the package's pre-install script and shield setup do), then run the check \
             again",
        );
    };
    let config = req
        .config
        .clone()
        .or(info.config.clone())
        .unwrap_or_else(|| layout.config.clone());
    let env = match UnitEnv::parse(&settings, &user, Some(account.uid)).resolve() {
        Ok(e) => e,
        Err(EnvProblem::Unsupported(why)) => {
            return Outcome::unchecked(
                format!("the unit's environment cannot be reproduced: {why}"),
                "Run the check as the account with the variables set yourself",
            )
        }
        Err(EnvProblem::Refused(why)) => {
            return Outcome {
                code: 1,
                header: Some(header(&user, &unit, drop_ins, &config, None, None)),
                output: None,
                lines: vec![
                    format!("error: {why}"),
                    "the service would not start: systemd refuses to start it (see the error \
                     above)"
                        .into(),
                ],
            }
        }
    };
    let exe = match host.exe() {
        Ok(e) => e,
        Err(e) => return Outcome::unchecked(format!("cannot find this binary: {e}"), by_hand),
    };
    let head = header(&user, &unit, drop_ins, &config, Some(&exe), Some(&env));
    let limit = req.limit.unwrap_or(LIMIT);
    let notes: Vec<String> = env.notes.iter().map(|n| format!("note: {n}")).collect();
    match run_check(host, &exe, &user, &config, &env, limit) {
        Ok(Verdict::Accepted(o)) => Outcome {
            code: 0,
            header: Some(head),
            output: Some(o),
            lines: notes,
        },
        Ok(Verdict::Refused(o)) => {
            let mut lines = notes;
            if !o.stderr.lines().any(|l| l.starts_with("error:")) {
                lines.extend(error_lines(&o.stderr));
            }
            Outcome {
                code: 1,
                header: Some(head),
                output: Some(o),
                lines,
            }
        }
        Ok(Verdict::Unchecked(why)) => {
            let mut o = Outcome::unchecked(
                why,
                "Run it again; to see where it stops: runuser -u ACCOUNT -- shield --check \
                 --config FILE",
            );
            o.header = Some(head);
            o
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut o = Outcome::unchecked(
                "runuser (util-linux) is not installed",
                "Install util-linux, or run shield --check --config FILE as the service account \
                 with the unit's variables",
            );
            o.header = Some(head);
            o
        }
        Err(e) => {
            let mut o = Outcome::unchecked(format!("cannot run runuser: {e}"), by_hand);
            o.header = Some(head);
            o
        }
    }
}

/// The line that says how the check is run (never a value).
fn header(
    user: &str,
    unit: &Path,
    drop_ins: usize,
    config: &Path,
    exe: Option<&Path>,
    env: Option<&ServiceEnv>,
) -> String {
    let mut s = format!(
        "service check: as {user} (User= of {}{}), configuration {}",
        unit.display(),
        match drop_ins {
            0 => String::new(),
            1 => " and 1 drop-in".into(),
            n => format!(" and {n} drop-ins"),
        },
        config.display()
    );
    if let Some(e) = exe {
        s.push_str(&format!(", binary {}", e.display()));
    }
    if let Some(env) = env {
        s.push_str(&format!(
            ", the unit's environment: {} (values not shown; passed in the environment, not on \
             the command line)",
            env.describe()
        ));
    }
    s
}

/// The unit's text and its drop-ins' (`*.conf` of `dirs`, a name in an
/// earlier directory hiding the same name in a later one, applied in the
/// order of their names whatever their directory, as systemd does).
pub fn unit_texts(unit: &Path, dirs: &[PathBuf]) -> std::io::Result<Vec<String>> {
    let mut texts = vec![crate::fsafe::read_to_string_limited(unit, 1 << 20)?];
    let mut by_name: BTreeMap<std::ffi::OsString, PathBuf> = BTreeMap::new();
    for dir in dirs {
        let Ok(rd) = std::fs::read_dir(dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x == "conf") {
                by_name.entry(e.file_name()).or_insert(p);
            }
        }
    }
    for p in by_name.values() {
        // A drop-in linked to /dev/null is masked: empty.
        if std::fs::canonicalize(p).is_ok_and(|c| c == Path::new("/dev/null")) {
            continue;
        }
        texts.push(crate::fsafe::read_to_string_limited(p, 1 << 20)?);
    }
    Ok(texts)
}

/// `shield --check --service`: prints and returns the exit status.
#[cfg(unix)]
pub fn run(config: Option<&Path>, unit: Option<&Path>) -> i32 {
    let req = Request {
        config: config.map(Path::to_path_buf),
        unit: unit.map(Path::to_path_buf),
        limit: None,
    };
    let mut host = crate::provision::SystemHost;
    let o = check_service(&mut host, &Layout::system(), &req);
    print_outcome(&o, &mut std::io::stdout(), &mut std::io::stderr());
    o.code
}

#[cfg(not(unix))]
pub fn run(_: Option<&Path>, _: Option<&Path>) -> i32 {
    eprintln!(
        "service check: NOT checked: this is not Linux (it needs systemd's unit and runuser). \
         Check the file itself instead: shield --check --config FILE"
    );
    2
}

/// The outcome as the command prints it: the header and the check's
/// warnings and errors on stderr, its verdict on stdout, then the further
/// lines on stderr.
pub fn print_outcome(o: &Outcome, out: &mut dyn std::io::Write, err: &mut dyn std::io::Write) {
    if let Some(h) = &o.header {
        let _ = writeln!(err, "{h}");
    }
    if let Some(output) = &o.output {
        let _ = err.write_all(output.stderr.as_bytes());
        let _ = err.flush();
        let _ = out.write_all(output.stdout.as_bytes());
        let _ = out.flush();
    }
    for l in &o.lines {
        let _ = writeln!(err, "{l}");
    }
    let _ = err.flush();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::provision::Account;

    fn kv(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn unit_files_are_read_like_systemd() {
        let unit = "# a comment\n[Unit]\nEnvironment=NOT=service\n[Service]\n  User = shield \n\
                    ; another comment\nEnvironment=A=1 \\\n# a comment inside the continued line\n  \
                    B=2\nExecStart=/usr/bin/shield \\\\\nNoEquals\r\nEnvironment=C=3\r\n";
        assert_eq!(
            service_settings([unit]),
            kv(&[
                ("User", "shield"),
                ("Environment", "A=1    B=2"),
                ("ExecStart", "/usr/bin/shield \\\\"),
                ("Environment", "C=3"),
            ])
        );
        // A continuation at the end of the file still ends the line.
        assert_eq!(
            service_settings(["[Service]\nEnvironment=A=1 \\"]),
            kv(&[("Environment", "A=1")])
        );
    }

    #[test]
    fn environment_values_are_unquoted_like_systemd() {
        // systemd.exec(5)'s example.
        let (w, e) = unquote_words(r#""VAR1=word1 word2" VAR2=word3 "VAR3=$word 5 6""#);
        assert_eq!(w, ["VAR1=word1 word2", "VAR2=word3", "VAR3=$word 5 6"]);
        assert_eq!(e, None);
        let (w, e) = unquote_words(r#"A='x  y' B="q\"uote" C=a"b c"d D=\x41\101\u00e9\s\t E=\\"#);
        assert_eq!(w, ["A=x  y", "B=q\"uote", "C=ab cd", "D=AAé \t", "E=\\"]);
        assert_eq!(e, None);
        // An unknown escape or an unterminated quote ends the line there.
        let (w, e) = unquote_words(r#"A=1 B=\q C=3"#);
        assert_eq!(w, ["A=1"]);
        assert!(e.unwrap().contains("unknown escape"));
        let (w, e) = unquote_words(r#"A=1 "B=2"#);
        assert_eq!(w, ["A=1"]);
        assert_eq!(e.as_deref(), Some("unterminated quote"));
        assert!(unquote_words(r"A=\x00").1.is_some());
    }

    #[test]
    fn environment_files_are_read_like_systemd() {
        let text = "# comment\n; comment\n\nNOEQUALS\nA=1\n  B = two words  \nC=x\"y\"'z' \n\
                    D='single\nline two \\n'\nE=\"dq \\\"q\\\" \\$HOME \\a \\\\ \\\nnext\"\n\
                    F=con\\\ntinued\nG=keep\\ space\\\\\nexport H=1\n1BAD=x\nI=\nJ = ' padded '  \n\
                    # a comment ending in a backslash \\\nK=after the comment\r\nL=crlf\r\n\
                    M=#not a comment\nB=later wins";
        let got = parse_env_file(text);
        assert_eq!(
            got,
            kv(&[
                ("A", "1"),
                ("B", "two words"),
                ("C", "x\"y\"'z'"),
                ("D", "single\nline two \\n"),
                ("E", "dq \"q\" $HOME \\a \\ next"),
                ("F", "continued"),
                ("G", "keep space\\"),
                ("I", ""),
                ("J", " padded "),
                ("K", "after the comment"),
                ("L", "crlf"),
                ("M", "#not a comment"),
                ("B", "later wins"),
            ])
        );
        // The last line needs no newline; an open quote ends with the file.
        assert_eq!(parse_env_file("A='open"), kv(&[("A", "open")]));
        assert_eq!(parse_env_file("A=1   "), kv(&[("A", "1")]));
    }

    fn settings(texts: &[&str]) -> Vec<(String, String)> {
        service_settings(texts.iter().copied())
    }

    #[test]
    fn the_environment_is_assembled_like_systemd() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("shield.env");
        std::fs::write(&file, "B=from-file\nD=4\n").unwrap();
        let second = dir.path().join("second.env");
        std::fs::write(&second, "D=second\n").unwrap();
        let missing = dir.path().join("missing.env");
        let unit = format!(
            "[Service]\nEnvironment=X=dropped\nEnvironment=\nEnvironment=A=1 B=env\n\
             EnvironmentFile={}\nEnvironmentFile=-{}\n",
            file.display(),
            missing.display()
        );
        let drop_in = format!(
            "[Service]\nEnvironmentFile={}\nEnvironment=A=2 \"C=%n %% x\" E=gone\n\
             UnsetEnvironment=E\nPassEnvironment=LANG\n",
            second.display()
        );
        let u = UnitEnv::parse(&settings(&[&unit, &drop_in]), "shield", Some(990));
        let env = u.resolve().unwrap();
        // Files override Environment= wherever they are; later wins.
        assert_eq!(
            env.list(),
            kv(&[
                ("A", "2"),
                ("B", "from-file"),
                ("C", "shield.service % x"),
                ("D", "second"),
                ("PATH", SERVICE_PATH),
            ])
        );
        assert_eq!(env.from_unit, 3);
        assert_eq!(env.files, [(file.clone(), 2), (second.clone(), 1)]);
        assert_eq!(env.skipped, std::slice::from_ref(&missing));
        let d = env.describe();
        assert!(
            d.starts_with("3 variables from Environment=, 2 from "),
            "{d}"
        );
        assert!(d.contains("not present (optional)"), "{d}");
        assert!(!d.contains("from-file") && !d.contains("second\n"), "{d}");
        assert!(env.notes.iter().any(|n| n.contains("PassEnvironment")));
        // A required file that is missing: systemd does not start it.
        let unit = format!("[Service]\nEnvironmentFile={}\n", missing.display());
        match UnitEnv::parse(&settings(&[&unit]), "shield", None).resolve() {
            Err(EnvProblem::Refused(why)) => {
                assert!(why.contains("systemd does not start the service"), "{why}")
            }
            other => panic!("{other:?}"),
        }
        // An empty EnvironmentFile= resets the list.
        let unit = format!(
            "[Service]\nEnvironmentFile={}\nEnvironmentFile=\n",
            missing.display()
        );
        assert!(UnitEnv::parse(&settings(&[&unit]), "shield", None)
            .resolve()
            .is_ok());
        // What is not reproduced is said, never guessed.
        for unit in [
            "[Service]\nEnvironment=HOME=%h\n",
            "[Service]\nEnvironmentFile=/etc/shield/*.env\n",
        ] {
            assert!(matches!(
                UnitEnv::parse(&settings(&[unit]), "shield", None).resolve(),
                Err(EnvProblem::Unsupported(_))
            ));
        }
        let u = UnitEnv::parse(
            &settings(&["[Service]\nEnvironment=U=%u:%U 1X=bad\nEnvironmentFile=relative\n"]),
            "shield",
            Some(990),
        );
        assert_eq!(u.assignments, kv(&[("U", "shield:990")]));
        assert_eq!(u.notes.len(), 2, "{:?}", u.notes);
    }

    #[test]
    fn drop_ins_apply_in_name_order_and_hide_lower_ones() {
        let dir = tempfile::tempdir().unwrap();
        let unit = dir.path().join("shield.service");
        std::fs::write(&unit, "[Service]\nEnvironment=A=unit\n").unwrap();
        let etc = dir.path().join("etc.d");
        let usr = dir.path().join("usr.d");
        std::fs::create_dir_all(&etc).unwrap();
        std::fs::create_dir_all(&usr).unwrap();
        std::fs::write(etc.join("20-b.conf"), "[Service]\nEnvironment=A=etc-20\n").unwrap();
        std::fs::write(
            usr.join("10-a.conf"),
            "[Service]\nEnvironment=A=usr-10 B=1\n",
        )
        .unwrap();
        std::fs::write(usr.join("20-b.conf"), "[Service]\nEnvironment=A=usr-20\n").unwrap();
        std::fs::write(usr.join("30-c.conf"), "[Service]\nEnvironment=C=usr-30\n").unwrap();
        std::fs::write(usr.join("ignored.txt"), "[Service]\nEnvironment=A=txt\n").unwrap();
        std::os::unix::fs::symlink("/dev/null", etc.join("30-c.conf")).unwrap();
        let texts = unit_texts(&unit, &[etc, usr]).unwrap();
        assert_eq!(texts.len(), 3);
        let env = UnitEnv::parse(
            &service_settings(texts.iter().map(String::as_str)),
            "shield",
            None,
        )
        .resolve()
        .unwrap();
        assert_eq!(env.vars.get("A").map(String::as_str), Some("etc-20"));
        assert_eq!(env.vars.get("B").map(String::as_str), Some("1"));
        assert_eq!(env.vars.get("C"), None);
    }

    #[test]
    fn refusal_reasons_become_error_lines() {
        let stderr = "warning: TLS is off\nError: loading /etc/shield/shield.yaml\n\nCaused by:\n    \
                      invalid configuration:\n      - auth.keys \"a\" and \"b\" have the same secret\n      \
                      - auto_block.window_s must be above 0\n";
        assert_eq!(
            error_lines(stderr),
            [
                "error: auth.keys \"a\" and \"b\" have the same secret",
                "error: auto_block.window_s must be above 0"
            ]
        );
        let stderr = "Error: loading /etc/shield/shield.yaml\n\nCaused by:\n    0: cannot read config file x\n    1: Permission denied (os error 13)\n";
        assert_eq!(
            error_lines(stderr),
            ["error: loading /etc/shield/shield.yaml: cannot read config file x: Permission denied (os error 13)"]
        );
        let own = "error: tls: cannot read key\nError: Shield would refuse to start with this configuration (1 error(s) above)\n";
        assert_eq!(error_lines(own), ["error: tls: cannot read key"]);
    }

    /// A program run: name, arguments, environment.
    type Run = (String, Vec<String>, Vec<(String, String)>);
    type Setter = Box<dyn Fn(&mut Host1)>;

    /// A host for the service check.
    struct Host1 {
        linux: bool,
        root: bool,
        account: bool,
        exe: PathBuf,
        reply: std::io::Result<Output>,
        runs: Vec<Run>,
    }

    impl Host1 {
        fn new(exe: &Path) -> Self {
            Self {
                linux: true,
                root: true,
                account: true,
                exe: exe.to_path_buf(),
                reply: Ok(Output {
                    code: Some(0),
                    stdout: "configuration OK\n".into(),
                    stderr: "warning: TLS is disabled\n".into(),
                }),
                runs: Vec::new(),
            }
        }
    }

    impl Host for Host1 {
        fn is_linux(&self) -> bool {
            self.linux
        }
        fn is_root(&self) -> bool {
            self.root
        }
        fn systemd_running(&self) -> bool {
            true
        }
        fn exe(&self) -> std::io::Result<PathBuf> {
            Ok(self.exe.clone())
        }
        fn run(&mut self, _: &str, _: &[&str]) -> std::io::Result<Output> {
            panic!("the service check runs nothing but the check")
        }
        fn run_env(
            &mut self,
            program: &str,
            args: &[&str],
            env: &[(String, String)],
            limit: Duration,
        ) -> std::io::Result<Output> {
            assert_eq!(limit, LIMIT);
            self.runs.push((
                program.to_string(),
                args.iter().map(|a| a.to_string()).collect(),
                env.to_vec(),
            ));
            match &self.reply {
                Ok(o) => Ok(o.clone()),
                Err(e) => Err(std::io::Error::from(e.kind())),
            }
        }
        fn account(&mut self, _: &str) -> Option<Account> {
            self.account.then_some(Account { uid: 990, gid: 990 })
        }
        fn group_exists(&mut self, _: &str) -> bool {
            true
        }
        fn chown(
            &mut self,
            _: std::os::fd::BorrowedFd<'_>,
            _: &Path,
            _: Account,
        ) -> std::io::Result<()> {
            unreachable!()
        }
        fn port_free(&mut self, _: std::net::SocketAddr) -> bool {
            unreachable!()
        }
        fn health(&mut self, _: &str) -> Result<(), String> {
            unreachable!()
        }
        fn self_test(
            &mut self,
            _: &shield_config::Config,
            _: Option<String>,
        ) -> Vec<crate::doctor::Check> {
            unreachable!()
        }
        fn bypass(&mut self, _: &shield_config::Config) -> Option<crate::doctor::Bypass> {
            unreachable!()
        }
        fn sleep(&mut self, _: Duration) {}
    }

    struct Tree {
        _dir: tempfile::TempDir,
        root: PathBuf,
        layout: Layout,
    }

    const SECRET: &str = "sk-team-secret-value-0123456789abcdef";

    fn tree() -> Tree {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let units = root.join("usr/lib/systemd/system");
        let drop_ins = root.join("etc/systemd/system/shield.service.d");
        std::fs::create_dir_all(&units).unwrap();
        std::fs::create_dir_all(&drop_ins).unwrap();
        std::fs::create_dir_all(root.join("etc/shield")).unwrap();
        std::fs::write(
            units.join("shield.service"),
            "[Service]\nUser=shield\nExecStart=/usr/local/bin/shield --config /etc/shield/shield.yaml --log-format json\nEnvironment=SHIELD_MODELS_DIR=/srv/models\n",
        )
        .unwrap();
        let env = root.join("etc/shield/shield.env");
        std::fs::write(&env, format!("TEAM_KEY=\"{SECRET}\"\n# comment\nOTHER=1\n")).unwrap();
        std::fs::write(
            drop_ins.join("env.conf"),
            format!(
                "[Service]\nEnvironmentFile={}\nEnvironmentFile=-{}/absent.env\n",
                env.display(),
                root.display()
            ),
        )
        .unwrap();
        let layout = Layout {
            config: root.join("etc/shield/shield.yaml"),
            data_dir: root.join("var/lib/shield"),
            units: vec![
                root.join("etc/systemd/system/shield.service"),
                units.join("shield.service"),
            ],
            drop_ins: drop_ins.clone(),
            drop_in_dirs: vec![drop_ins],
            unit_install: root.join("etc/systemd/system/shield.service"),
            hidden: Vec::new(),
            nologin: Vec::new(),
        };
        Tree {
            _dir: dir,
            root,
            layout,
        }
    }

    fn printed(o: &Outcome) -> String {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        print_outcome(o, &mut out, &mut err);
        String::from_utf8(err).unwrap() + &String::from_utf8(out).unwrap()
    }

    #[test]
    fn the_check_runs_this_binary_as_the_unit_runs_the_service() {
        let t = tree();
        let exe = t.root.join("usr/local/bin/.shield.new.abc");
        let mut host = Host1::new(&exe);
        let o = check_service(&mut host, &t.layout, &Request::default());
        assert_eq!(o.code, 0, "{o:?}");
        // This binary (the staged file), the unit's User= and
        // configuration; nothing else on the command line.
        assert_eq!(host.runs.len(), 1);
        let (program, args, env) = &host.runs[0];
        assert_eq!(program, "runuser");
        assert_eq!(
            args,
            &[
                "-u",
                "shield",
                "--",
                exe.to_str().unwrap(),
                "--check",
                "--config",
                "/etc/shield/shield.yaml"
            ]
        );
        // Exactly the unit's environment (and systemd's PATH): nothing of
        // this process's own.
        assert_eq!(
            env,
            &kv(&[
                ("OTHER", "1"),
                ("PATH", SERVICE_PATH),
                ("SHIELD_MODELS_DIR", "/srv/models"),
                ("TEAM_KEY", SECRET),
            ])
        );
        assert!(!args.iter().any(|a| a.contains(SECRET)));
        let text = printed(&o);
        assert!(!text.contains(SECRET), "{text}");
        let first = text.lines().next().unwrap();
        assert!(
            first.starts_with("service check: as shield (User= of "),
            "{first}"
        );
        assert!(first.contains("and 1 drop-in"), "{first}");
        assert!(
            first.contains("the unit's environment: 1 variable from Environment=, 2 from "),
            "{first}"
        );
        assert!(
            first.contains("absent.env not present (optional)"),
            "{first}"
        );
        assert!(text.contains("warning: TLS is disabled\n"), "{text}");
        assert!(text.ends_with("configuration OK\n"), "{text}");
        // --config overrides the unit's; --unit replaces the installed unit.
        let staged = t.root.join("staged.service");
        std::fs::write(
            &staged,
            "[Service]\nUser=other\nExecStart=/opt/bin/shield --config /etc/other.yaml\n",
        )
        .unwrap();
        let req = Request {
            config: Some(PathBuf::from("/etc/shield/test.yaml")),
            unit: Some(staged),
            limit: None,
        };
        host.runs.clear();
        assert_eq!(check_service(&mut host, &t.layout, &req).code, 0);
        assert_eq!(host.runs[0].1[1], "other");
        assert_eq!(host.runs[0].1[6], "/etc/shield/test.yaml");
        // The installed drop-ins still apply.
        assert!(host.runs[0].2.iter().any(|(k, _)| k == "TEAM_KEY"));
    }

    #[test]
    fn exit_statuses() {
        let t = tree();
        let exe = PathBuf::from("/usr/local/bin/shield");
        // 1: Shield refuses; a configuration that does not load gets its
        // reasons as error: lines.
        let mut host = Host1::new(&exe);
        host.reply = Ok(Output {
            code: Some(1),
            stdout: String::new(),
            stderr: "Error: loading /etc/shield/shield.yaml\n\nCaused by:\n    invalid configuration:\n      - auth.keys \"a\" and \"b\" have the same secret\n".into(),
        });
        let o = check_service(&mut host, &t.layout, &Request::default());
        assert_eq!(o.code, 1);
        let text = printed(&o);
        assert!(
            text.contains("\nerror: auth.keys \"a\" and \"b\" have the same secret\n"),
            "{text}"
        );
        // 1: a required environment file is missing (systemd refuses).
        std::fs::remove_file(t.root.join("etc/shield/shield.env")).unwrap();
        let mut host = Host1::new(&exe);
        let o = check_service(&mut host, &t.layout, &Request::default());
        assert_eq!(o.code, 1);
        assert!(host.runs.is_empty());
        let text = printed(&o);
        assert!(
            text.contains("error: the unit's EnvironmentFile="),
            "{text}"
        );
        std::fs::write(t.root.join("etc/shield/shield.env"), "A=1\n").unwrap();
        // 2: each with one line that says what to do.
        let cases: Vec<(Setter, &str)> = vec![
            (Box::new(|h| h.linux = false), "this is not Linux"),
            (
                Box::new(|h| h.root = false),
                "sudo shield --check --service",
            ),
            (
                Box::new(|h| h.account = false),
                "the account shield (User= of",
            ),
            (
                Box::new(|h| h.reply = Err(std::io::ErrorKind::NotFound.into())),
                "runuser (util-linux) is not installed",
            ),
            (
                Box::new(|h| h.reply = Err(std::io::ErrorKind::TimedOut.into())),
                "did not finish within 240 s",
            ),
            (
                Box::new(|h| {
                    h.reply = Ok(Output {
                        code: Some(1),
                        stdout: String::new(),
                        stderr: "runuser: user shield does not exist\n".into(),
                    })
                }),
                "ended with exit status 1: runuser: user shield does not exist",
            ),
            (
                Box::new(|h| {
                    h.reply = Ok(Output {
                        code: None,
                        ..Output::default()
                    })
                }),
                "ended with a signal",
            ),
        ];
        for (set, want) in cases {
            let mut host = Host1::new(&exe);
            set(&mut host);
            let o = check_service(&mut host, &t.layout, &Request::default());
            assert_eq!(o.code, 2, "{want}: {o:?}");
            let last = o.lines.last().unwrap();
            assert!(last.starts_with("service check: NOT checked: "), "{last}");
            assert!(last.contains(want), "{want}: {last}");
            assert_eq!(o.lines.len(), 1, "{o:?}");
        }
        // No unit; a unit without User=.
        let mut host = Host1::new(&exe);
        let mut layout = t.layout.clone();
        layout.units = vec![t.root.join("nothing.service")];
        let o = check_service(&mut host, &layout, &Request::default());
        assert_eq!(o.code, 2);
        assert!(o.lines[0].contains("there is no installed shield.service"));
        let bare = t.root.join("bare.service");
        std::fs::write(&bare, "[Service]\nExecStart=/usr/local/bin/shield\n").unwrap();
        let o = check_service(
            &mut host,
            &t.layout,
            &Request {
                unit: Some(bare),
                ..Request::default()
            },
        );
        assert_eq!(o.code, 2);
        assert!(o.lines[0].contains("has no User="));
        assert!(host.runs.is_empty());
    }
}
