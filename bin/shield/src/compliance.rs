//! `shield doctor --compliance`: a self-check of the configuration against
//! the items a Korean information-security review asks about (the PIPA
//! safety measures standard, ISMS-P certification criteria).
//!
//! [`evaluate`] is a pure function of the configuration and a few facts
//! about the host ([`Facts`]); only [`Facts::gather`] does I/O. Nothing is
//! changed and the running Shield is not contacted.
//!
//! The Korean texts below are report data. Ids, statuses and configuration
//! key names are the same in both languages.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::json;
use shield_config::{
    AdminRole, AdminTokenConfig, ClientAuthMode, Config, DlpAction, EgressDefault, FailurePolicy,
    HistoryDriver, InboundAction, MessageLanguage, Mode, PromptDlpRole, TlsConfig,
    SIEM_ACCESS_LOG_TYPE, SIEM_ADMIN_AUDIT_TYPE,
};
use shield_core::datetime::{self, UtcDateTime};

use crate::doctor::{Bypass, FileFinding, FileIssue, Status as DoctorStatus};
use crate::hardening::ALLOW_CORE_DUMPS_ENV;
use crate::init::{host_is_loopback, split_host_port};

pub const PROFILE: &str = "kr-enterprise";

const DISCLAIMER_EN: &str = "This report is a self-check aid against the listed references. It is \
     not a certification and not a legal opinion. It reads the configuration and this host, not \
     the running Shield.";
const DISCLAIMER_KO: &str = "이 보고서는 기재된 근거 기준에 대한 자체 점검 보조 자료이며, 인증이나 법률 \
     자문이 아닙니다. 설정 파일과 점검을 실행한 호스트만 확인하며, 실행 중인 Shield 는 조회하지 않습니다.";

// Reference documents and criteria (quoted as they are in both languages).
const PIPA_RRN: &str = "개인정보 보호법 제24조의2(주민등록번호 처리의 제한)";
const PIPA_SAFETY: &str = "개인정보 보호법 제29조(안전조치의무)";
const SM_ACCESS_RIGHTS: &str = "개인정보의 안전성 확보조치 기준 제5조(접근 권한의 관리)";
const SM_ACCESS_CONTROL: &str = "개인정보의 안전성 확보조치 기준 제6조(접근통제)";
const SM_ENCRYPTION: &str = "개인정보의 안전성 확보조치 기준 제7조(개인정보의 암호화)";
const SM_ACCESS_LOGS: &str = "개인정보의 안전성 확보조치 기준 제8조(접속기록의 보관 및 점검)";
const ISMS_2_2_2: &str = "ISMS-P 2.2.2 직무 분리";
const ISMS_2_5_1: &str = "ISMS-P 2.5.1 사용자 계정 관리";
const ISMS_2_5_2: &str = "ISMS-P 2.5.2 사용자 식별";
const ISMS_2_5_3: &str = "ISMS-P 2.5.3 사용자 인증";
const ISMS_2_5_4: &str = "ISMS-P 2.5.4 비밀번호 관리";
const ISMS_2_5_5: &str = "ISMS-P 2.5.5 특수 계정 및 권한 관리";
const ISMS_2_5_6: &str = "ISMS-P 2.5.6 접근권한 검토";
const ISMS_2_6_1: &str = "ISMS-P 2.6.1 네트워크 접근";
const ISMS_2_6_2: &str = "ISMS-P 2.6.2 정보시스템 접근";
const ISMS_2_6_6: &str = "ISMS-P 2.6.6 원격접근 통제";
const ISMS_2_6_7: &str = "ISMS-P 2.6.7 인터넷 접속 통제";
const ISMS_2_7_1: &str = "ISMS-P 2.7.1 암호정책 적용";
const ISMS_2_7_2: &str = "ISMS-P 2.7.2 암호키 관리";
const ISMS_2_9_4: &str = "ISMS-P 2.9.4 로그 및 접속기록 관리";
const ISMS_2_9_5: &str = "ISMS-P 2.9.5 로그 및 접속기록 점검";
const ISMS_2_9_6: &str = "ISMS-P 2.9.6 시간 동기화";
const ISMS_2_10_1: &str = "ISMS-P 2.10.1 보안시스템 운영";
const ISMS_2_10_5: &str = "ISMS-P 2.10.5 정보전송 보안";
const ISMS_2_10_8: &str = "ISMS-P 2.10.8 패치관리";
const ISMS_2_11_2: &str = "ISMS-P 2.11.2 취약점 점검 및 조치";
const ISMS_2_11_3: &str = "ISMS-P 2.11.3 이상행위 분석 및 모니터링";

/// Report language.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Lang {
    Ko,
    En,
}

impl Lang {
    fn as_str(self) -> &'static str {
        match self {
            Lang::Ko => "ko",
            Lang::En => "en",
        }
    }

    fn pick(self, en: &'static str, ko: &'static str) -> &'static str {
        match self {
            Lang::En => en,
            Lang::Ko => ko,
        }
    }
}

/// `--lang` when not given: `ko` when `messages.language` is `ko` or the
/// locale (`LC_ALL`, else `LANG`, as POSIX orders them) starts with `ko`.
pub fn default_lang(cfg: Option<&Config>, env: impl Fn(&str) -> Option<String>) -> Lang {
    if cfg.is_some_and(|c| c.messages.language == MessageLanguage::Ko) {
        return Lang::Ko;
    }
    let locale = env("LC_ALL")
        .filter(|v| !v.is_empty())
        .or_else(|| env("LANG"))
        .unwrap_or_default();
    if locale.starts_with("ko") {
        Lang::Ko
    } else {
        Lang::En
    }
}

/// `format!` of the English or the Korean text.
macro_rules! tr {
    ($lang:expr, $en:literal, $ko:literal) => {
        match $lang {
            Lang::En => format!($en),
            Lang::Ko => format!($ko),
        }
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Pass,
    Warn,
    Fail,
    /// Cannot be verified from the configuration: check by hand.
    Manual,
    NotApplicable,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Manual => "MANUAL",
            Status::NotApplicable => "N/A",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Area {
    Transport,
    Access,
    Logging,
    Data,
    Enforcement,
    Network,
    System,
}

impl Area {
    fn name(self, l: Lang) -> &'static str {
        match self {
            Area::Transport => l.pick("Transport", "전송 구간 보호"),
            Area::Access => l.pick("Authentication and access", "인증 및 접근통제"),
            Area::Logging => l.pick("Logging and audit", "로그 및 접속기록"),
            Area::Data => l.pick("Data protection", "개인정보 및 기밀 보호"),
            Area::Enforcement => l.pick("Enforcement", "보안 정책 운영"),
            Area::Network => l.pick("Network", "네트워크"),
            Area::System => l.pick("System", "시스템"),
        }
    }
}

/// Whether the model server answers around Shield (NET-01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Network {
    /// Its port also answers on this address of the host.
    Open(SocketAddr),
    /// It answers on loopback, not on this address.
    Closed(SocketAddr),
    /// Nothing answers on the upstream port: not checkable now.
    ServerDown(u16),
    NoExternalAddress,
    Remote(String),
    /// `upstream.url` has no host and port to check.
    Unknown,
}

/// What [`evaluate`] needs to know besides the configuration.
#[derive(Debug, Clone)]
pub struct Facts {
    pub now: UtcDateTime,
    /// `SHIELD_ADMIN_TOKEN` is set (and long enough to be accepted).
    pub env_admin_token: bool,
    /// `SHIELD_ALLOW_CORE_DUMPS` is set.
    pub core_dumps_env: bool,
    pub running_as_root: bool,
    /// Owner of the configuration file; `None` when unknown.
    pub config_uid: Option<u32>,
    /// Owner of the history data directory; `None` when unknown.
    pub data_dir_uid: Option<u32>,
    pub data_dir_mode: Option<u32>,
    /// `doctor`'s permission checks.
    pub files: Vec<FileFinding>,
    /// The `secrets/` directory next to the config, when it exists but
    /// cannot be listed.
    pub secrets_unlisted: Option<PathBuf>,
    pub network: Network,
}

/// `(owner uid, mode)` of `p` (Unix).
fn owner_and_mode(p: &Path) -> (Option<u32>, Option<u32>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        match std::fs::metadata(p) {
            Ok(m) => (Some(m.uid()), Some(m.mode() & 0o777)),
            Err(_) => (None, None),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = p;
        (None, None)
    }
}

async fn answers(host: &str, port: u16) -> bool {
    matches!(
        tokio::time::timeout(
            Duration::from_millis(500),
            tokio::net::TcpStream::connect((host, port))
        )
        .await,
        Ok(Ok(_))
    )
}

async fn probe_network(cfg: &Config) -> Network {
    match crate::doctor::probe_bypass(cfg).await {
        Some(Bypass::Open { ip, port }) => Network::Open(SocketAddr::new(ip, port)),
        Some(Bypass::Closed { ip, port }) => match split_host_port(&cfg.upstream.url) {
            // A closed port proves nothing while the server is not running.
            Some((host, _)) if answers(&host, port).await => {
                Network::Closed(SocketAddr::new(ip, port))
            }
            _ => Network::ServerDown(port),
        },
        Some(Bypass::NoExternalAddress) => Network::NoExternalAddress,
        Some(Bypass::Remote { host }) => Network::Remote(host),
        None => Network::Unknown,
    }
}

impl Facts {
    /// Looks at the files and local sockets (reads only).
    pub fn gather(cfg: &Config, config_path: &Path) -> anyhow::Result<Self> {
        let data_dir = sqlite_file(&cfg.history.url).map(|f| match Path::new(f).parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        });
        let (data_dir_uid, data_dir_mode) =
            data_dir.as_deref().map_or((None, None), owner_and_mode);
        let secrets_unlisted = config_path.parent().map(|p| p.join("secrets")).filter(|d| {
            std::fs::read_dir(d).is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
        });
        #[cfg(unix)]
        let running_as_root = rustix::process::geteuid().is_root();
        #[cfg(not(unix))]
        let running_as_root = false;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        Ok(Self {
            now: UtcDateTime::now(),
            env_admin_token: crate::preflight::env_admin_token().ok().flatten().is_some(),
            core_dumps_env: std::env::var_os(ALLOW_CORE_DUMPS_ENV).is_some_and(|v| !v.is_empty()),
            running_as_root,
            config_uid: owner_and_mode(config_path).0,
            data_dir_uid,
            data_dir_mode,
            files: crate::doctor::file_findings(cfg, config_path, false),
            secrets_unlisted,
            network: runtime.block_on(probe_network(cfg)),
        })
    }
}

/// What a check concluded.
#[derive(Debug, Clone)]
struct Outcome {
    status: Status,
    detail: String,
    remediation: String,
    /// Show the detail in the text report even when the check passes.
    noted: bool,
}

impl Outcome {
    fn new(status: Status, detail: String, remediation: String) -> Self {
        Self {
            status,
            detail,
            remediation,
            noted: false,
        }
    }
    fn pass(detail: String) -> Self {
        Self::new(Status::Pass, detail, String::new())
    }
    fn warn(detail: String, remediation: String) -> Self {
        Self::new(Status::Warn, detail, remediation)
    }
    fn fail(detail: String, remediation: String) -> Self {
        Self::new(Status::Fail, detail, remediation)
    }
    fn manual(detail: String, remediation: String) -> Self {
        Self::new(Status::Manual, detail, remediation)
    }
    fn na(detail: String) -> Self {
        Self::new(Status::NotApplicable, detail, String::new())
    }
    fn noted(mut self) -> Self {
        self.noted = true;
        self
    }
}

/// One line of the report.
#[derive(Debug, Clone)]
pub struct Finding {
    pub id: &'static str,
    pub area: Area,
    pub title: &'static str,
    pub status: Status,
    pub detail: String,
    pub remediation: String,
    pub references: &'static [&'static str],
    noted: bool,
}

struct Def {
    id: &'static str,
    area: Area,
    title: (&'static str, &'static str),
    references: &'static [&'static str],
    run: fn(&Config, &Facts, Lang) -> Outcome,
}

const CHECKS: &[Def] = &[
    Def {
        id: "TLS-01",
        area: Area::Transport,
        title: ("API listener uses TLS", "API 수신 구간 TLS 암호화"),
        references: &[SM_ENCRYPTION, ISMS_2_7_1, ISMS_2_10_5],
        run: tls_01,
    },
    Def {
        id: "TLS-02",
        area: Area::Transport,
        title: (
            "Link to the model server is protected",
            "모델 서버(upstream) 구간 보호",
        ),
        references: &[SM_ENCRYPTION, ISMS_2_7_1, ISMS_2_10_5],
        run: tls_02,
    },
    Def {
        id: "AUTH-01",
        area: Area::Access,
        title: ("Clients are authenticated", "클라이언트 인증"),
        references: &[SM_ACCESS_RIGHTS, SM_ACCESS_CONTROL, ISMS_2_5_3],
        run: auth_01,
    },
    Def {
        id: "AUTH-02",
        area: Area::Access,
        title: ("API keys expire", "API 키 유효기간 설정"),
        references: &[ISMS_2_5_4, ISMS_2_5_6],
        run: auth_02,
    },
    Def {
        id: "AUTH-03",
        area: Area::Access,
        title: ("Rate limits are on", "요청 속도 제한 적용"),
        references: &[ISMS_2_6_2],
        run: auth_03,
    },
    Def {
        id: "AUTH-04",
        area: Area::Access,
        title: (
            "API keys are limited to source networks",
            "API 키 접속 위치 제한",
        ),
        references: &[SM_ACCESS_CONTROL, ISMS_2_6_1, ISMS_2_6_2],
        run: auth_04,
    },
    Def {
        id: "ADM-01",
        area: Area::Access,
        title: ("Admin API exposure", "관리자 API 노출 범위"),
        references: &[SM_ACCESS_CONTROL, ISMS_2_6_2, ISMS_2_6_6],
        run: adm_01,
    },
    Def {
        id: "ADM-02",
        area: Area::Access,
        title: ("Admin source addresses are limited", "관리자 접속 IP 제한"),
        references: &[SM_ACCESS_CONTROL, ISMS_2_6_2, ISMS_2_6_6],
        run: adm_02,
    },
    Def {
        id: "ADM-03",
        area: Area::Access,
        title: (
            "Individual administrator accounts",
            "관리자 개인별 계정 사용",
        ),
        references: &[SM_ACCESS_RIGHTS, ISMS_2_5_1, ISMS_2_5_2],
        run: adm_03,
    },
    Def {
        id: "ADM-04",
        area: Area::Access,
        title: ("Separation of duties", "직무 분리(관리자 역할 구분)"),
        references: &[ISMS_2_2_2, ISMS_2_5_5],
        run: adm_04,
    },
    Def {
        id: "ADM-05",
        area: Area::Access,
        title: ("Admin tokens expire", "관리자 토큰 유효기간 설정"),
        references: &[ISMS_2_5_4, ISMS_2_5_6],
        run: adm_05,
    },
    Def {
        id: "ADM-06",
        area: Area::Access,
        title: (
            "Administrators use a second factor",
            "관리자 다중 인증(2단계 인증)",
        ),
        references: &[SM_ACCESS_CONTROL, ISMS_2_5_3, ISMS_2_6_6],
        run: adm_06,
    },
    Def {
        id: "ADM-07",
        area: Area::Access,
        title: (
            "The web console signs out idle administrators",
            "웹 콘솔 무활동 자동 로그아웃",
        ),
        references: &[SM_ACCESS_CONTROL, ISMS_2_6_2],
        run: adm_07,
    },
    Def {
        id: "LOG-01",
        area: Area::Logging,
        title: (
            "Security events are kept at least one year",
            "보안 이벤트 1년 이상 보관",
        ),
        references: &[SM_ACCESS_LOGS, ISMS_2_9_4],
        run: log_01,
    },
    Def {
        id: "LOG-02",
        area: Area::Logging,
        title: (
            "Request (access) records are kept at least one year",
            "요청(접속) 기록 1년 이상 보관",
        ),
        references: &[SM_ACCESS_LOGS, ISMS_2_9_4],
        run: log_02,
    },
    Def {
        id: "LOG-03",
        area: Area::Logging,
        title: (
            "Records are tamper evident and durable",
            "기록의 위·변조 확인 및 영속 저장",
        ),
        references: &[SM_ACCESS_LOGS, ISMS_2_9_4],
        run: log_03,
    },
    Def {
        id: "LOG-04",
        area: Area::Logging,
        title: ("Events leave the machine", "보안 이벤트 외부 전송"),
        references: &[ISMS_2_9_4, ISMS_2_9_5, ISMS_2_11_3],
        run: log_04,
    },
    Def {
        id: "LOG-05",
        area: Area::Logging,
        title: (
            "Administrator audit trail leaves the machine",
            "관리자 접속기록 외부 전송",
        ),
        references: &[ISMS_2_9_4, ISMS_2_9_5, ISMS_2_11_3],
        run: log_05,
    },
    Def {
        id: "LOG-06",
        area: Area::Logging,
        title: ("Clock synchronisation", "시각 동기화"),
        references: &[ISMS_2_9_6],
        run: log_06,
    },
    Def {
        id: "LOG-07",
        area: Area::Logging,
        title: (
            "Access records leave the machine",
            "요청(접속) 기록 외부 전송",
        ),
        references: &[SM_ACCESS_LOGS, ISMS_2_9_4, ISMS_2_9_5],
        run: log_07,
    },
    Def {
        id: "DATA-01",
        area: Area::Data,
        title: (
            "Request DLP for unique identifiers",
            "요청 내 고유식별정보(주민등록번호) 유출 방지",
        ),
        references: &[PIPA_RRN, PIPA_SAFETY],
        run: data_01,
    },
    Def {
        id: "DATA-02",
        area: Area::Data,
        title: ("Response DLP", "응답 내 개인정보 유출 방지"),
        references: &[PIPA_RRN, PIPA_SAFETY],
        run: data_02,
    },
    Def {
        id: "DATA-03",
        area: Area::Data,
        title: ("Stored raw prompts are encrypted", "저장 원문 암호화"),
        references: &[SM_ENCRYPTION, ISMS_2_7_1],
        run: data_03,
    },
    Def {
        id: "DATA-04",
        area: Area::Data,
        title: ("File permissions", "설정·키 파일 접근권한"),
        references: &[ISMS_2_7_2, ISMS_2_6_2],
        run: data_04,
    },
    Def {
        id: "POL-01",
        area: Area::Enforcement,
        title: ("Attacks are blocked (enforcement)", "공격 차단 모드 운영"),
        references: &[ISMS_2_10_1],
        run: pol_01,
    },
    Def {
        id: "POL-02",
        area: Area::Enforcement,
        title: ("Fail closed", "검사 실패 시 차단(fail-closed)"),
        references: &[ISMS_2_10_1],
        run: pol_02,
    },
    Def {
        id: "POL-03",
        area: Area::Enforcement,
        title: ("Auto-block is enforcing", "자동 차단 적용"),
        references: &[ISMS_2_11_3],
        run: pol_03,
    },
    Def {
        id: "NET-01",
        area: Area::Network,
        title: (
            "Model server cannot be reached around Shield",
            "모델 서버 우회 접근 차단",
        ),
        references: &[ISMS_2_6_1],
        run: net_01,
    },
    Def {
        id: "NET-02",
        area: Area::Network,
        title: (
            "Egress guard for the model server",
            "모델 서버의 외부 통신 통제",
        ),
        references: &[ISMS_2_6_7],
        run: net_02,
    },
    Def {
        id: "SYS-01",
        area: Area::System,
        title: ("Not running as root", "root 계정 미사용"),
        references: &[ISMS_2_5_5],
        run: sys_01,
    },
    Def {
        id: "SYS-02",
        area: Area::System,
        title: ("Core dumps are disabled", "코어 덤프 비활성화"),
        references: &[ISMS_2_10_1],
        run: sys_02,
    },
    Def {
        id: "SYS-03",
        area: Area::System,
        title: ("Release integrity", "배포물 무결성 및 취약점 점검"),
        references: &[ISMS_2_10_8, ISMS_2_11_2],
        run: sys_03,
    },
];

/// Runs every check.
pub fn evaluate(cfg: &Config, facts: &Facts, lang: Lang) -> Vec<Finding> {
    CHECKS
        .iter()
        .map(|d| {
            let o = (d.run)(cfg, facts, lang);
            Finding {
                id: d.id,
                area: d.area,
                title: lang.pick(d.title.0, d.title.1),
                status: o.status,
                detail: o.detail,
                remediation: o.remediation,
                references: d.references,
                noted: o.noted,
            }
        })
        .collect()
}

// ------------------------------------------------------------------ helpers

fn tls_on(t: Option<&TlsConfig>) -> bool {
    t.is_some_and(|t| t.enabled)
}

/// TLS that refuses a client without a certificate of `client_ca`.
fn mtls(t: Option<&TlsConfig>) -> bool {
    t.is_some_and(|t| {
        t.enabled && t.client_ca.is_some() && t.client_auth == ClientAuthMode::Required
    })
}

fn loopback(a: SocketAddr) -> bool {
    a.ip().to_canonical().is_loopback()
}

/// The file of a file-backed SQLite URL; `None` for in-memory databases and
/// other databases.
fn sqlite_file(url: &str) -> Option<&str> {
    let rest = url
        .strip_prefix("sqlite://")
        .or_else(|| url.strip_prefix("sqlite:"))?;
    let (path, query) = rest.split_once('?').unwrap_or((rest, ""));
    let lower = path.to_ascii_lowercase();
    let memory = lower.contains(":memory:")
        || lower.contains("%3amemory%3a")
        || query
            .split('&')
            .any(|p| p.eq_ignore_ascii_case("mode=memory"));
    (!path.is_empty() && !memory).then_some(path)
}

/// `*` matches any run of characters (the `siem.targets[].types` patterns).
fn glob_matches(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = text.strip_prefix(first) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for p in parts {
        match rest.find(p) {
            Some(i) => rest = &rest[i + p.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

fn active_at(t: &AdminTokenConfig, now: UtcDateTime) -> bool {
    t.expires_at.is_none_or(|e| e > now)
}

fn active_tokens<'a>(cfg: &'a Config, f: &Facts) -> Vec<&'a AdminTokenConfig> {
    cfg.admin
        .tokens
        .iter()
        .filter(|t| active_at(t, f.now))
        .collect()
}

fn ids<'a>(it: impl Iterator<Item = &'a str>) -> String {
    let v: Vec<&str> = it.collect();
    if v.is_empty() {
        "-".into()
    } else {
        v.join(", ")
    }
}

fn no_admin(l: Lang) -> Outcome {
    Outcome::na(tr!(
        l,
        "listen.admin is not set: there is no admin API.",
        "listen.admin 이 설정되지 않아 관리자 API 가 없습니다."
    ))
}

// ---------------------------------------------------------------- transport

/// A private-network address (RFC 1918, IPv6 unique local) or loopback.
fn private_or_loopback(a: SocketAddr) -> bool {
    match a.ip().to_canonical() {
        std::net::IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        std::net::IpAddr::V6(ip) => ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00,
    }
}

fn tls_01(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let api = cfg.listen.api;
    if tls_on(cfg.tls.as_ref()) {
        return Outcome::pass(tr!(
            l,
            "tls.enabled is true: the API listener {api} serves TLS.",
            "tls.enabled 가 true 이며 API 리스너({api})는 TLS 로 서비스합니다."
        ));
    }
    // Declared deployment: a trusted proxy in front terminates TLS. Only a
    // loopback or private listener passes; every address and a public one
    // do not.
    if cfg.inbound.http.tls_terminated_by_proxy {
        if private_or_loopback(api) {
            return Outcome::pass(tr!(
                l,
                "TLS is terminated upstream: inbound.http.tls_terminated_by_proxy declares a trusted TLS proxy in front of Shield, and listen.api {api} is a loopback or private address (plain HTTP only between the proxy and Shield).",
                "TLS 는 앞단에서 종료됩니다. inbound.http.tls_terminated_by_proxy 로 Shield 앞의 신뢰된 TLS 프록시가 선언되어 있고, listen.api({api})는 루프백 또는 사설 주소입니다(프록시와 Shield 사이만 평문 HTTP)."
            ))
            .noted();
        }
        if api.ip().is_unspecified() {
            return Outcome::warn(
                tr!(
                    l,
                    "inbound.http.tls_terminated_by_proxy declares a TLS proxy in front, but listen.api {api} listens on every interface: clients may reach the plain-HTTP listener without the proxy.",
                    "inbound.http.tls_terminated_by_proxy 로 앞단 TLS 프록시가 선언되어 있지만 listen.api({api})가 모든 인터페이스에서 수신합니다. 클라이언트가 프록시를 거치지 않고 평문 HTTP 리스너에 접속할 수 있습니다."
                ),
                tr!(
                    l,
                    "Set listen.api to the private address the proxy connects to (e.g. \"10.0.0.5:8443\" or \"127.0.0.1:8443\"), or make sure a firewall lets only the proxy reach the port.",
                    "listen.api 를 프록시가 접속하는 사설 주소(예: \"10.0.0.5:8443\" 또는 \"127.0.0.1:8443\")로 설정하거나, 방화벽으로 프록시만 이 포트에 접속하도록 하십시오."
                ),
            );
        }
        return Outcome::fail(
            tr!(
                l,
                "TLS is off and listen.api {api} is a public address: inbound.http.tls_terminated_by_proxy applies only to a loopback or private listener; API keys and prompts can reach Shield unencrypted.",
                "TLS 가 꺼져 있고 listen.api({api})가 공인 주소입니다. inbound.http.tls_terminated_by_proxy 는 루프백 또는 사설 주소 리스너에만 적용되며, API 키와 프롬프트가 평문으로 Shield 에 전달될 수 있습니다."
            ),
            tr!(
                l,
                "Set listen.api to a private address behind the TLS proxy, or set tls: {{ enabled: true, cert: /etc/shield/tls/cert.pem, key: /etc/shield/tls/key.pem }}.",
                "listen.api 를 TLS 프록시 뒤의 사설 주소로 설정하거나, tls: {{ enabled: true, cert: /etc/shield/tls/cert.pem, key: /etc/shield/tls/key.pem }} 를 설정하십시오."
            ),
        );
    }
    if loopback(api) {
        return Outcome::warn(
            tr!(
                l,
                "TLS is off and listen.api {api} is a loopback address: TLS is expected to be terminated in front of Shield.",
                "TLS 가 꺼져 있고 listen.api({api})는 루프백 주소입니다. Shield 앞단에서 TLS 를 종료해야 합니다."
            ),
            tr!(
                l,
                "Confirm that a TLS proxy on this host is the only way to reach Shield and declare it with inbound.http.tls_terminated_by_proxy: true, or set tls: {{ enabled: true, cert: /etc/shield/tls/cert.pem, key: /etc/shield/tls/key.pem }}.",
                "이 호스트의 TLS 프록시를 통해서만 접속되는지 확인한 뒤 inbound.http.tls_terminated_by_proxy: true 로 선언하거나, tls: {{ enabled: true, cert: /etc/shield/tls/cert.pem, key: /etc/shield/tls/key.pem }} 를 설정하십시오."
            ),
        );
    }
    Outcome::fail(
        tr!(
            l,
            "TLS is off and listen.api {api} is not a loopback address: API keys and prompts travel unencrypted.",
            "TLS 가 꺼져 있고 listen.api({api})가 루프백 주소가 아닙니다. API 키와 프롬프트가 평문으로 전송됩니다."
        ),
        tr!(
            l,
            "Set tls: {{ enabled: true, cert: /etc/shield/tls/cert.pem, key: /etc/shield/tls/key.pem }}, or put Shield behind a TLS proxy on a loopback or private listen.api and declare it with inbound.http.tls_terminated_by_proxy: true.",
            "tls: {{ enabled: true, cert: /etc/shield/tls/cert.pem, key: /etc/shield/tls/key.pem }} 를 설정하거나, TLS 프록시 뒤에서 루프백 또는 사설 주소로 listen.api 를 두고 inbound.http.tls_terminated_by_proxy: true 로 선언하십시오."
        ),
    )
}

fn tls_02(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    // Parsed as the proxy's HTTP client parses it; credentials are not shown.
    let parsed = url::Url::parse(&cfg.upstream.url).ok();
    let host = parsed.as_ref().and_then(url::Url::host_str);
    let shown = host.map_or_else(
        || "?".to_string(),
        |h| {
            let port = parsed
                .as_ref()
                .and_then(url::Url::port_or_known_default)
                .map(|p| format!(":{p}"))
                .unwrap_or_default();
            format!("{h}{port}")
        },
    );
    if parsed.as_ref().is_some_and(|u| u.scheme() == "https") {
        return Outcome::pass(tr!(
            l,
            "upstream.url uses https ({shown}).",
            "upstream.url 이 https 를 사용합니다({shown})."
        ));
    }
    let local =
        host.is_some_and(|h| host_is_loopback(h.trim_start_matches('[').trim_end_matches(']')));
    if local {
        return Outcome::pass(tr!(
            l,
            "upstream.url points to this host ({shown}): the traffic does not leave the machine.",
            "upstream.url 이 이 호스트({shown})를 가리켜 통신이 서버 밖으로 나가지 않습니다."
        ));
    }
    Outcome::warn(
        tr!(
            l,
            "upstream.url is plain http to another host ({shown}): prompts travel unencrypted between Shield and the model server.",
            "upstream.url 이 다른 호스트({shown})로의 평문 http 입니다. Shield 와 모델 서버 사이에서 프롬프트가 암호화되지 않습니다."
        ),
        tr!(
            l,
            "Set upstream.url: \"https://<model host>:<port>\", or run the model server on this host (upstream.url: \"http://127.0.0.1:8000\").",
            "upstream.url: \"https://<모델 서버>:<포트>\" 로 설정하거나, 모델 서버를 같은 호스트에서 실행하십시오(upstream.url: \"http://127.0.0.1:8000\")."
        ),
    )
}

// ----------------------------------------------------- authentication

fn auth_01(cfg: &Config, f: &Facts, l: Lang) -> Outcome {
    let keys = cfg
        .auth
        .keys
        .iter()
        .filter(|k| k.enabled && k.expires_at.is_none_or(|e| e > f.now))
        .count();
    let jwt = cfg.auth.jwt.is_some();
    let cert = mtls(cfg.tls.as_ref());
    if cfg.auth.required && (keys > 0 || jwt || cert) {
        let mut how = Vec::new();
        if keys > 0 {
            how.push(tr!(
                l,
                "{keys} usable API key(s)",
                "사용 가능한 API 키 {keys}개"
            ));
        }
        if jwt {
            how.push("auth.jwt".to_string());
        }
        if cert {
            how.push("mTLS".to_string());
        }
        let how = how.join(", ");
        return Outcome::pass(tr!(
            l,
            "auth.required is true: {how}.",
            "auth.required 가 true 입니다: {how}."
        ));
    }
    let detail = if !cfg.auth.required && cert {
        tr!(
            l,
            "auth.required is false: client certificates are required (mTLS), but this check also requires auth.required: true.",
            "auth.required 가 false 입니다. 클라이언트 인증서(mTLS)는 필수이지만, 이 항목은 auth.required: true 도 요구합니다."
        )
    } else if cfg.auth.required {
        tr!(
            l,
            "auth.required is true but there is no usable (enabled, unexpired) API key, no auth.jwt and no required mTLS.",
            "auth.required 는 true 이지만 사용 가능한(활성·미만료) API 키, auth.jwt, 필수 mTLS 가 모두 없습니다."
        )
    } else {
        tr!(
            l,
            "auth.required is false: requests without a credential are accepted.",
            "auth.required 가 false 이므로 인증 정보 없는 요청이 허용됩니다."
        )
    };
    Outcome::fail(
        detail,
        tr!(
            l,
            "Set auth.required: true with auth.keys: [{{ id: app1, sha256: \"<output of shield --hash-key>\", expires_at: \"2027-12-31T00:00:00Z\" }}] (or auth.jwt, or mTLS with tls.client_ca and client_auth: required).",
            "auth.required: true 와 auth.keys: [{{ id: app1, sha256: \"<shield --hash-key 출력값>\", expires_at: \"2027-12-31T00:00:00Z\" }}] 를 설정하십시오(또는 auth.jwt, 또는 tls.client_ca + client_auth: required 의 mTLS)."
        ),
    )
}

fn auth_02(cfg: &Config, f: &Facts, l: Lang) -> Outcome {
    let enabled: Vec<_> = cfg.auth.keys.iter().filter(|k| k.enabled).collect();
    if enabled.is_empty() {
        return Outcome::na(tr!(
            l,
            "No enabled API key is configured.",
            "활성화된 API 키가 없습니다."
        ));
    }
    let without: Vec<&str> = enabled
        .iter()
        .filter(|k| k.expires_at.is_none())
        .map(|k| k.id.as_str())
        .collect();
    if without.is_empty() {
        let expired = ids(enabled
            .iter()
            .filter(|k| k.expires_at.is_some_and(|e| e <= f.now))
            .map(|k| k.id.as_str()));
        let detail = tr!(
            l,
            "Every enabled API key has expires_at (already expired: {expired}).",
            "모든 활성 API 키에 expires_at 이 설정되어 있습니다(이미 만료: {expired})."
        );
        let o = Outcome::pass(detail);
        return if expired == "-" { o } else { o.noted() };
    }
    let without = ids(without.into_iter());
    Outcome::warn(
        tr!(
            l,
            "API key(s) without expires_at: {without}.",
            "expires_at 이 없는 API 키: {without}."
        ),
        tr!(
            l,
            "Set auth.keys[].expires_at (for example \"2027-12-31T00:00:00Z\") and replace the keys before that date.",
            "auth.keys[].expires_at 을 설정하고(예: \"2027-12-31T00:00:00Z\") 만료 전에 키를 교체하십시오."
        ),
    )
}

fn auth_03(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let key = cfg.inbound.rate_limit.per_key_rpm;
    let ip = cfg.inbound.rate_limit.per_ip_rpm;
    let q = &cfg.inbound.quota;
    let quota = [
        q.per_key_daily_tokens,
        q.per_user_daily_tokens,
        q.per_key_monthly_tokens,
        q.per_user_monthly_tokens,
    ]
    .iter()
    .any(Option::is_some)
        || cfg
            .auth
            .keys
            .iter()
            .any(|k| k.daily_tokens.is_some() || k.monthly_tokens.is_some());
    let quota = if quota {
        l.pick("set", "설정됨")
    } else {
        l.pick("not set", "미설정")
    };
    let detail = tr!(
        l,
        "inbound.rate_limit: per_key_rpm {key}, per_ip_rpm {ip}; token quotas: {quota}.",
        "inbound.rate_limit: per_key_rpm {key}, per_ip_rpm {ip}. 토큰 할당량: {quota}."
    );
    if key > 0 && ip > 0 {
        return Outcome::pass(detail);
    }
    Outcome::warn(
        detail,
        tr!(
            l,
            "Set inbound.rate_limit: {{ per_key_rpm: 600, per_ip_rpm: 120 }}.",
            "inbound.rate_limit: {{ per_key_rpm: 600, per_ip_rpm: 120 }} 를 설정하십시오."
        ),
    )
}

/// Where API keys may be used from: `inbound.ip_allow` for every client,
/// or `auth.keys[].allowed_ips` per key. A key that works from any address
/// is only as safe as the secrecy of the key.
fn auth_04(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let enabled: Vec<_> = cfg.auth.keys.iter().filter(|k| k.enabled).collect();
    if enabled.is_empty() {
        return Outcome::na(tr!(
            l,
            "No enabled API key is configured.",
            "활성화된 API 키가 없습니다."
        ));
    }
    let api = cfg.listen.api;
    if loopback(api) {
        return Outcome::pass(tr!(
            l,
            "listen.api {api} is reachable from this host only.",
            "listen.api({api})은 이 호스트에서만 접속할 수 있습니다."
        ));
    }
    if !cfg.inbound.ip_allow.is_empty() {
        let n = cfg.inbound.ip_allow.len();
        return Outcome::pass(tr!(
            l,
            "inbound.ip_allow limits every client to {n} network(s).",
            "inbound.ip_allow 로 모든 클라이언트의 접속 위치를 {n}개 대역으로 제한합니다."
        ));
    }
    let open: Vec<&str> = enabled
        .iter()
        .filter(|k| k.allowed_ips.is_empty())
        .map(|k| k.id.as_str())
        .collect();
    if open.is_empty() {
        return Outcome::pass(tr!(
            l,
            "Every enabled API key is limited to its own networks (auth.keys[].allowed_ips).",
            "모든 활성 API 키에 접속 허용 대역(auth.keys[].allowed_ips)이 설정되어 있습니다."
        ));
    }
    let open = ids(open.into_iter());
    Outcome::warn(
        tr!(
            l,
            "These API keys work from any address (no auth.keys[].allowed_ips, and inbound.ip_allow is empty): {open}. A leaked key can be used from anywhere that reaches {api}.",
            "다음 API 키는 어느 주소에서나 사용할 수 있습니다(auth.keys[].allowed_ips 가 없고 inbound.ip_allow 도 비어 있음): {open}. 키가 유출되면 {api} 에 접속할 수 있는 모든 위치에서 사용할 수 있습니다."
        ),
        tr!(
            l,
            "Give each key the networks of the systems that use it: auth.keys[].allowed_ips: [\"10.20.0.0/16\"] (or limit every client with inbound.ip_allow), then `shield reload`.",
            "키마다 그 키를 사용하는 시스템의 대역을 지정하십시오: auth.keys[].allowed_ips: [\"10.20.0.0/16\"] (또는 inbound.ip_allow 로 전체 클라이언트를 제한). 이후 `shield reload` 를 실행합니다."
        ),
    )
}

// ------------------------------------------------------------ admin API

fn adm_01(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let Some(a) = cfg.listen.admin else {
        return Outcome::pass(tr!(
            l,
            "listen.admin is not set: there is no admin API.",
            "listen.admin 이 설정되지 않아 관리자 API 가 없습니다."
        ));
    };
    if loopback(a) {
        return Outcome::pass(tr!(
            l,
            "listen.admin {a} is a loopback address.",
            "listen.admin({a})이 루프백 주소입니다."
        ));
    }
    let started = !cfg.disabled_components().iter().any(|(c, _)| *c == "admin");
    if tls_on(cfg.admin.tls.as_ref()) {
        let detail = if started {
            tr!(
                l,
                "listen.admin {a} is not loopback and is served over admin.tls.",
                "listen.admin({a})은 루프백이 아니며 admin.tls 로 보호됩니다."
            )
        } else {
            tr!(
                l,
                "listen.admin {a} has admin.tls, but without admin.allow_non_loopback the admin API is not started.",
                "listen.admin({a})에 admin.tls 가 설정되어 있으나 admin.allow_non_loopback 이 없어 관리자 API 가 시작되지 않습니다."
            )
        };
        let o = Outcome::pass(detail);
        return if started { o } else { o.noted() };
    }
    Outcome::fail(
        tr!(
            l,
            "listen.admin {a} is not a loopback address and admin.tls is off: the admin token would travel unencrypted.",
            "listen.admin({a})이 루프백 주소가 아니고 admin.tls 가 꺼져 있어 관리자 토큰이 평문으로 전송될 수 있습니다."
        ),
        tr!(
            l,
            "Set listen.admin: \"127.0.0.1:9000\" (reach it over SSH), or enable admin.tls: {{ enabled: true, cert: ..., key: ..., client_ca: ... }}.",
            "listen.admin: \"127.0.0.1:9000\" 으로 설정하고 SSH 로 접속하거나, admin.tls: {{ enabled: true, cert: ..., key: ..., client_ca: ... }} 를 설정하십시오."
        ),
    )
}

fn adm_02(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let Some(a) = cfg.listen.admin else {
        return no_admin(l);
    };
    if loopback(a) {
        return Outcome::pass(tr!(
            l,
            "listen.admin {a} accepts connections from this host only.",
            "listen.admin({a})은 이 호스트에서의 접속만 허용합니다."
        ));
    }
    // A catch-all entry limits nothing.
    let allowed = &cfg.admin.allowed_ips;
    let open = allowed.iter().any(|n| n.prefix_len() == 0);
    if !allowed.is_empty() && !open {
        let nets = allowed
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        return Outcome::pass(tr!(
            l,
            "admin.allowed_ips limits admin requests to {nets}.",
            "admin.allowed_ips 로 관리자 요청을 {nets} 로 제한합니다."
        ));
    }
    if mtls(cfg.admin.tls.as_ref()) {
        return Outcome::pass(tr!(
            l,
            "admin.tls requires a client certificate (mTLS).",
            "admin.tls 가 클라이언트 인증서(mTLS)를 필수로 요구합니다."
        ));
    }
    Outcome::warn(
        tr!(
            l,
            "listen.admin {a} is not loopback and admin requests are accepted from any address (no effective admin.allowed_ips, no admin mTLS).",
            "listen.admin({a})이 루프백이 아니며 모든 주소의 관리자 요청을 받습니다(유효한 admin.allowed_ips 와 관리자 mTLS 가 없음)."
        ),
        tr!(
            l,
            "Set admin.allowed_ips: [\"10.0.9.0/24\"] (the administrators' network), or admin.tls with client_ca and client_auth: required.",
            "admin.allowed_ips: [\"10.0.9.0/24\"](관리자 대역)를 설정하거나, admin.tls 에 client_ca 와 client_auth: required 를 설정하십시오."
        ),
    )
}

fn individual_accounts_fix(l: Lang) -> String {
    tr!(
        l,
        "Give each administrator an own entry: admin.tokens: [{{ id: kim.ops, sha256: \"<shield --hash-key>\", role: admin, expires_at: \"2027-06-30T00:00:00Z\" }}, {{ id: lee.audit, sha256: \"...\", role: auditor, expires_at: \"2027-06-30T00:00:00Z\" }}], and do not set SHIELD_ADMIN_TOKEN.",
        "관리자마다 별도 항목을 등록하십시오: admin.tokens: [{{ id: kim.ops, sha256: \"<shield --hash-key>\", role: admin, expires_at: \"2027-06-30T00:00:00Z\" }}, {{ id: lee.audit, sha256: \"...\", role: auditor, expires_at: \"2027-06-30T00:00:00Z\" }}]. SHIELD_ADMIN_TOKEN 환경변수는 사용하지 마십시오."
    )
}

fn adm_03(cfg: &Config, f: &Facts, l: Lang) -> Outcome {
    if cfg.listen.admin.is_none() {
        return no_admin(l);
    }
    let active = active_tokens(cfg, f);
    let names = ids(active.iter().map(|t| t.id.as_str()));
    let count = active.len();
    // The same secret under two names is one account.
    let secrets: HashSet<String> = active
        .iter()
        .map(|t| t.sha256.to_ascii_lowercase())
        .collect();
    let distinct = secrets.len();
    if f.env_admin_token {
        return Outcome::warn(
            tr!(
                l,
                "SHIELD_ADMIN_TOKEN is set in this environment: a shared administrator credential besides the {count} unexpired admin.tokens ({names}).",
                "이 환경에 SHIELD_ADMIN_TOKEN 이 설정되어 있어, 미만료 admin.tokens {count}개({names}) 외에 공용 관리자 인증 수단이 존재합니다."
            ),
            individual_accounts_fix(l),
        );
    }
    if count >= 2 && distinct >= 2 {
        return Outcome::pass(tr!(
            l,
            "{count} unexpired admin.tokens ({names}). Confirm that each is used by one person only.",
            "미만료 admin.tokens {count}개({names}). 각 토큰을 한 사람만 사용하는지 확인하십시오."
        ))
        .noted();
    }
    Outcome::warn(
        tr!(
            l,
            "{count} unexpired admin.tokens ({names}), {distinct} distinct secret(s): administrators share an account, so the audit trail cannot tell them apart.",
            "미만료 admin.tokens {count}개({names}), 서로 다른 토큰 값 {distinct}개. 관리자가 계정을 공유하여 접속기록에서 행위자를 식별할 수 없습니다."
        ),
        individual_accounts_fix(l),
    )
}

fn adm_04(cfg: &Config, f: &Facts, l: Lang) -> Outcome {
    if cfg.listen.admin.is_none() {
        return no_admin(l);
    }
    let active = active_tokens(cfg, f);
    let names = ids(active
        .iter()
        .map(|t| format!("{}={}", t.id, t.role.as_str()))
        .collect::<Vec<_>>()
        .iter()
        .map(String::as_str));
    let separated = active
        .iter()
        .filter(|a| a.role == AdminRole::Admin)
        .any(|a| {
            active
                .iter()
                .any(|o| o.role != AdminRole::Admin && !o.sha256.eq_ignore_ascii_case(&a.sha256))
        });
    if separated {
        return Outcome::pass(tr!(
            l,
            "Administrator and operator / auditor roles are separate ({names}).",
            "관리자(admin)와 운영자/감사자(operator/auditor) 역할이 분리되어 있습니다({names})."
        ));
    }
    Outcome::warn(
        tr!(
            l,
            "Duties are not separated: an admin token and a separate operator or auditor token are needed (unexpired tokens: {names}).",
            "직무가 분리되어 있지 않습니다. admin 토큰과 별도의 operator 또는 auditor 토큰이 필요합니다(미만료 토큰: {names})."
        ),
        tr!(
            l,
            "Add a reviewer account: admin.tokens: [..., {{ id: lee.audit, sha256: \"...\", role: auditor }}].",
            "검토자 계정을 추가하십시오: admin.tokens: [..., {{ id: lee.audit, sha256: \"...\", role: auditor }}]."
        ),
    )
}

/// A second factor for every administrator: a one-time code per token
/// (`totp_secret_file`), or single sign-on that insists on the identity
/// provider's second factor (`admin.jwt.require_amr`). On a loopback
/// listener the host login is the way in, so its second factor has to be
/// checked by hand.
fn adm_06(cfg: &Config, f: &Facts, l: Lang) -> Outcome {
    let Some(a) = cfg.listen.admin else {
        return no_admin(l);
    };
    let active = active_tokens(cfg, f);
    let without = ids(active
        .iter()
        .filter(|t| t.totp_secret_file.is_none())
        .map(|t| t.id.as_str()));
    let tokens_ok = without == "-" && !f.env_admin_token;
    let sso = cfg.admin.jwt.as_ref();
    let sso_ok = sso.is_none_or(|j| !j.require_amr.is_empty());
    let env = if f.env_admin_token {
        l.pick(
            "SHIELD_ADMIN_TOKEN is set and has no second factor. ",
            "SHIELD_ADMIN_TOKEN 이 설정되어 있으며 2단계 인증이 없습니다. ",
        )
    } else {
        ""
    };
    let fix = tr!(
        l,
        "Give every token a one-time code: `shield totp new --id <token id> --out /etc/shield/secrets/<id>.totp`, then admin.tokens[].totp_secret_file: that file. With single sign-on set admin.jwt.require_amr: [mfa, otp]. Do not set SHIELD_ADMIN_TOKEN.",
        "모든 토큰에 일회용 코드를 적용하십시오: `shield totp new --id <토큰 ID> --out /etc/shield/secrets/<ID>.totp` 실행 후 admin.tokens[].totp_secret_file 에 그 파일을 지정합니다. SSO 를 쓰면 admin.jwt.require_amr: [mfa, otp] 를 설정하십시오. SHIELD_ADMIN_TOKEN 은 사용하지 마십시오."
    );
    if tokens_ok && sso_ok && (!active.is_empty() || sso.is_some()) {
        return Outcome::pass(match sso {
            Some(_) => tr!(
                l,
                "Every unexpired admin token has a one-time code (totp_secret_file) and single sign-on requires the identity provider's second factor (admin.jwt.require_amr).",
                "미만료 관리자 토큰 전부에 일회용 코드(totp_secret_file)가 적용되어 있고, SSO 는 인증 서버의 2단계 인증을 요구합니다(admin.jwt.require_amr)."
            ),
            None => tr!(
                l,
                "Every unexpired admin token has a one-time code (totp_secret_file).",
                "미만료 관리자 토큰 전부에 일회용 코드(totp_secret_file)가 적용되어 있습니다."
            ),
        });
    }
    let sso_note = if sso_ok {
        ""
    } else {
        l.pick(
            " admin.jwt is set without require_amr, so Shield does not insist on the identity provider's second factor.",
            " admin.jwt 에 require_amr 이 없어 인증 서버의 2단계 인증 여부를 확인하지 않습니다.",
        )
    };
    if loopback(a) {
        return Outcome::manual(
            tr!(
                l,
                "{env}listen.admin {a} is reachable from this host only, and these admin tokens have no one-time code: {without}.{sso_note} The second factor is then the login to this host: confirm that SSH (or the access gateway) requires one.",
                "{env}listen.admin({a})은 이 호스트에서만 접속할 수 있으며, 다음 관리자 토큰에는 일회용 코드가 없습니다: {without}.{sso_note} 이 경우 2단계 인증은 서버 로그인 단계에서 이루어져야 하므로, SSH(또는 접근제어 게이트웨이)에 2단계 인증이 적용되어 있는지 확인하십시오."
            ),
            fix,
        );
    }
    Outcome::warn(
        tr!(
            l,
            "{env}listen.admin {a} is reachable from other hosts and these admin tokens have no second factor: {without}.{sso_note}",
            "{env}listen.admin({a})은 다른 호스트에서 접속할 수 있는데, 다음 관리자 토큰에는 2단계 인증이 없습니다: {without}.{sso_note}"
        ),
        fix,
    )
}

/// Longest idle time of the web console this check accepts without a
/// remark, in minutes (the upper end of what Korean guidance commonly
/// names: 10 to 30 minutes).
const CONSOLE_IDLE_MAX_MINUTES: u32 = 30;

/// Automatic disconnection after a period without activity, for the one
/// place where an administrator's session lives in a browser.
fn adm_07(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    if cfg.listen.admin.is_none() {
        return no_admin(l);
    }
    let console = &cfg.admin.console;
    if !console.enabled {
        return Outcome::na(tr!(
            l,
            "admin.console is off: administrators use the shield commands, which keep no browser session.",
            "admin.console 이 꺼져 있어 관리자는 shield 명령만 사용하며, 브라우저 세션이 없습니다."
        ));
    }
    let idle = console.idle_minutes;
    let session = cfg.admin.mfa.session_minutes;
    let fix = tr!(
        l,
        "Set admin.console.idle_minutes to what the organisation's policy says (10 is the default; {CONSOLE_IDLE_MAX_MINUTES} or less) and restart Shield.",
        "admin.console.idle_minutes 를 조직의 정책에 맞게 설정하고(기본값 10, {CONSOLE_IDLE_MAX_MINUTES} 이하) Shield 를 재시작하십시오."
    );
    if idle == 0 {
        return Outcome::fail(
            tr!(
                l,
                "admin.console.idle_minutes is 0: a console left open stays signed in until the tab is closed.",
                "admin.console.idle_minutes 가 0 이어서, 열어 둔 콘솔이 탭을 닫을 때까지 로그인 상태로 남습니다."
            ),
            fix,
        );
    }
    if idle > CONSOLE_IDLE_MAX_MINUTES {
        return Outcome::warn(
            tr!(
                l,
                "admin.console.idle_minutes is {idle}: the console signs out only after {idle} minutes without input.",
                "admin.console.idle_minutes 가 {idle} 이어서, 입력이 없어도 {idle}분 동안 로그인 상태가 유지됩니다."
            ),
            fix,
        );
    }
    Outcome::pass(tr!(
        l,
        "The console signs out after {idle} minutes without input and ends the second-factor session (admin.console.idle_minutes); on the server a second-factor session lasts at most {session} minutes (admin.mfa.session_minutes).",
        "콘솔은 입력 없이 {idle}분이 지나면 자동 로그아웃하고 2단계 인증 세션을 종료합니다(admin.console.idle_minutes). 서버의 2단계 인증 세션은 최대 {session}분입니다(admin.mfa.session_minutes)."
    ))
}

fn adm_05(cfg: &Config, f: &Facts, l: Lang) -> Outcome {
    if cfg.listen.admin.is_none() {
        return no_admin(l);
    }
    let tokens = &cfg.admin.tokens;
    let without = ids(tokens
        .iter()
        .filter(|t| t.expires_at.is_none())
        .map(|t| t.id.as_str()));
    let expired = ids(tokens
        .iter()
        .filter(|t| !active_at(t, f.now))
        .map(|t| t.id.as_str()));
    let expired = if expired == "-" {
        l.pick("none", "없음").to_string()
    } else {
        expired
    };
    let none_expired = tokens.iter().all(|t| active_at(t, f.now));
    let env = if f.env_admin_token {
        l.pick(
            "SHIELD_ADMIN_TOKEN is set and never expires. ",
            "SHIELD_ADMIN_TOKEN 이 설정되어 있으며 만료되지 않습니다. ",
        )
    } else {
        ""
    };
    let fix = tr!(
        l,
        "Set admin.tokens[].expires_at (for example \"2027-06-30T00:00:00Z\"), rotate before that date, and do not set SHIELD_ADMIN_TOKEN.",
        "admin.tokens[].expires_at 을 설정하고(예: \"2027-06-30T00:00:00Z\") 만료 전에 교체하십시오. SHIELD_ADMIN_TOKEN 은 사용하지 마십시오."
    );
    if tokens.is_empty() {
        return Outcome::warn(
            tr!(
                l,
                "{env}No admin.tokens are configured, so no admin credential has an expiry.",
                "{env}admin.tokens 가 없어 유효기간이 설정된 관리자 인증 수단이 없습니다."
            ),
            fix,
        );
    }
    if without != "-" || f.env_admin_token {
        return Outcome::warn(
            tr!(
                l,
                "{env}admin.tokens without expires_at: {without}; already expired: {expired}.",
                "{env}expires_at 이 없는 admin.tokens: {without}, 이미 만료된 토큰: {expired}."
            ),
            fix,
        );
    }
    if tokens.iter().all(|t| !active_at(t, f.now)) {
        return Outcome::warn(
            tr!(
                l,
                "Every admin token has expired ({expired}): none works any more.",
                "모든 관리자 토큰이 만료되어({expired}) 사용할 수 있는 토큰이 없습니다."
            ),
            fix,
        );
    }
    if none_expired {
        return Outcome::pass(tr!(
            l,
            "Every admin token has expires_at in the future.",
            "모든 관리자 토큰에 미래 시점의 expires_at 이 설정되어 있습니다."
        ));
    }
    Outcome::pass(tr!(
        l,
        "Every usable admin token has an expiry. Already expired (no longer work, remove them): {expired}.",
        "사용 가능한 모든 관리자 토큰에 유효기간이 있습니다. 이미 만료된 토큰(동작하지 않으므로 삭제 권장): {expired}."
    ))
    .noted()
}

// ------------------------------------------------------------------ logging

/// LOG-01 / LOG-02: one year of retention.
fn retention(cfg: &Config, key: &'static str, days: u32, l: Lang) -> Outcome {
    let cap = cfg.history.max_db_mb;
    let scope = tr!(
        l,
        "Systems that handle unique identifiers or sensitive data, or the data of 50,000 or more people, need 730 days.",
        "고유식별정보 또는 민감정보를 처리하거나 5만 명 이상의 정보주체를 처리하는 시스템은 730일이 필요합니다."
    );
    let fix = tr!(
        l,
        "Set history: {{ retention: {{ {key}: 730 }} }} (at least 365).",
        "history: {{ retention: {{ {key}: 730 }} }} 를 설정하십시오(최소 365)."
    );
    if days < 365 {
        return Outcome::fail(
            tr!(
                l,
                "history.retention.{key} is {days} days, less than one year. {scope}",
                "history.retention.{key} 값이 {days}일로 1년 미만입니다. {scope}"
            ),
            fix,
        )
        .noted();
    }
    if cap > 0 {
        return Outcome::warn(
            tr!(
                l,
                "history.retention.{key} is {days} days, but history.max_db_mb is {cap}: when the database exceeds the cap, the oldest records are removed before that. {scope}",
                "history.retention.{key} 값은 {days}일이지만 history.max_db_mb 가 {cap} 이어서, 용량을 넘으면 보관기간 전에 오래된 기록이 삭제됩니다. {scope}"
            ),
            tr!(
                l,
                "Set history.max_db_mb: 0 (no cap) and size the data volume for the retention period.",
                "history.max_db_mb: 0(상한 없음)으로 설정하고 보관기간에 맞게 데이터 볼륨 용량을 확보하십시오."
            ),
        )
        .noted();
    }
    Outcome::pass(tr!(
        l,
        "history.retention.{key} is {days} days. {scope}",
        "history.retention.{key} 값이 {days}일입니다. {scope}"
    ))
    .noted()
}

fn log_01(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    retention(cfg, "events_days", cfg.history.retention.events_days, l)
}

fn log_02(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    retention(
        cfg,
        "request_log_days",
        cfg.history.retention.request_log_days,
        l,
    )
}

fn log_03(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    if cfg.history.driver == HistoryDriver::Sqlite && sqlite_file(&cfg.history.url).is_some() {
        return Outcome::pass(tr!(
            l,
            "history.url is a file-backed SQLite database; the hash chain and signed checkpoints are always on.",
            "history.url 이 파일 기반 SQLite 데이터베이스이며, 해시 체인과 서명된 체크포인트는 항상 적용됩니다."
        ));
    }
    if cfg.history.driver == HistoryDriver::Postgres
        && shield_config::PostgresUrl::is_postgres(&cfg.history.url)
    {
        return Outcome::pass(tr!(
            l,
            "history.url is a PostgreSQL database; the hash chain and signed checkpoints are always on.",
            "history.url 이 PostgreSQL 데이터베이스이며, 해시 체인과 서명된 체크포인트는 항상 적용됩니다."
        ));
    }
    Outcome::fail(
        tr!(
            l,
            "history.url is neither a file-backed SQLite database nor PostgreSQL (in-memory records are lost at every restart).",
            "history.url 이 파일 기반 SQLite 데이터베이스나 PostgreSQL 이 아닙니다(메모리 저장 기록은 재시작 시 사라집니다)."
        ),
        tr!(
            l,
            "Set history: {{ driver: sqlite, url: \"sqlite:///var/lib/shield/history.db\" }}.",
            "history: {{ driver: sqlite, url: \"sqlite:///var/lib/shield/history.db\" }} 를 설정하십시오."
        ),
    )
}

fn siem_fix(l: Lang) -> String {
    tr!(
        l,
        "Set siem: {{ targets: [{{ address: \"siem.corp.local:6514\", transport: tls }}], admin_audit: true }}.",
        "siem: {{ targets: [{{ address: \"siem.corp.local:6514\", transport: tls }}], admin_audit: true }} 를 설정하십시오."
    )
}

fn log_04(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let siem = cfg.siem.targets.len();
    let notify = cfg.notify.targets.len();
    let detail = tr!(
        l,
        "siem.targets: {siem}, notify.targets: {notify}.",
        "siem.targets: {siem}개, notify.targets: {notify}개."
    );
    if siem + notify > 0 {
        return Outcome::pass(detail);
    }
    Outcome::warn(detail, siem_fix(l))
}

/// Some syslog target takes messages of `kind` at severity `info` (the
/// severity of an allowed admin request and of an allowed API request):
/// its `types` include the kind and its `min_severity` does not cut them.
fn siem_takes_info(cfg: &Config, kind: &str) -> (bool, bool) {
    let by_type: Vec<&shield_config::SiemTarget> = cfg
        .siem
        .targets
        .iter()
        .filter(|t| t.types.is_empty() || t.types.iter().any(|p| glob_matches(p, kind)))
        .collect();
    let all = by_type.iter().any(|t| {
        t.min_severity
            .is_none_or(|s| s == shield_core::Severity::Info)
    });
    (!by_type.is_empty(), all)
}

fn log_05(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let (reaches, complete) = siem_takes_info(cfg, SIEM_ADMIN_AUDIT_TYPE);
    if cfg.siem.enabled() && cfg.siem.admin_audit && reaches && complete {
        return Outcome::pass(tr!(
            l,
            "The admin audit trail is sent to siem.targets (siem.admin_audit).",
            "관리자 접속기록이 siem.targets 로 전송됩니다(siem.admin_audit)."
        ));
    }
    if cfg.siem.enabled() && cfg.siem.admin_audit && reaches {
        return Outcome::warn(
            tr!(
                l,
                "Every siem target that takes admin.audit has a min_severity above info: only refused admin requests are sent, the allowed ones (what administrators did) are not.",
                "admin.audit 유형을 받는 모든 siem 대상의 min_severity 가 info 보다 높습니다. 거부된 관리자 요청만 전송되고, 허용된 요청(관리자가 수행한 작업)은 전송되지 않습니다."
            ),
            tr!(
                l,
                "Add a target without min_severity for the audit trail: siem: {{ targets: [..., {{ address: \"siem.corp.local:6514\", transport: tls, types: [\"admin.audit\"] }}] }}.",
                "관리자 접속기록용으로 min_severity 가 없는 대상을 추가하십시오: siem: {{ targets: [..., {{ address: \"siem.corp.local:6514\", transport: tls, types: [\"admin.audit\"] }}] }}."
            ),
        );
    }
    let detail = if !cfg.siem.enabled() {
        tr!(
            l,
            "No siem.targets: the only copy of the admin audit trail is on this machine.",
            "siem.targets 가 없어 관리자 접속기록 사본이 이 서버에만 있습니다."
        )
    } else if !cfg.siem.admin_audit {
        tr!(
            l,
            "siem.admin_audit is false: the admin audit trail is not sent.",
            "siem.admin_audit 가 false 이어서 관리자 접속기록이 전송되지 않습니다."
        )
    } else {
        tr!(
            l,
            "No siem target's types pattern includes admin.audit.",
            "admin.audit 유형을 포함하는 siem 대상(types)이 없습니다."
        )
    };
    Outcome::warn(detail, siem_fix(l))
}

fn log_06(_: &Config, _: &Facts, l: Lang) -> Outcome {
    Outcome::manual(
        tr!(
            l,
            "Clock synchronisation cannot be verified from the configuration.",
            "시각 동기화 여부는 설정 파일로 확인할 수 없습니다."
        ),
        tr!(
            l,
            "On the host, confirm NTP / chrony is synchronised to the organisation's time server (timedatectl, chronyc tracking).",
            "서버에서 NTP / chrony 가 조직의 표준 시각 서버와 동기화되는지 확인하십시오(timedatectl, chronyc tracking)."
        ),
    )
}

fn log_07(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let (reaches, complete) = siem_takes_info(cfg, SIEM_ACCESS_LOG_TYPE);
    if cfg.siem.enabled() && cfg.siem.access_log && reaches && complete {
        return Outcome::pass(tr!(
            l,
            "Access records (one per API request) are sent to siem.targets (siem.access_log).",
            "요청(접속) 기록이 요청마다 siem.targets 로 전송됩니다(siem.access_log)."
        ));
    }
    let detail = if !cfg.siem.enabled() {
        tr!(
            l,
            "No siem.targets: the only copy of the access records (request_log) is on this machine.",
            "siem.targets 가 없어 요청(접속) 기록(request_log) 사본이 이 서버에만 있습니다."
        )
    } else if !cfg.siem.access_log {
        tr!(
            l,
            "siem.access_log is false: access records stay in the local history database only.",
            "siem.access_log 가 false 이어서 요청(접속) 기록이 이 서버의 이력 DB 에만 남습니다."
        )
    } else if !reaches {
        tr!(
            l,
            "No siem target's types pattern includes request.log.",
            "request.log 유형을 포함하는 siem 대상(types)이 없습니다."
        )
    } else {
        tr!(
            l,
            "Every siem target that takes request.log has a min_severity above info: allowed requests are not sent.",
            "request.log 유형을 받는 모든 siem 대상의 min_severity 가 info 보다 높아 허용된 요청의 기록이 전송되지 않습니다."
        )
    };
    Outcome::warn(
        detail,
        tr!(
            l,
            "Set siem: {{ targets: [{{ address: \"siem.corp.local:6514\", transport: tls }}], access_log: true }} (one message per request; never the prompt).",
            "siem: {{ targets: [{{ address: \"siem.corp.local:6514\", transport: tls }}], access_log: true }} 를 설정하십시오(요청당 1건, 프롬프트 내용은 포함되지 않음)."
        ),
    )
}

// ---------------------------------------------------------- data protection

fn dlp_action(a: Option<&DlpAction>, l: Lang) -> &'static str {
    match a {
        Some(DlpAction::Block) => "block",
        Some(DlpAction::Redact) => "redact",
        Some(DlpAction::Alert) => "alert",
        None => l.pick("not checked", "검사 안 함"),
    }
}

fn enforced(a: Option<&DlpAction>) -> bool {
    matches!(a, Some(DlpAction::Block | DlpAction::Redact))
}

fn data_01(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let dlp = &cfg.inbound.dlp;
    let rrn = dlp.pii.get("rrn");
    let user = dlp.roles.contains(&PromptDlpRole::User);
    let shadow = cfg.mode == Mode::Shadow;
    if dlp.active() && enforced(rrn) && user && !shadow {
        let action = dlp_action(rrn, l);
        return Outcome::pass(tr!(
            l,
            "inbound.dlp is on: rrn is {action} in user messages.",
            "inbound.dlp 가 켜져 있으며 사용자 메시지의 rrn 은 {action} 처리됩니다."
        ));
    }
    let detail = if !dlp.active() {
        tr!(
            l,
            "inbound.dlp is off: resident registration numbers in prompts reach the model unchecked.",
            "inbound.dlp 가 꺼져 있어 프롬프트의 주민등록번호가 검사 없이 모델에 전달됩니다."
        )
    } else if !enforced(rrn) {
        let action = dlp_action(rrn, l);
        tr!(
            l,
            "inbound.dlp.pii.rrn is {action}: resident registration numbers are not blocked or masked.",
            "inbound.dlp.pii.rrn 이 {action} 이어서 주민등록번호가 차단·마스킹되지 않습니다."
        )
    } else if !user {
        tr!(
            l,
            "inbound.dlp.roles does not include user: what users type is not checked.",
            "inbound.dlp.roles 에 user 가 없어 사용자가 입력한 내용은 검사되지 않습니다."
        )
    } else {
        tr!(
            l,
            "mode is shadow: findings are recorded but nothing is blocked or masked.",
            "mode 가 shadow 이어서 탐지만 기록하고 차단·마스킹하지 않습니다."
        )
    };
    Outcome::warn(
        detail,
        tr!(
            l,
            "Set mode: enforce and inbound: {{ dlp: {{ enabled: true, pii: {{ rrn: block }}, roles: [user, tool] }} }}.",
            "mode: enforce 와 inbound: {{ dlp: {{ enabled: true, pii: {{ rrn: block }}, roles: [user, tool] }} }} 를 설정하십시오."
        ),
    )
}

fn data_02(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let dlp = &cfg.response_dlp;
    let fix = tr!(
        l,
        "Set mode: enforce and response_dlp: {{ enabled: true, pii: {{ rrn: redact, card: block }} }}.",
        "mode: enforce 와 response_dlp: {{ enabled: true, pii: {{ rrn: redact, card: block }} }} 를 설정하십시오."
    );
    if !dlp.enabled {
        return Outcome::fail(
            tr!(
                l,
                "response_dlp.enabled is false: responses are not inspected.",
                "response_dlp.enabled 가 false 이어서 응답이 검사되지 않습니다."
            ),
            fix,
        );
    }
    let rrn = dlp.pii.get("rrn");
    let action = dlp_action(rrn, l);
    if !enforced(rrn) {
        return Outcome::warn(
            tr!(
                l,
                "response_dlp.pii.rrn is {action}: resident registration numbers in responses are not blocked or masked.",
                "response_dlp.pii.rrn 이 {action} 이어서 응답의 주민등록번호가 차단·마스킹되지 않습니다."
            ),
            fix,
        );
    }
    if cfg.mode == Mode::Shadow {
        return Outcome::warn(
            tr!(
                l,
                "mode is shadow: findings are recorded but responses are not changed.",
                "mode 가 shadow 이어서 탐지만 기록하고 응답을 변경하지 않습니다."
            ),
            fix,
        );
    }
    Outcome::pass(tr!(
        l,
        "response_dlp is on: rrn is {action}.",
        "response_dlp 가 켜져 있으며 rrn 은 {action} 처리됩니다."
    ))
}

fn data_03(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    if !cfg.history.store_raw {
        return Outcome::pass(tr!(
            l,
            "history.store_raw is false: raw prompts are not stored.",
            "history.store_raw 가 false 이어서 프롬프트 원문을 저장하지 않습니다."
        ));
    }
    if cfg.history.raw_encryption_key_file.is_some() {
        return Outcome::pass(tr!(
            l,
            "history.store_raw is true and history.raw_encryption_key_file encrypts what is stored.",
            "history.store_raw 가 true 이며 history.raw_encryption_key_file 로 저장 원문을 암호화합니다."
        ));
    }
    Outcome::fail(
        tr!(
            l,
            "history.store_raw is true without history.raw_encryption_key_file.",
            "history.store_raw 가 true 인데 history.raw_encryption_key_file 이 없습니다."
        ),
        tr!(
            l,
            "Set history.raw_encryption_key_file: /etc/shield/secrets/raw.key (0600), or history.store_raw: false.",
            "history.raw_encryption_key_file: /etc/shield/secrets/raw.key(권한 0600)를 설정하거나 history.store_raw: false 로 설정하십시오."
        ),
    )
}

fn data_04(_: &Config, f: &Facts, l: Lang) -> Outcome {
    let mut problems = Vec::new();
    let (mut fail, mut warn, mut unknown) = (false, false, false);
    for item in &f.files {
        let p = item.path.display();
        let text = match item.issue {
            FileIssue::Ok => continue,
            FileIssue::Missing => tr!(l, "{p} does not exist", "{p} 파일이 없습니다"),
            FileIssue::Unreadable => {
                unknown = true;
                problems.push(tr!(
                    l,
                    "{p} cannot be inspected (permission denied)",
                    "{p} 은(는) 권한이 없어 확인할 수 없습니다"
                ));
                continue;
            }
            FileIssue::LooseMode(m) => {
                tr!(l, "{p} has mode {m:04o}", "{p} 의 권한이 {m:04o} 입니다")
            }
            FileIssue::WorldWritable => tr!(
                l,
                "{p} is writable by every user",
                "{p} 을(를) 모든 사용자가 수정할 수 있습니다"
            ),
            FileIssue::ForeignOwner => tr!(
                l,
                "{p} is owned by another account than root, the service account or the one running this check",
                "{p} 의 소유자가 root, 서비스 계정 또는 점검 실행 계정이 아닙니다"
            ),
            FileIssue::DirUnknown => tr!(
                l,
                "no data directory can be derived from history.url",
                "history.url 에서 데이터 디렉터리를 확인할 수 없습니다"
            ),
            FileIssue::DirMissing => tr!(
                l,
                "data directory {p} does not exist",
                "데이터 디렉터리 {p} 가 없습니다"
            ),
            FileIssue::DirWorldAccessible(m) => tr!(
                l,
                "data directory {p} is accessible to every user (mode {m:04o})",
                "데이터 디렉터리 {p} 에 모든 사용자가 접근할 수 있습니다(권한 {m:04o})"
            ),
            FileIssue::DirNotWritable => tr!(
                l,
                "data directory {p} is not writable",
                "데이터 디렉터리 {p} 에 쓸 수 없습니다"
            ),
        };
        match item.check.status {
            DoctorStatus::Fail => fail = true,
            _ => warn = true,
        }
        problems.push(text);
    }
    // `doctor` reports a data directory open to everyone; one open to a
    // group is not 0700 either.
    if let Some(m) = f.data_dir_mode {
        if m & 0o070 != 0 && m & 0o007 == 0 {
            warn = true;
            problems.push(tr!(
                l,
                "the data directory is accessible to its group (mode {m:04o})",
                "데이터 디렉터리에 그룹 접근 권한이 있습니다(권한 {m:04o})"
            ));
        }
    }
    if let Some(d) = &f.secrets_unlisted {
        unknown = true;
        let p = d.display();
        problems.push(tr!(
            l,
            "{p} cannot be listed (permission denied)",
            "{p} 디렉터리를 권한이 없어 확인할 수 없습니다"
        ));
    }
    if !fail && !warn && !unknown {
        return Outcome::pass(tr!(
            l,
            "Configuration, secret files and data directory are private.",
            "설정 파일, 비밀 파일, 데이터 디렉터리의 접근권한이 적정합니다."
        ));
    }
    let list = problems.join("; ");
    let detail = tr!(l, "{list}.", "{list}.");
    let fix = tr!(
        l,
        "chmod 600 the configuration and key files, chmod 700 the data directory, keep them owned by the service account, and run this check as that account (or root).",
        "설정·키 파일은 chmod 600, 데이터 디렉터리는 chmod 700 으로 설정하고 서비스 계정 소유로 관리하며, 이 점검을 해당 계정(또는 root)으로 실행하십시오."
    );
    if fail {
        Outcome::fail(detail, fix)
    } else if warn {
        Outcome::warn(detail, fix)
    } else {
        Outcome::manual(detail, fix)
    }
}

// -------------------------------------------------------------- enforcement

fn pol_01(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let mode = if cfg.mode == Mode::Shadow {
        "shadow"
    } else {
        "enforce"
    };
    let action = match cfg.inbound.action {
        InboundAction::Block => "block",
        InboundAction::Alert => "alert",
        InboundAction::Off => "off",
    };
    let detail = tr!(
        l,
        "mode: {mode}, inbound.action: {action}.",
        "mode: {mode}, inbound.action: {action}."
    );
    let fix = tr!(
        l,
        "Set mode: enforce and inbound: {{ action: block }} (shadow / alert only while tuning).",
        "mode: enforce 와 inbound: {{ action: block }} 를 설정하십시오(shadow / alert 는 튜닝 기간에만 사용)."
    );
    if cfg.inbound.action == InboundAction::Off {
        Outcome::fail(detail, fix)
    } else if cfg.mode == Mode::Shadow || cfg.inbound.action == InboundAction::Alert {
        Outcome::warn(detail, fix)
    } else {
        Outcome::pass(detail)
    }
}

fn pol_02(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    if cfg.failure_policy == FailurePolicy::Closed {
        return Outcome::pass(tr!(l, "failure_policy: closed.", "failure_policy: closed."));
    }
    Outcome::warn(
        tr!(
            l,
            "failure_policy is open: a request is let through when a detector fails or times out.",
            "failure_policy 가 open 이어서 탐지기가 실패하거나 시간 초과되면 요청이 통과됩니다."
        ),
        tr!(
            l,
            "Set failure_policy: closed.",
            "failure_policy: closed 를 설정하십시오."
        ),
    )
}

fn pol_03(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let shadow_all = cfg.mode == Mode::Shadow;
    if cfg.auto_block.mode == Mode::Enforce && !shadow_all {
        return Outcome::pass(tr!(
            l,
            "auto_block.mode: enforce.",
            "auto_block.mode: enforce."
        ));
    }
    let detail = if shadow_all {
        tr!(
            l,
            "mode is shadow: nothing is blocked, so clients are not blocked automatically either.",
            "mode 가 shadow 이어서 아무것도 차단하지 않으며 자동 차단도 적용되지 않습니다."
        )
    } else {
        tr!(
            l,
            "auto_block.mode is shadow: blocks are recorded but not applied.",
            "auto_block.mode 가 shadow 이어서 차단을 기록만 하고 적용하지 않습니다."
        )
    };
    Outcome::warn(
        detail,
        tr!(
            l,
            "Set mode: enforce and auto_block: {{ mode: enforce }}.",
            "mode: enforce 와 auto_block: {{ mode: enforce }} 를 설정하십시오."
        ),
    )
}

// ------------------------------------------------------------------ network

fn net_01(_: &Config, f: &Facts, l: Lang) -> Outcome {
    let by_hand = tr!(
        l,
        "Confirm by hand that clients cannot connect to the model server directly: bind it to 127.0.0.1 or allow only the Shield host in the firewall, then try its port from a client machine.",
        "클라이언트가 모델 서버에 직접 접속할 수 없는지 수동으로 확인하십시오. 모델 서버를 127.0.0.1 에 바인딩하거나 방화벽에서 Shield 서버만 허용한 뒤, 클라이언트 PC 에서 해당 포트에 접속해 보십시오."
    );
    match &f.network {
        Network::Closed(a) => Outcome::pass(tr!(
            l,
            "The model server answers on loopback and not on this host's address {a} (other interfaces are not probed).",
            "모델 서버는 루프백에서 응답하며 이 호스트의 주소 {a} 에서는 응답하지 않습니다(다른 인터페이스는 확인하지 않음)."
        )),
        Network::Open(a) => Outcome::warn(
            tr!(
                l,
                "The upstream port also answers on {a}: clients can bypass Shield unless a firewall stops them (a firewall cannot be seen from this host).",
                "모델 서버 포트가 {a} 에서도 응답합니다. 방화벽이 막지 않으면 클라이언트가 Shield 를 우회할 수 있습니다(방화벽 설정은 이 호스트에서 확인할 수 없음)."
            ),
            tr!(
                l,
                "Bind the model server to 127.0.0.1 (for example OLLAMA_HOST=127.0.0.1:11434, vLLM --host 127.0.0.1) and/or firewall the port.",
                "모델 서버를 127.0.0.1 에 바인딩하거나(예: OLLAMA_HOST=127.0.0.1:11434, vLLM --host 127.0.0.1) 방화벽으로 해당 포트를 차단하십시오."
            ),
        ),
        Network::ServerDown(port) => Outcome::manual(
            tr!(
                l,
                "Nothing answers on the upstream port {port} now, so the bypass cannot be checked.",
                "현재 모델 서버 포트({port})가 응답하지 않아 우회 가능 여부를 확인할 수 없습니다."
            ),
            by_hand,
        ),
        Network::NoExternalAddress => Outcome::manual(
            tr!(
                l,
                "This host has no non-loopback address to test.",
                "이 호스트에 점검할 수 있는 루프백 외 주소가 없습니다."
            ),
            by_hand,
        ),
        Network::Remote(host) => Outcome::manual(
            tr!(
                l,
                "The model server is on another host ({host}): who can reach it cannot be checked from here.",
                "모델 서버가 다른 호스트({host})에 있어 접근 가능 범위를 여기에서 확인할 수 없습니다."
            ),
            by_hand,
        ),
        Network::Unknown => Outcome::manual(
            tr!(
                l,
                "upstream.url has no host and port to check.",
                "upstream.url 에서 점검할 호스트와 포트를 확인할 수 없습니다."
            ),
            by_hand,
        ),
    }
}

fn net_02(cfg: &Config, _: &Facts, l: Lang) -> Outcome {
    let fix = tr!(
        l,
        "Set listen.egress: \"127.0.0.1:3128\" with egress: {{ default: deny, allow: [...] }}, point the model server's HTTP_PROXY / HTTPS_PROXY at it and block its other outbound traffic (deploy/egress/nftables.nft).",
        "listen.egress: \"127.0.0.1:3128\" 과 egress: {{ default: deny, allow: [...] }} 를 설정하고, 모델 서버의 HTTP_PROXY / HTTPS_PROXY 를 이 주소로 지정한 뒤 그 밖의 외부 통신을 차단하십시오(deploy/egress/nftables.nft)."
    );
    let Some(a) = cfg.listen.egress else {
        return Outcome::warn(
            tr!(
                l,
                "listen.egress is not set: Shield does not control what the model server connects to.",
                "listen.egress 가 설정되지 않아 Shield 가 모델 서버의 외부 접속을 통제하지 않습니다."
            ),
            fix,
        );
    };
    if cfg.egress.default == EgressDefault::Allow {
        return Outcome::warn(
            tr!(
                l,
                "listen.egress is set but egress.default is allow: any destination passes the allowlist.",
                "listen.egress 는 설정되어 있으나 egress.default 가 allow 이어서 모든 목적지가 허용됩니다."
            ),
            fix,
        );
    }
    Outcome::pass(tr!(
        l,
        "The egress guard listens on {a} (egress.default: deny). Confirm that the model server can only connect through it.",
        "egress 가드가 {a} 에서 동작합니다(egress.default: deny). 모델 서버가 이 경로로만 외부에 접속할 수 있는지 확인하십시오."
    ))
}

// ------------------------------------------------------------------- system

fn sys_01(_: &Config, f: &Facts, l: Lang) -> Outcome {
    let fix = tr!(
        l,
        "Run Shield as an unprivileged account that owns the configuration and data directory (useradd --system shield; chown shield:shield; User=shield as in deploy/systemd/shield.service).",
        "설정 파일과 데이터 디렉터리를 소유하는 일반 서비스 계정으로 Shield 를 실행하십시오(useradd --system shield; chown shield:shield; deploy/systemd/shield.service 의 User=shield)."
    );
    let as_root = if f.running_as_root {
        l.pick(
            " This check itself runs as root.",
            " 본 점검은 root 로 실행되었습니다.",
        )
    } else {
        ""
    };
    if f.config_uid == Some(0) || f.data_dir_uid == Some(0) {
        return Outcome::warn(
            tr!(
                l,
                "The configuration file or the data directory is owned by root, which suggests Shield runs as root.{as_root}",
                "설정 파일 또는 데이터 디렉터리의 소유자가 root 이어서 Shield 가 root 로 실행되는 것으로 보입니다.{as_root}"
            ),
            fix,
        );
    }
    if f.config_uid.is_some() && f.data_dir_uid.is_some() {
        return Outcome::pass(tr!(
            l,
            "The configuration file and the data directory are owned by a non-root account.{as_root}",
            "설정 파일과 데이터 디렉터리의 소유자가 root 가 아닙니다.{as_root}"
        ));
    }
    Outcome::manual(
        tr!(
            l,
            "The owner of the configuration file or the data directory cannot be determined.{as_root}",
            "설정 파일 또는 데이터 디렉터리의 소유자를 확인할 수 없습니다.{as_root}"
        ),
        tr!(
            l,
            "Confirm with `ps -o user= -C shield` that Shield does not run as root.",
            "`ps -o user= -C shield` 로 Shield 가 root 로 실행되지 않는지 확인하십시오."
        ),
    )
}

fn sys_02(_: &Config, f: &Facts, l: Lang) -> Outcome {
    if f.core_dumps_env {
        return Outcome::warn(
            tr!(
                l,
                "SHIELD_ALLOW_CORE_DUMPS is set in this environment (the value 1 turns core dump protection off).",
                "이 환경에 SHIELD_ALLOW_CORE_DUMPS 가 설정되어 있습니다(값이 1 이면 코어 덤프 보호가 해제됩니다)."
            ),
            tr!(
                l,
                "Remove SHIELD_ALLOW_CORE_DUMPS from the service environment and restart Shield.",
                "서비스 환경에서 SHIELD_ALLOW_CORE_DUMPS 를 제거하고 Shield 를 재시작하십시오."
            ),
        );
    }
    Outcome::pass(tr!(
        l,
        "Shield sets the core file size limit to 0 at startup (SHIELD_ALLOW_CORE_DUMPS is not set in this environment).",
        "Shield 는 시작 시 코어 파일 크기 제한을 0 으로 설정합니다(이 환경에 SHIELD_ALLOW_CORE_DUMPS 미설정)."
    ))
}

fn sys_03(_: &Config, _: &Facts, l: Lang) -> Outcome {
    Outcome::manual(
        tr!(
            l,
            "The integrity and the vulnerabilities of the installed release cannot be verified from the configuration.",
            "설치된 배포물의 무결성과 취약점 여부는 설정 파일로 확인할 수 없습니다."
        ),
        tr!(
            l,
            "Verify the release checksum / build provenance, and scan the embedded dependency list: cargo audit bin <path to shield>.",
            "배포 파일의 체크섬 / 빌드 출처(provenance)를 검증하고, 포함된 의존성 목록을 점검하십시오: cargo audit bin <shield 경로>."
        ),
    )
}

// ------------------------------------------------------------------- report

/// A finished report: the findings, or why the configuration did not load.
#[derive(Debug, Clone)]
pub struct Report {
    pub config_path: PathBuf,
    pub generated_at: UtcDateTime,
    pub lang: Lang,
    pub findings: Vec<Finding>,
    /// The configuration did not load: nothing was checked.
    pub error: Option<String>,
}

/// Statute, then notice, then certification criteria, each by its numbers
/// (so that 2.2 comes before 2.10).
fn reference_order(reference: &str) -> (u8, Vec<u32>, &str) {
    let document = if reference.starts_with("ISMS-P") {
        2
    } else if reference.starts_with("개인정보 보호법") {
        0
    } else {
        1
    };
    let numbers = reference
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|n| n.parse().ok())
        .collect();
    (document, numbers, reference)
}

/// Control characters (from ids or paths in the configuration) must not
/// reach the terminal.
fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

impl Report {
    fn count(&self, status: Status) -> usize {
        self.findings.iter().filter(|f| f.status == status).count()
    }

    /// 0 when no check failed, 1 otherwise.
    pub fn exit_code(&self) -> i32 {
        i32::from(self.error.is_some() || self.count(Status::Fail) > 0)
    }

    fn timestamp(&self) -> String {
        // Whole seconds.
        let ms = datetime::unix_millis(self.generated_at);
        let t = datetime::from_unix_millis(ms - ms.rem_euclid(1000)).unwrap_or(self.generated_at);
        datetime::format_rfc3339(t)
    }

    pub fn to_json(&self) -> serde_json::Value {
        let mut v = json!({
            "profile": PROFILE,
            "shield_version": env!("CARGO_PKG_VERSION"),
            "config_path": self.config_path,
            "generated_at": self.timestamp(),
            "lang": self.lang.as_str(),
            "disclaimer": { "en": DISCLAIMER_EN, "ko": DISCLAIMER_KO },
            "summary": {
                "pass": self.count(Status::Pass),
                "warn": self.count(Status::Warn),
                "fail": self.count(Status::Fail),
                "manual": self.count(Status::Manual),
                "na": self.count(Status::NotApplicable),
            },
            "checks": self.findings.iter().map(|f| json!({
                "id": f.id,
                "area": f.area.name(self.lang),
                "title": f.title,
                "status": f.status.as_str(),
                "detail": f.detail,
                "remediation": f.remediation,
                "references": f.references,
            })).collect::<Vec<_>>(),
        });
        if let Some(e) = &self.error {
            v["error"] = json!(e);
        }
        v
    }

    pub fn to_text(&self) -> String {
        use std::fmt::Write as _;
        let l = self.lang;
        let mut out = String::new();
        let title = l.pick(
            "LLM Shield compliance self-check",
            "LLM Shield 보안·개인정보보호 자체 점검",
        );
        let config = l.pick("config", "설정 파일");
        let generated = l.pick("generated", "생성 시각");
        let note = l.pick("Note", "안내");
        let _ = writeln!(out, "{title} ({PROFILE})");
        let _ = writeln!(
            out,
            "shield {} | {config}: {} | {generated}: {}",
            env!("CARGO_PKG_VERSION"),
            printable(&self.config_path.display().to_string()),
            self.timestamp()
        );
        // The disclaimer in both languages, the report's first.
        let (first, second) = match l {
            Lang::En => (DISCLAIMER_EN, DISCLAIMER_KO),
            Lang::Ko => (DISCLAIMER_KO, DISCLAIMER_EN),
        };
        let _ = writeln!(out, "{note}: {first}\n{note}: {second}");
        if let Some(e) = &self.error {
            let what = l.pick(
                "The configuration cannot be loaded; nothing was checked",
                "설정 파일을 읽을 수 없어 점검하지 못했습니다",
            );
            let _ = writeln!(out, "\n{what}: {e}");
            return out;
        }
        let found = l.pick("Found", "확인 내용");
        let fix = l.pick("Fix", "조치 방법");
        let mut area = None;
        for f in &self.findings {
            if area != Some(f.area) {
                area = Some(f.area);
                let _ = writeln!(out, "\n== {} ==", f.area.name(l));
            }
            let _ = writeln!(out, "[{}] {} {}", f.status.as_str(), f.id, f.title);
            if (f.status != Status::Pass || f.noted) && !f.detail.is_empty() {
                let _ = writeln!(out, "    {found}: {}", printable(&f.detail));
            }
            if !f.remediation.is_empty() {
                let _ = writeln!(out, "    {fix}: {}", printable(&f.remediation));
            }
        }
        let _ = writeln!(out, "\n== {} ==", l.pick("References", "근거 기준"));
        let mut references: Vec<&str> = self
            .findings
            .iter()
            .flat_map(|f| f.references.iter().copied())
            .collect();
        references.sort_by_key(|r| reference_order(r));
        references.dedup();
        for r in references {
            let checks = ids(self
                .findings
                .iter()
                .filter(|f| f.references.contains(&r))
                .map(|f| f.id));
            let _ = writeln!(out, "{r}: {checks}");
        }
        let _ = writeln!(
            out,
            "\n{}: PASS {}, WARN {}, FAIL {}, MANUAL {}, N/A {}",
            l.pick("Summary", "합계"),
            self.count(Status::Pass),
            self.count(Status::Warn),
            self.count(Status::Fail),
            self.count(Status::Manual),
            self.count(Status::NotApplicable),
        );
        out
    }
}

/// `shield doctor --compliance`: evaluates `cfg` (loaded from `path`, or
/// why it did not load) and prints the report. Returns the exit code.
pub fn run(
    cfg: Result<&Config, String>,
    path: &Path,
    lang: Option<Lang>,
    as_json: bool,
) -> anyhow::Result<i32> {
    let path = std::path::absolute(path)?;
    let lang =
        lang.unwrap_or_else(|| default_lang(cfg.as_ref().ok().copied(), |k| std::env::var(k).ok()));
    let (findings, generated_at, error) = match cfg {
        Ok(cfg) => {
            let facts = Facts::gather(cfg, &path)?;
            (evaluate(cfg, &facts, lang), facts.now, None)
        }
        Err(e) => (Vec::new(), UtcDateTime::now(), Some(e)),
    };
    let report = Report {
        config_path: path,
        generated_at,
        lang,
        findings,
        error,
    };
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report.to_json())?);
    } else {
        print!("{}", report.to_text());
    }
    Ok(report.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doctor::Check;

    const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const LATER: &str = "2027-06-30T00:00:00Z";
    const PAST: &str = "2026-01-01T00:00:00Z";

    fn parse(yaml: &str) -> Config {
        Config::from_yaml_str_with(yaml, |_| None).unwrap_or_else(|e| panic!("{e}\n{yaml}"))
    }

    /// A loopback upstream and one API key, plus `extra` top-level sections.
    fn cfg(extra: &str) -> Config {
        parse(&format!(
            "upstream: {{ url: 'http://127.0.0.1:8000' }}\nauth: {{ keys: [ {{ id: app, key: k-secret-value }} ] }}\n{extra}"
        ))
    }

    /// `listen.admin` on loopback with these `admin.tokens`.
    fn tokens(list: &str) -> Config {
        cfg(&format!(
            "listen: {{ admin: '127.0.0.1:9000' }}\nadmin: {{ tokens: [{list}] }}\n"
        ))
    }

    fn token(id: &str, hash: &str, extra: &str) -> String {
        format!("{{ id: {id}, sha256: {hash}{extra} }}")
    }

    fn at(s: &str) -> UtcDateTime {
        datetime::parse_rfc3339(s).unwrap()
    }

    /// A host where nothing is wrong.
    fn facts() -> Facts {
        Facts {
            now: at("2026-12-10T00:00:00Z"),
            env_admin_token: false,
            core_dumps_env: false,
            running_as_root: false,
            config_uid: Some(1000),
            data_dir_uid: Some(1000),
            data_dir_mode: Some(0o700),
            files: Vec::new(),
            secrets_unlisted: None,
            network: Network::Closed("10.0.0.5:8000".parse().unwrap()),
        }
    }

    fn finding(id: &str, c: &Config, f: &Facts, l: Lang) -> Finding {
        evaluate(c, f, l)
            .into_iter()
            .find(|x| x.id == id)
            .unwrap_or_else(|| panic!("no check {id}"))
    }

    #[track_caller]
    fn expect(id: &str, c: &Config, f: &Facts, status: Status) -> Finding {
        let x = finding(id, c, f, Lang::En);
        assert_eq!(x.status, status, "{id}: {}", x.detail);
        // Anything that is not fine says what was found and how to fix it.
        match status {
            Status::Pass => assert!(x.remediation.is_empty(), "{id}"),
            Status::NotApplicable => assert!(!x.detail.is_empty(), "{id}"),
            _ => assert!(!x.detail.is_empty() && !x.remediation.is_empty(), "{id}"),
        }
        x
    }

    #[test]
    fn transport_checks() {
        let f = facts();
        let tls = "tls: { enabled: true, cert: /c.pem, key: /k.pem }\n";
        expect("TLS-01", &cfg(tls), &f, Status::Pass);
        for addr in ["127.0.0.1:8443", "[::1]:8443", "[::ffff:127.0.0.1]:8443"] {
            expect(
                "TLS-01",
                &cfg(&format!("listen: {{ api: '{addr}' }}\n")),
                &f,
                Status::Warn,
            );
        }
        for addr in ["0.0.0.0:8443", "10.0.0.5:8443"] {
            expect(
                "TLS-01",
                &cfg(&format!(
                    "listen: {{ api: '{addr}' }}\ntls: {{ enabled: false, cert: /c, key: /k }}\n"
                )),
                &f,
                Status::Fail,
            );
        }

        // A TLS proxy in front, declared: loopback and private listeners
        // pass with a note, every interface warns, a public address fails.
        let behind = |addr: &str| {
            cfg(&format!(
                "listen: {{ api: '{addr}' }}\ninbound: {{ http: {{ tls_terminated_by_proxy: true }} }}\n"
            ))
        };
        for addr in [
            "127.0.0.1:8443",
            "[::1]:8443",
            "10.0.0.5:8443",
            "172.16.4.2:8443",
            "192.168.1.10:8443",
            "[fd00::5]:8443",
            "[::ffff:10.0.0.5]:8443",
        ] {
            let x = expect("TLS-01", &behind(addr), &f, Status::Pass);
            assert!(
                x.noted && x.detail.contains("terminated upstream"),
                "{addr}: {}",
                x.detail
            );
        }
        expect("TLS-01", &behind("0.0.0.0:8443"), &f, Status::Warn);
        expect("TLS-01", &behind("[::]:8443"), &f, Status::Warn);
        for addr in ["203.0.113.7:8443", "[2001:db8::1]:8443", "100.64.0.1:8443"] {
            expect("TLS-01", &behind(addr), &f, Status::Fail);
        }
        // Without the declaration nothing changed.
        expect(
            "TLS-01",
            &cfg("listen: { api: '10.0.0.5:8443' }\n"),
            &f,
            Status::Fail,
        );

        let upstream = |url: &str| {
            parse(&format!(
                "upstream: {{ url: '{url}' }}\nauth: {{ keys: [ {{ id: a, key: k-secret-value }} ] }}\n"
            ))
        };
        for url in [
            "https://model.corp:8000",
            "http://127.0.0.1:8000",
            "http://localhost:11434/",
            "http://[::1]:8000",
        ] {
            expect("TLS-02", &upstream(url), &f, Status::Pass);
        }
        let x = expect(
            "TLS-02",
            &upstream("http://user:hunter2@model.corp:8000/v1"),
            &f,
            Status::Warn,
        );
        assert!(
            x.detail.contains("model.corp:8000") && !x.detail.contains("hunter2"),
            "{}",
            x.detail
        );
    }

    #[test]
    fn client_authentication_checks() {
        let f = facts();
        expect("AUTH-01", &cfg(""), &f, Status::Pass);
        let none = parse("upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false }\n");
        expect("AUTH-01", &none, &f, Status::Fail);
        expect("AUTH-02", &none, &f, Status::NotApplicable);
        // Keys nobody can use: disabled, or expired.
        for extra in ["enabled: false", "expires_at: '2026-01-01T00:00:00Z'"] {
            let c = parse(&format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: k-secret-value, {extra} }} ] }}\n"
            ));
            expect("AUTH-01", &c, &f, Status::Fail);
        }
        // mTLS counts, but only together with auth.required.
        let mtls = "tls: { enabled: true, cert: /c, key: /k, client_ca: /ca }\n";
        let c = parse(&format!(
            "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ required: false }}\n{mtls}"
        ));
        let x = expect("AUTH-01", &c, &f, Status::Fail);
        assert!(x.detail.contains("mTLS"), "{}", x.detail);
        let c = parse(&format!(
            "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [ {{ id: a, key: k-secret-value, enabled: false }} ] }}\n{mtls}"
        ));
        expect("AUTH-01", &c, &f, Status::Pass);

        let keys = |list: &str| {
            parse(&format!(
                "upstream: {{ url: 'http://127.0.0.1:1' }}\nauth: {{ keys: [{list}] }}\n"
            ))
        };
        let with = format!("{{ id: a, key: k-one-value, expires_at: '{LATER}' }}");
        expect("AUTH-02", &keys(&with), &f, Status::Pass);
        let x = expect(
            "AUTH-02",
            &keys(&format!("{with}, {{ id: forever, key: k-two-value }}")),
            &f,
            Status::Warn,
        );
        assert!(x.detail.contains("forever"), "{}", x.detail);
        // A disabled key without expiry does not count.
        let x = expect(
            "AUTH-02",
            &keys(&format!(
                "{with}, {{ id: off, key: k-two-value, enabled: false }}"
            )),
            &f,
            Status::Pass,
        );
        assert!(!x.noted);
        let x = expect(
            "AUTH-02",
            &keys(&format!(
                "{{ id: old, key: k-two-value, expires_at: '{PAST}' }}"
            )),
            &f,
            Status::Pass,
        );
        assert!(x.noted && x.detail.contains("old"), "{}", x.detail);

        expect("AUTH-03", &cfg(""), &f, Status::Pass);
        // The loader refuses 0, so only a hand-built value can be 0.
        for (key, ip) in [(0, 10), (10, 0)] {
            let mut c = cfg("");
            c.inbound.rate_limit.per_key_rpm = key;
            c.inbound.rate_limit.per_ip_rpm = ip;
            expect("AUTH-03", &c, &f, Status::Warn);
        }
    }

    #[test]
    fn admin_exposure_and_source_checks() {
        let f = facts();
        let none = cfg("listen: { admin: null }\n");
        expect("ADM-01", &none, &f, Status::Pass);
        for id in ["ADM-02", "ADM-03", "ADM-04", "ADM-05"] {
            expect(id, &none, &f, Status::NotApplicable);
        }
        let local = cfg("listen: { admin: '127.0.0.1:9000' }\n");
        expect("ADM-01", &local, &f, Status::Pass);
        expect("ADM-02", &local, &f, Status::Pass);

        let lan = |admin: &str| {
            cfg(&format!(
                "listen: {{ admin: '10.0.0.5:9000' }}\nadmin: {{ {admin} }}\n"
            ))
        };
        expect("ADM-01", &lan("allow_non_loopback: true"), &f, Status::Fail);
        // Not started without allow_non_loopback, but still configured open.
        expect("ADM-01", &lan(""), &f, Status::Fail);
        let tls = "tls: { enabled: true, cert: /c, key: /k }";
        expect(
            "ADM-01",
            &lan(&format!("allow_non_loopback: true, {tls}")),
            &f,
            Status::Pass,
        );
        let x = expect("ADM-01", &lan(tls), &f, Status::Pass);
        assert!(x.noted && x.detail.contains("not started"), "{}", x.detail);

        let open = lan(&format!("allow_non_loopback: true, {tls}"));
        expect("ADM-02", &open, &f, Status::Warn);
        expect(
            "ADM-02",
            &lan("allow_non_loopback: true, allowed_ips: ['10.0.9.0/24']"),
            &f,
            Status::Pass,
        );
        for all in ["0.0.0.0/0", "::/0"] {
            expect(
                "ADM-02",
                &lan(&format!(
                    "allow_non_loopback: true, allowed_ips: ['10.0.9.0/24', '{all}']"
                )),
                &f,
                Status::Warn,
            );
        }
        expect(
            "ADM-02",
            &lan("allow_non_loopback: true, tls: { enabled: true, cert: /c, key: /k, client_ca: /ca }"),
            &f,
            Status::Pass,
        );
        expect(
            "ADM-02",
            &lan("allow_non_loopback: true, tls: { enabled: true, cert: /c, key: /k, client_ca: /ca, client_auth: optional }"),
            &f,
            Status::Warn,
        );
    }

    /// ADM-06: a second factor for every administrator. On loopback the
    /// host login carries it (MANUAL); from other hosts its absence is a
    /// WARN; one-time codes on every token, or single sign-on with
    /// `require_amr`, pass.
    #[test]
    fn admin_second_factor_check() {
        let f = facts();
        let exp = format!(", expires_at: '{LATER}'");
        let totp = format!(", totp_secret_file: /etc/shield/secrets/x.totp{exp}");
        // Loopback, no codes: check the host login by hand.
        let plain = tokens(&format!(
            "{}, {}",
            token("kim", HASH_A, &exp),
            token("lee", HASH_B, &format!(", role: auditor{exp}"))
        ));
        let x = expect("ADM-06", &plain, &f, Status::Manual);
        assert!(
            x.detail.contains("kim") && x.detail.contains("lee"),
            "{}",
            x.detail
        );
        // Every token has a code.
        let coded = tokens(&format!(
            "{}, {}",
            token("kim", HASH_A, &totp),
            token("lee", HASH_B, &format!(", role: auditor{totp}"))
        ));
        expect("ADM-06", &coded, &f, Status::Pass);
        // One token without a code is named.
        let mixed = tokens(&format!(
            "{}, {}",
            token("kim", HASH_A, &totp),
            token("lee", HASH_B, &format!(", role: auditor{exp}"))
        ));
        let x = expect("ADM-06", &mixed, &f, Status::Manual);
        assert!(
            x.detail.contains("lee") && !x.detail.contains("kim"),
            "{}",
            x.detail
        );
        // The environment token has no second factor.
        let env = Facts {
            env_admin_token: true,
            ..facts()
        };
        let x = expect("ADM-06", &coded, &env, Status::Manual);
        assert!(x.detail.contains("SHIELD_ADMIN_TOKEN"), "{}", x.detail);
        // Reachable from other hosts: a warning without codes, fine with.
        let lan_tokens = |list: &str| {
            cfg(&format!(
                "listen: {{ admin: '10.0.0.5:9000' }}
admin: {{ allow_non_loopback: true, tokens: [{list}] }}
"
            ))
        };
        expect(
            "ADM-06",
            &lan_tokens(&token("kim", HASH_A, &exp)),
            &f,
            Status::Warn,
        );
        expect(
            "ADM-06",
            &lan_tokens(&token("kim", HASH_A, &totp)),
            &f,
            Status::Pass,
        );
        // Single sign-on: only with require_amr does Shield insist on the
        // identity provider's second factor.
        let sso = |amr: &str| {
            cfg(&format!(
                "listen: {{ admin: '10.0.0.5:9000' }}
admin:\n  allow_non_loopback: true\n  jwt: {{ issuer: i, audience: [a], jwks_url: 'https://sso.corp.local/jwks', roles: {{ admin: [shield-admin] }}{amr} }}\n"
            ).replace("\\n", "\n"))
        };
        expect("ADM-06", &sso(", require_amr: [mfa]"), &f, Status::Pass);
        let x = expect("ADM-06", &sso(""), &f, Status::Warn);
        assert!(x.detail.contains("require_amr"), "{}", x.detail);
        // No admin listener: not applicable.
        expect("ADM-06", &cfg(""), &f, Status::NotApplicable);
    }

    #[test]
    fn admin_account_checks() {
        let f = facts();
        let env = Facts {
            env_admin_token: true,
            ..facts()
        };
        let exp = format!(", expires_at: '{LATER}'");
        let admin = token("kim", HASH_A, &exp);
        let auditor = token("lee", HASH_B, &format!(", role: auditor{exp}"));
        let good = tokens(&format!("{admin}, {auditor}"));
        expect("ADM-03", &good, &f, Status::Pass);
        expect("ADM-04", &good, &f, Status::Pass);
        let x = expect("ADM-05", &good, &f, Status::Pass);
        assert!(!x.noted);
        // The environment token is a shared account that never expires.
        expect("ADM-03", &good, &env, Status::Warn);
        expect("ADM-05", &good, &env, Status::Warn);
        expect("ADM-04", &good, &env, Status::Pass);

        let one = tokens(&admin);
        expect("ADM-03", &one, &f, Status::Warn);
        expect("ADM-04", &one, &f, Status::Warn);
        // The same secret under two names is one account and one role.
        let shared = tokens(&format!(
            "{admin}, {}",
            token("lee", HASH_A, &format!(", role: auditor{exp}"))
        ));
        expect("ADM-03", &shared, &f, Status::Warn);
        expect("ADM-04", &shared, &f, Status::Warn);
        // Two administrators: individual accounts, no separation.
        let two = tokens(&format!("{admin}, {}", token("park", HASH_B, &exp)));
        expect("ADM-03", &two, &f, Status::Pass);
        expect("ADM-04", &two, &f, Status::Warn);
        // Operator counts; without any admin nothing is "separated".
        let op = tokens(&format!(
            "{admin}, {}",
            token("op", HASH_B, ", role: operator")
        ));
        expect("ADM-04", &op, &f, Status::Pass);
        expect("ADM-04", &tokens(&auditor), &f, Status::Warn);
        let x = expect("ADM-05", &op, &f, Status::Warn);
        assert!(
            x.detail.contains("op") && !x.detail.contains("kim"),
            "{}",
            x.detail
        );

        // An expired token no longer works: it is reported, not counted.
        let expired = token(
            "gone",
            HASH_B,
            &format!(", role: auditor, expires_at: '{PAST}'"),
        );
        let c = tokens(&format!("{admin}, {expired}"));
        expect("ADM-03", &c, &f, Status::Warn);
        expect("ADM-04", &c, &f, Status::Warn);
        let x = expect("ADM-05", &c, &f, Status::Pass);
        assert!(x.noted && x.detail.contains("gone"), "{}", x.detail);
        expect("ADM-05", &tokens(&expired), &f, Status::Warn);

        let empty = tokens("");
        expect("ADM-03", &empty, &f, Status::Warn);
        expect("ADM-04", &empty, &f, Status::Warn);
        expect("ADM-05", &empty, &f, Status::Warn);
    }

    #[test]
    fn logging_checks() {
        let f = facts();
        let history = |h: &str| cfg(&format!("history: {{ {h} }}\n"));
        // The built-in defaults: events 365 days, request records 90.
        expect("LOG-01", &cfg(""), &f, Status::Pass);
        let x = expect("LOG-02", &cfg(""), &f, Status::Fail);
        assert!(x.detail.contains("90 days") && x.detail.contains("730"));
        for (days, status) in [
            (364, Status::Fail),
            (365, Status::Pass),
            (730, Status::Pass),
        ] {
            let c = history(&format!(
                "retention: {{ events_days: {days}, request_log_days: {days} }}"
            ));
            for id in ["LOG-01", "LOG-02"] {
                let x = expect(id, &c, &f, status);
                assert!(x.noted && x.detail.contains("730"), "{}", x.detail);
            }
        }
        let capped = history("max_db_mb: 100, retention: { request_log_days: 730 }");
        expect("LOG-01", &capped, &f, Status::Warn);
        expect("LOG-02", &capped, &f, Status::Warn);

        for url in [
            "sqlite:///var/lib/shield/history.db",
            "sqlite://h.db?mode=rwc",
            "sqlite:h.db",
        ] {
            expect(
                "LOG-03",
                &history(&format!("url: '{url}'")),
                &f,
                Status::Pass,
            );
        }
        for url in [
            "sqlite::memory:",
            "sqlite://:memory:",
            "sqlite://file::memory:",
            "sqlite:h?mode=memory",
            "sqlite://",
        ] {
            expect(
                "LOG-03",
                &history(&format!("url: '{url}'")),
                &f,
                Status::Fail,
            );
        }

        expect(
            "LOG-03",
            &history(
                "driver: postgres, url: 'postgres://shield@db.example.com/shield?sslmode=verify-full', \
                 raw_encryption_key_file: /etc/shield/raw.key",
            ),
            &f,
            Status::Pass,
        );

        let siem = "siem: { targets: [ { address: 'siem:514' } ] }\n";
        expect("LOG-04", &cfg(""), &f, Status::Warn);
        expect("LOG-05", &cfg(""), &f, Status::Warn);
        expect("LOG-04", &cfg(siem), &f, Status::Pass);
        expect("LOG-05", &cfg(siem), &f, Status::Pass);
        let notify = cfg("notify: { targets: [ { url: 'https://h.example/x' } ] }\n");
        expect("LOG-04", &notify, &f, Status::Pass);
        expect("LOG-05", &notify, &f, Status::Warn);
        let off = cfg("siem: { admin_audit: false, targets: [ { address: 'siem:514' } ] }\n");
        expect("LOG-05", &off, &f, Status::Warn);
        for (types, status) in [
            ("'inbound.*'", Status::Warn),
            ("'inbound.*', 'admin.*'", Status::Pass),
            ("'admin.audit'", Status::Pass),
            ("'*'", Status::Pass),
        ] {
            let c = cfg(&format!(
                "siem: {{ targets: [ {{ address: 'siem:514', types: [{types}] }} ] }}\n"
            ));
            expect("LOG-05", &c, &f, status);
        }
        expect("LOG-06", &cfg(""), &f, Status::Manual);

        // A severity floor on every audit target cuts the allowed requests.
        let floor = cfg("siem: { targets: [ { address: 'siem:514', min_severity: medium } ] }\n");
        expect("LOG-05", &floor, &f, Status::Warn);
        let two = cfg(
            "siem: { targets: [ { address: 'a:514', min_severity: high }, \
             { address: 'b:514', types: ['admin.audit'] } ] }\n",
        );
        expect("LOG-05", &two, &f, Status::Pass);

        // Access records: off by default, on with siem.access_log.
        expect("LOG-07", &cfg(""), &f, Status::Warn);
        expect("LOG-07", &cfg(siem), &f, Status::Warn);
        let on = "siem: { access_log: true, targets: [ { address: 'siem:514' } ] }\n";
        expect("LOG-07", &cfg(on), &f, Status::Pass);
        for (target, status) in [
            ("types: ['inbound.*']", Status::Warn),
            ("types: ['request.*']", Status::Pass),
            ("min_severity: low", Status::Warn),
            ("min_severity: info", Status::Pass),
        ] {
            let c = cfg(&format!(
                "siem: {{ access_log: true, targets: [ {{ address: 'siem:514', {target} }} ] }}\n"
            ));
            expect("LOG-07", &c, &f, status);
        }
    }

    #[test]
    fn data_protection_checks() {
        let f = facts();
        let dlp = |d: &str| cfg(&format!("inbound: {{ dlp: {{ {d} }} }}\n"));
        expect("DATA-01", &dlp("enabled: true"), &f, Status::Pass);
        expect(
            "DATA-01",
            &dlp("enabled: true, pii: { rrn: redact }"),
            &f,
            Status::Pass,
        );
        for d in [
            "enabled: false",
            "enabled: true, pii: { rrn: alert }",
            "enabled: true, pii: { card: block }",
            "enabled: true, roles: [tool, system]",
        ] {
            expect("DATA-01", &dlp(d), &f, Status::Warn);
        }
        let shadow = cfg("mode: shadow\ninbound: { dlp: { enabled: true } }\n");
        expect("DATA-01", &shadow, &f, Status::Warn);

        let response = |r: &str| cfg(&format!("response_dlp: {{ {r} }}\n"));
        expect("DATA-02", &cfg(""), &f, Status::Pass);
        expect(
            "DATA-02",
            &response("pii: { rrn: block }"),
            &f,
            Status::Pass,
        );
        expect("DATA-02", &response("enabled: false"), &f, Status::Fail);
        expect(
            "DATA-02",
            &response("pii: { card: block }"),
            &f,
            Status::Warn,
        );
        expect(
            "DATA-02",
            &response("pii: { rrn: alert }"),
            &f,
            Status::Warn,
        );
        expect("DATA-02", &cfg("mode: shadow\n"), &f, Status::Warn);

        expect("DATA-03", &cfg(""), &f, Status::Pass);
        let raw = cfg("history: { store_raw: true, raw_encryption_key_file: /k }\n");
        expect("DATA-03", &raw, &f, Status::Pass);
        // Not loadable from a file any more (the configuration check
        // refuses it); the check still answers for a config built in code.
        let mut clear = cfg("");
        clear.history.store_raw = true;
        expect("DATA-03", &clear, &f, Status::Fail);
    }

    #[test]
    fn file_permission_check_reports_what_doctor_found() {
        let c = cfg("");
        let found = |status, issue| FileFinding {
            check: Check {
                name: "secret_file".into(),
                status,
                message: String::new(),
            },
            path: "/etc/shield/secrets/x".into(),
            issue,
        };
        let with = |items: Vec<FileFinding>| Facts {
            files: items,
            ..facts()
        };
        let ok = found(DoctorStatus::Ok, FileIssue::Ok);
        expect("DATA-04", &c, &with(vec![ok.clone()]), Status::Pass);
        let loose = found(DoctorStatus::Warn, FileIssue::LooseMode(0o644));
        let x = expect("DATA-04", &c, &with(vec![ok, loose.clone()]), Status::Warn);
        assert!(x.detail.contains("0644"), "{}", x.detail);
        let missing = found(DoctorStatus::Fail, FileIssue::Missing);
        expect("DATA-04", &c, &with(vec![loose, missing]), Status::Fail);
        let unreadable = found(DoctorStatus::Fail, FileIssue::Unreadable);
        expect("DATA-04", &c, &with(vec![unreadable]), Status::Manual);
        let group = Facts {
            data_dir_mode: Some(0o750),
            ..facts()
        };
        expect("DATA-04", &c, &group, Status::Warn);
        let unlisted = Facts {
            secrets_unlisted: Some("/etc/shield/secrets".into()),
            ..facts()
        };
        expect("DATA-04", &c, &unlisted, Status::Manual);
        for issue in [
            FileIssue::WorldWritable,
            FileIssue::ForeignOwner,
            FileIssue::DirUnknown,
            FileIssue::DirMissing,
            FileIssue::DirWorldAccessible(0o755),
            FileIssue::DirNotWritable,
        ] {
            let f = with(vec![found(DoctorStatus::Warn, issue)]);
            for l in [Lang::En, Lang::Ko] {
                let x = finding("DATA-04", &c, &f, l);
                assert_eq!(x.status, Status::Warn, "{issue:?}");
                assert!(!x.detail.is_empty(), "{issue:?}");
            }
        }
    }

    #[test]
    fn enforcement_checks() {
        let f = facts();
        expect("POL-01", &cfg(""), &f, Status::Pass);
        expect("POL-01", &cfg("mode: shadow\n"), &f, Status::Warn);
        expect(
            "POL-01",
            &cfg("inbound: { action: alert }\n"),
            &f,
            Status::Warn,
        );
        expect(
            "POL-01",
            &cfg("inbound: { action: off }\n"),
            &f,
            Status::Fail,
        );
        expect(
            "POL-01",
            &cfg("mode: shadow\ninbound: { action: off }\n"),
            &f,
            Status::Fail,
        );
        expect("POL-02", &cfg(""), &f, Status::Pass);
        expect("POL-02", &cfg("failure_policy: open\n"), &f, Status::Warn);
        expect("POL-03", &cfg(""), &f, Status::Pass);
        expect(
            "POL-03",
            &cfg("auto_block: { mode: shadow }\n"),
            &f,
            Status::Warn,
        );
        expect("POL-03", &cfg("mode: shadow\n"), &f, Status::Warn);
    }

    #[test]
    fn network_checks() {
        let c = cfg("");
        let net = |network| Facts { network, ..facts() };
        let addr: SocketAddr = "10.0.0.5:8000".parse().unwrap();
        expect("NET-01", &c, &net(Network::Closed(addr)), Status::Pass);
        expect("NET-01", &c, &net(Network::Open(addr)), Status::Warn);
        for n in [
            Network::ServerDown(8000),
            Network::NoExternalAddress,
            Network::Remote("model.corp".into()),
            Network::Unknown,
        ] {
            expect("NET-01", &c, &net(n), Status::Manual);
        }
        let f = facts();
        expect("NET-02", &c, &f, Status::Warn);
        let egress = cfg("listen: { egress: '127.0.0.1:3128' }\n");
        expect("NET-02", &egress, &f, Status::Pass);
        let any = cfg("listen: { egress: '127.0.0.1:3128' }\negress: { default: allow }\n");
        expect("NET-02", &any, &f, Status::Warn);
    }

    #[test]
    fn system_checks() {
        let c = cfg("");
        let owners = |config_uid, data_dir_uid| Facts {
            config_uid,
            data_dir_uid,
            ..facts()
        };
        expect("SYS-01", &c, &facts(), Status::Pass);
        expect("SYS-01", &c, &owners(Some(0), Some(1000)), Status::Warn);
        expect("SYS-01", &c, &owners(Some(1000), Some(0)), Status::Warn);
        expect("SYS-01", &c, &owners(None, Some(0)), Status::Warn);
        expect("SYS-01", &c, &owners(Some(1000), None), Status::Manual);
        expect("SYS-01", &c, &owners(None, None), Status::Manual);
        let root = Facts {
            running_as_root: true,
            ..owners(Some(0), Some(0))
        };
        let x = expect("SYS-01", &c, &root, Status::Warn);
        assert!(x.detail.contains("runs as root"), "{}", x.detail);

        expect("SYS-02", &c, &facts(), Status::Pass);
        let dumps = Facts {
            core_dumps_env: true,
            ..facts()
        };
        expect("SYS-02", &c, &dumps, Status::Warn);
        expect("SYS-03", &c, &facts(), Status::Manual);
    }

    /// AUTH-04: a key that works from any address is a remark unless the
    /// listener is local or every client is limited by `inbound.ip_allow`.
    #[test]
    fn api_keys_limited_to_networks() {
        let f = facts();
        // Reachable from other hosts, no limit at all.
        let open = cfg("listen: { api: '0.0.0.0:8443' }\n");
        let x = expect("AUTH-04", &open, &f, Status::Warn);
        assert!(x.detail.contains("app"), "{}", x.detail);
        assert!(x.remediation.contains("allowed_ips"), "{}", x.remediation);
        // Local listener; a global list; every key with its networks.
        expect(
            "AUTH-04",
            &cfg("listen: { api: '127.0.0.1:8443' }\n"),
            &f,
            Status::Pass,
        );
        expect(
            "AUTH-04",
            &cfg("listen: { api: '0.0.0.0:8443' }\ninbound: { ip_allow: [10.0.0.0/8] }\n"),
            &f,
            Status::Pass,
        );
        let keys = |list: &str| {
            parse(&format!(
                "upstream: {{ url: 'http://127.0.0.1:8000' }}\nlisten: {{ api: '0.0.0.0:8443' }}\nauth: {{ keys: [ {list} ] }}\n"
            ))
        };
        expect(
            "AUTH-04",
            &keys("{ id: a, key: k-secret-value-a, allowed_ips: [10.1.0.0/16] }, { id: b, key: k-secret-value-b, allowed_ips: [10.2.0.7/32] }"),
            &f,
            Status::Pass,
        );
        // One key without networks is named; a disabled one is not counted.
        let x = expect(
            "AUTH-04",
            &keys("{ id: a, key: k-secret-value-a, allowed_ips: [10.1.0.0/16] }, { id: b, key: k-secret-value-b }, { id: off, key: k-secret-value-c, enabled: false }"),
            &f,
            Status::Warn,
        );
        assert!(
            x.detail.contains(": b.") && !x.detail.contains("off"),
            "{}",
            x.detail
        );
        let none = parse("upstream: { url: 'http://127.0.0.1:1' }\nauth: { required: false }\n");
        expect("AUTH-04", &none, &f, Status::NotApplicable);
    }

    /// ADM-07: the web console must sign out idle administrators.
    #[test]
    fn console_idle_sign_out() {
        let f = facts();
        let admin = |console: &str| {
            cfg(&format!(
                "listen: {{ admin: '127.0.0.1:9000' }}\nadmin: {{ console: {console} }}\n"
            ))
        };
        // No admin API, or no console: nothing to judge.
        expect("ADM-07", &cfg(""), &f, Status::NotApplicable);
        expect(
            "ADM-07",
            &admin("{ enabled: false, idle_minutes: 0 }"),
            &f,
            Status::NotApplicable,
        );
        // The default (10 minutes) and the upper end pass.
        let x = expect("ADM-07", &admin("{ enabled: true }"), &f, Status::Pass);
        assert!(x.detail.contains("10 minutes"), "{}", x.detail);
        expect(
            "ADM-07",
            &admin("{ enabled: true, idle_minutes: 30 }"),
            &f,
            Status::Pass,
        );
        // Longer is a remark; off fails.
        let x = expect(
            "ADM-07",
            &admin("{ enabled: true, idle_minutes: 60 }"),
            &f,
            Status::Warn,
        );
        assert!(x.detail.contains("60"), "{}", x.detail);
        let x = expect(
            "ADM-07",
            &admin("{ enabled: true, idle_minutes: 0 }"),
            &f,
            Status::Fail,
        );
        assert!(x.remediation.contains("idle_minutes"), "{}", x.remediation);
    }

    #[test]
    fn the_checklist_is_complete_and_translated() {
        let c = cfg("");
        let en = evaluate(&c, &facts(), Lang::En);
        let ko = evaluate(&c, &facts(), Lang::Ko);
        let want = [
            "TLS-01", "TLS-02", "AUTH-01", "AUTH-02", "AUTH-03", "AUTH-04", "ADM-01", "ADM-02",
            "ADM-03", "ADM-04", "ADM-05", "ADM-06", "ADM-07", "LOG-01", "LOG-02", "LOG-03",
            "LOG-04", "LOG-05", "LOG-06", "LOG-07", "DATA-01", "DATA-02", "DATA-03", "DATA-04",
            "POL-01", "POL-02", "POL-03", "NET-01", "NET-02", "SYS-01", "SYS-02", "SYS-03",
        ];
        assert_eq!(en.iter().map(|f| f.id).collect::<Vec<_>>(), want);
        let hangul = |s: &str| s.chars().any(|c| ('가'..='힣').contains(&c));
        for (e, k) in en.iter().zip(&ko) {
            assert_eq!(
                (e.id, e.status, e.references),
                (k.id, k.status, k.references)
            );
            assert!(!e.references.is_empty(), "{}", e.id);
            assert!(!hangul(e.title) && hangul(k.title), "{}", e.id);
            for (a, b) in [(&e.detail, &k.detail), (&e.remediation, &k.remediation)] {
                assert_eq!(a.is_empty(), b.is_empty(), "{}", e.id);
                // `failure_policy: closed.` and the like are the same in both.
                assert!(!hangul(a), "{}: {a}", e.id);
            }
        }
    }

    #[test]
    fn language_selection() {
        let env = |pairs: &'static [(&str, &str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(name, _)| *name == k)
                    .map(|(_, v)| (*v).to_string())
            }
        };
        let ko = cfg("messages: { language: ko }\n");
        let en = cfg("");
        assert_eq!(
            default_lang(Some(&ko), env(&[("LANG", "en_US.UTF-8")])),
            Lang::Ko
        );
        assert_eq!(
            default_lang(Some(&en), env(&[("LANG", "ko_KR.UTF-8")])),
            Lang::Ko
        );
        assert_eq!(default_lang(None, env(&[("LC_ALL", "ko_KR")])), Lang::Ko);
        assert_eq!(
            default_lang(
                Some(&en),
                env(&[("LC_ALL", "en_US"), ("LANG", "ko_KR.UTF-8")])
            ),
            Lang::En,
            "LC_ALL overrides LANG"
        );
        assert_eq!(
            default_lang(Some(&en), env(&[("LC_ALL", ""), ("LANG", "ko_KR")])),
            Lang::Ko
        );
        assert_eq!(default_lang(Some(&en), env(&[])), Lang::En);
    }

    fn report(c: &Config, lang: Lang) -> Report {
        Report {
            config_path: "/etc/shield/shield.yaml".into(),
            generated_at: at("2026-12-10T01:02:03.456Z"),
            lang,
            findings: evaluate(c, &facts(), lang),
            error: None,
        }
    }

    /// Two FAILs: no TLS on every address, 90 days of request records.
    fn failing() -> Config {
        cfg("listen: { api: '0.0.0.0:8443', admin: null }\n")
    }

    #[test]
    fn json_shape_and_exit_code() {
        let r = report(&failing(), Lang::Ko);
        let v = r.to_json();
        let keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "checks",
                "config_path",
                "disclaimer",
                "generated_at",
                "lang",
                "profile",
                "shield_version",
                "summary"
            ]
        );
        assert_eq!(v["profile"], "kr-enterprise");
        assert_eq!(v["shield_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(v["config_path"], "/etc/shield/shield.yaml");
        assert_eq!(v["generated_at"], "2026-12-10T01:02:03Z");
        assert_eq!(v["lang"], "ko");
        let checks = v["checks"].as_array().unwrap();
        assert_eq!(checks.len(), 32);
        for c in checks {
            let keys: Vec<&str> = c.as_object().unwrap().keys().map(String::as_str).collect();
            assert_eq!(
                keys,
                [
                    "area",
                    "detail",
                    "id",
                    "references",
                    "remediation",
                    "status",
                    "title"
                ]
            );
        }
        let s = &v["summary"];
        let total: u64 = ["pass", "warn", "fail", "manual", "na"]
            .iter()
            .map(|k| s[k].as_u64().unwrap())
            .sum();
        assert_eq!(total, 32);
        // LOG-02 and TLS-01 fail on this configuration.
        assert_eq!(s["fail"], 2);
        assert_eq!(r.exit_code(), 1);

        let fixed = report(
            &cfg("listen: { api: '127.0.0.1:8443' }\nhistory: { retention: { request_log_days: 365 } }\n"),
            Lang::En,
        );
        assert_eq!(fixed.to_json()["summary"]["fail"], 0);
        assert_eq!(fixed.exit_code(), 0, "WARN and MANUAL do not fail");

        let broken = Report {
            findings: Vec::new(),
            error: Some("shield.yaml: invalid".into()),
            ..fixed
        };
        assert_eq!(broken.exit_code(), 1);
        assert_eq!(broken.to_json()["error"], "shield.yaml: invalid");
        assert!(broken.to_text().contains("nothing was checked"));
    }

    #[test]
    fn text_report_layout() {
        for (lang, disclaimer) in [(Lang::En, DISCLAIMER_EN), (Lang::Ko, DISCLAIMER_KO)] {
            let text = report(&failing(), lang).to_text();
            assert!(text.contains(DISCLAIMER_EN) && text.contains(DISCLAIMER_KO));
            assert!(
                text.find(disclaimer) < text.find("== "),
                "the disclaimer comes first"
            );
            for f in evaluate(&failing(), &facts(), lang) {
                let line = format!("[{}] {} {}", f.status.as_str(), f.id, f.title);
                assert!(text.contains(&line), "{line}\n{text}");
            }
        }
        let text = report(&failing(), Lang::En).to_text();
        // A passing check is one line; a failing one says what and how.
        assert!(
            text.contains("[PASS] TLS-02 Link to the model server is protected\n\n== "),
            "{text}"
        );
        assert!(
            text.contains("[FAIL] LOG-02 Request (access) records are kept at least one year\n    Found: history.retention.request_log_days is 90 days"),
            "{text}"
        );
        assert!(text.contains("    Fix: Set history: { retention: { request_log_days: 730 } }"));
        assert!(
            text.trim_end().ends_with("FAIL 2, MANUAL 2, N/A 6"),
            "{text}"
        );
        assert!(text.find("ISMS-P 2.2.2") < text.find("ISMS-P 2.10.1"));
    }

    /// Ids and paths from the configuration cannot drive the terminal.
    #[test]
    fn control_characters_are_not_printed() {
        let c = tokens(&token("\"a\\e[2Jb\"", HASH_A, ""));
        let text = report(&c, Lang::En).to_text();
        assert!(
            !text.contains('\u{1b}') && text.contains("a?[2Jb"),
            "{text}"
        );
    }

    #[test]
    fn patterns_and_urls() {
        assert!(glob_matches("admin.audit", "admin.audit"));
        assert!(glob_matches("admin.*", "admin.audit"));
        assert!(glob_matches("*.audit", "admin.audit"));
        assert!(glob_matches("a*n.a*t", "admin.audit"));
        assert!(!glob_matches("admin", "admin.audit"));
        assert!(!glob_matches("inbound.*", "admin.audit"));
        assert!(!glob_matches("admin.audit*x", "admin.audit"));
        assert_eq!(sqlite_file("sqlite:///a/h.db?mode=rwc"), Some("/a/h.db"));
        assert_eq!(sqlite_file("sqlite://%3Amemory%3A"), None);
    }

    /// NET-01 looks at local sockets: a closed upstream port proves nothing.
    #[test]
    fn network_probe_of_a_loopback_upstream() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let probe = |port: u16| {
            let c = parse(&format!(
                "upstream: {{ url: 'http://127.0.0.1:{port}' }}\nauth: {{ keys: [ {{ id: a, key: k-secret-value }} ] }}\n"
            ));
            rt.block_on(probe_network(&c))
        };
        let local = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = local.local_addr().unwrap().port();
        let open = probe(port);
        assert!(
            matches!(open, Network::Closed(_) | Network::NoExternalAddress),
            "{open:?}"
        );
        drop(local);
        let down = probe(port);
        assert!(
            matches!(down, Network::ServerDown(_) | Network::NoExternalAddress),
            "{down:?}"
        );
        let c = parse("upstream: { url: 'http://model.corp:8000' }\nauth: { keys: [ { id: a, key: k-secret-value } ] }\n");
        assert_eq!(
            rt.block_on(probe_network(&c)),
            Network::Remote("model.corp".into())
        );
    }
}
