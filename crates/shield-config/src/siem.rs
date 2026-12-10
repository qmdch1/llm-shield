//! `siem` section: security events and the admin audit trail as syslog
//! messages for a SIEM or log collector (RFC 5424 / RFC 3164 headers, CEF
//! or JSON payload, over UDP, TCP or TLS).
//!
//! Field names below are a contract: add fields freely, do not rename or
//! remove them.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use shield_core::Severity;

/// Syslog forwarding (`siem`). No target = nothing is sent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiemConfig {
    /// Collectors to send to. Each gets every matching message.
    #[serde(default)]
    pub targets: Vec<SiemTarget>,
    /// Messages kept per target while its collector is unreachable or
    /// slow. When the queue is full the oldest message is dropped and
    /// counted (the request path never waits for a collector). Must be > 0.
    #[serde(default = "d_queue_size")]
    pub queue_size: usize,
    /// HOSTNAME field of the syslog header. Default: `notify.node`, else
    /// the machine's host name.
    #[serde(default)]
    pub hostname: Option<String>,
    /// APP-NAME (RFC 5424) / tag (RFC 3164) of every message.
    #[serde(default = "d_app_name")]
    pub app_name: String,
    /// Also send one message per admin API request (who, from which
    /// address, which endpoint, with what outcome), so the administrator
    /// audit trail is kept outside the machine it describes.
    #[serde(default = "d_true")]
    pub admin_audit: bool,
    /// Also send one message per finished API request (the access record:
    /// who, when, from which address, which route and model, with what
    /// result; never the prompt). Off by default: it is one message per
    /// request, where security events are a few per attack.
    #[serde(default)]
    pub access_log: bool,
}

impl Default for SiemConfig {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            queue_size: d_queue_size(),
            hostname: None,
            app_name: d_app_name(),
            admin_audit: true,
            access_log: false,
        }
    }
}

impl SiemConfig {
    /// At least one target is configured.
    pub fn enabled(&self) -> bool {
        !self.targets.is_empty()
    }
}

/// One syslog collector.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiemTarget {
    /// Label used in logs and metrics. Default: `address`.
    #[serde(default)]
    pub name: Option<String>,
    /// `host:port` of the collector (`[::1]:6514` for an IPv6 literal).
    pub address: String,
    #[serde(default)]
    pub transport: SiemTransport,
    /// Payload of each message.
    #[serde(default)]
    pub format: SiemFormat,
    /// Syslog header written before the payload.
    #[serde(default)]
    pub header: SyslogHeader,
    /// Message framing on `tcp` / `tls` streams. Default: `newline` for
    /// `tcp`, `octet_counting` for `tls` (RFC 5425). Ignored for `udp`.
    #[serde(default)]
    pub framing: Option<SyslogFraming>,
    #[serde(default)]
    pub facility: SyslogFacility,
    /// Lowest event severity sent. Default: everything.
    #[serde(default)]
    pub min_severity: Option<Severity>,
    /// Glob patterns over event types (`inbound.*`, `admin.audit`); empty
    /// = all.
    #[serde(default)]
    pub types: Vec<String>,
    /// TLS settings (`transport: tls` only).
    #[serde(default)]
    pub tls: Option<SiemTlsConfig>,
    /// Longest message, header included; a longer one is cut at a
    /// character boundary. UDP datagrams are additionally capped at 1400
    /// bytes so they are not fragmented.
    #[serde(default = "d_max_message_bytes")]
    pub max_message_bytes: usize,
}

impl SiemTarget {
    /// The configured label, or the address.
    pub fn label(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.address)
    }

    /// The configured framing, or the default of the transport.
    pub fn effective_framing(&self) -> SyslogFraming {
        self.framing.unwrap_or(match self.transport {
            SiemTransport::Tls => SyslogFraming::OctetCounting,
            SiemTransport::Tcp | SiemTransport::Udp => SyslogFraming::Newline,
        })
    }
}

/// TLS of a `transport: tls` target.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiemTlsConfig {
    /// PEM bundle of the CAs that issue the collector's certificate.
    /// Default: the operating system's trust store.
    #[serde(default)]
    pub ca: Option<PathBuf>,
    /// Name the collector's certificate must be valid for. Default: the
    /// host part of `address`.
    #[serde(default)]
    pub server_name: Option<String>,
    /// Client certificate (PEM) for collectors that require mutual TLS.
    #[serde(default)]
    pub client_cert: Option<PathBuf>,
    /// Private key (PEM) of `client_cert`.
    #[serde(default)]
    pub client_key: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiemTransport {
    /// One datagram per message, no delivery guarantee.
    Udp,
    #[default]
    Tcp,
    /// TLS over TCP (RFC 5425).
    Tls,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiemFormat {
    /// ArcSight Common Event Format (`CEF:0|...`).
    #[default]
    Cef,
    /// One JSON object per message.
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyslogHeader {
    /// `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID - MSG`.
    #[default]
    Rfc5424,
    /// BSD syslog: `<PRI>Mmm dd hh:mm:ss HOSTNAME TAG: MSG` (legacy
    /// collectors).
    Rfc3164,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyslogFraming {
    /// One message per line (`\n`); line breaks inside a message are
    /// escaped.
    Newline,
    /// `<length> <message>` (RFC 6587 / RFC 5425).
    OctetCounting,
}

/// Syslog facility (RFC 5424 numerical codes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyslogFacility {
    User,
    Daemon,
    Auth,
    Authpriv,
    /// Log audit (13).
    Audit,
    /// Log alert (14).
    Alert,
    #[default]
    Local0,
    Local1,
    Local2,
    Local3,
    Local4,
    Local5,
    Local6,
    Local7,
}

impl SyslogFacility {
    /// The facility code (PRI = code * 8 + severity).
    pub fn code(self) -> u8 {
        match self {
            SyslogFacility::User => 1,
            SyslogFacility::Daemon => 3,
            SyslogFacility::Auth => 4,
            SyslogFacility::Authpriv => 10,
            SyslogFacility::Audit => 13,
            SyslogFacility::Alert => 14,
            SyslogFacility::Local0 => 16,
            SyslogFacility::Local1 => 17,
            SyslogFacility::Local2 => 18,
            SyslogFacility::Local3 => 19,
            SyslogFacility::Local4 => 20,
            SyslogFacility::Local5 => 21,
            SyslogFacility::Local6 => 22,
            SyslogFacility::Local7 => 23,
        }
    }
}

/// Event type of admin audit messages, for `types` patterns.
pub const SIEM_ADMIN_AUDIT_TYPE: &str = "admin.audit";

/// Event type of access record messages (`siem.access_log`), for `types`
/// patterns.
pub const SIEM_ACCESS_LOG_TYPE: &str = "request.log";

/// UDP datagrams are never longer than this (no IP fragmentation).
pub const SIEM_MAX_UDP_BYTES: usize = 1400;

fn d_queue_size() -> usize {
    10_000
}
fn d_app_name() -> String {
    "shield".into()
}
fn d_true() -> bool {
    true
}
fn d_max_message_bytes() -> usize {
    8192
}

/// Configuration errors of the `siem` section.
pub(crate) fn validate(cfg: &SiemConfig, errors: &mut Vec<String>) {
    if cfg.queue_size == 0 {
        errors.push("siem.queue_size must be > 0".into());
    }
    if !printable_token(&cfg.app_name, 48) {
        errors
            .push("siem.app_name must be 1..=48 printable ASCII characters without spaces".into());
    }
    if let Some(h) = &cfg.hostname {
        if !printable_token(h, 255) {
            errors.push(
                "siem.hostname must be 1..=255 printable ASCII characters without spaces".into(),
            );
        }
    }
    let mut labels: Vec<&str> = Vec::new();
    for (i, t) in cfg.targets.iter().enumerate() {
        let at = format!("siem.targets[{i}]");
        if split_host_port(&t.address).is_none() {
            errors.push(format!(
                "{at}.address must be host:port (an IPv6 literal as [addr]:port), got {:?}",
                t.address
            ));
        }
        if let Some(n) = &t.name {
            if n.is_empty() || n.chars().count() > 64 || n.chars().any(char::is_control) {
                errors.push(format!(
                    "{at}.name must be 1..=64 characters without control characters"
                ));
            }
        }
        if labels.contains(&t.label()) {
            errors.push(format!(
                "{at}: duplicate target {:?} (give each target its own name)",
                t.label()
            ));
        }
        labels.push(t.label());
        if !(480..=65_536).contains(&t.max_message_bytes) {
            errors.push(format!("{at}.max_message_bytes must be 480..=65536"));
        }
        match (&t.tls, t.transport) {
            (Some(_), SiemTransport::Udp | SiemTransport::Tcp) => errors.push(format!(
                "{at}.tls is only used with transport: tls (remove it or set transport: tls)"
            )),
            (Some(tls), SiemTransport::Tls) => {
                if tls.client_cert.is_some() != tls.client_key.is_some() {
                    errors.push(format!(
                        "{at}.tls: client_cert and client_key must be set together"
                    ));
                }
                if tls.server_name.as_deref().is_some_and(str::is_empty) {
                    errors.push(format!("{at}.tls.server_name must not be empty"));
                }
            }
            (None, _) => {}
        }
        for p in &t.types {
            if p.is_empty() || p.chars().any(|c| c.is_control() || c.is_whitespace()) {
                errors.push(format!(
                    "{at}.types: {p:?} is not an event type pattern (e.g. \"inbound.*\")"
                ));
            }
        }
    }
}

/// Non-fatal remarks about the `siem` section.
pub(crate) fn warnings(cfg: &SiemConfig, out: &mut Vec<String>) {
    for (i, t) in cfg.targets.iter().enumerate() {
        if t.transport == SiemTransport::Udp {
            out.push(format!(
                "siem.targets[{i}] ({}) uses UDP: messages are not encrypted, can be lost \
                 without notice and are cut at {SIEM_MAX_UDP_BYTES} bytes; prefer transport: tls \
                 (or tcp on a trusted network)",
                t.label()
            ));
        }
    }
}

/// `host:port` -> `(host, port)`; brackets of an IPv6 literal are removed.
pub fn split_host_port(address: &str) -> Option<(&str, u16)> {
    let (host, port) = address.rsplit_once(':')?;
    let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
    let host = match host.strip_prefix('[') {
        Some(rest) => rest.strip_suffix(']')?,
        None if host.contains(':') => return None,
        None => host,
    };
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/')
    {
        return None;
    }
    Some((host, port))
}

/// 1..=`max` printable ASCII characters (0x21..=0x7e).
fn printable_token(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(yaml: &str) -> SiemConfig {
        serde_yaml::from_str(yaml).expect("siem yaml")
    }

    fn errors(cfg: &SiemConfig) -> Vec<String> {
        let mut e = Vec::new();
        validate(cfg, &mut e);
        e
    }

    #[test]
    fn defaults() {
        let c = SiemConfig::default();
        assert!(!c.enabled());
        assert_eq!(c.queue_size, 10_000);
        assert_eq!(c.app_name, "shield");
        assert!(c.admin_audit);
        assert!(!c.access_log);
        assert!(errors(&c).is_empty());
        assert_eq!(parse("{}"), c);
    }

    #[test]
    fn target_defaults_and_framing() {
        let c = parse("targets: [ { address: 'siem.corp.local:514' } ]");
        let t = &c.targets[0];
        assert_eq!(t.transport, SiemTransport::Tcp);
        assert_eq!(t.format, SiemFormat::Cef);
        assert_eq!(t.header, SyslogHeader::Rfc5424);
        assert_eq!(t.facility, SyslogFacility::Local0);
        assert_eq!(t.effective_framing(), SyslogFraming::Newline);
        assert_eq!(t.label(), "siem.corp.local:514");
        assert_eq!(t.max_message_bytes, 8192);
        assert!(errors(&c).is_empty());
        let c = parse("targets: [ { address: 'siem:6514', transport: tls } ]");
        assert_eq!(
            c.targets[0].effective_framing(),
            SyslogFraming::OctetCounting
        );
        let c = parse("targets: [ { address: 'siem:6514', transport: tls, framing: newline } ]");
        assert_eq!(c.targets[0].effective_framing(), SyslogFraming::Newline);
    }

    #[test]
    fn host_port() {
        assert_eq!(split_host_port("siem.corp:514"), Some(("siem.corp", 514)));
        assert_eq!(split_host_port("10.0.0.7:6514"), Some(("10.0.0.7", 6514)));
        assert_eq!(split_host_port("[::1]:6514"), Some(("::1", 6514)));
        for bad in [
            "siem.corp",
            "siem.corp:0",
            "siem.corp:x",
            "::1:514",
            ":514",
            "a b:514",
            "[::1:514",
        ] {
            assert_eq!(split_host_port(bad), None, "{bad}");
        }
    }

    #[test]
    fn invalid_sections_are_reported() {
        let c = parse(
            "queue_size: 0\napp_name: 'my app'\ntargets:\n  - { address: 'nohost' }\n  - { address: 'a:1', tls: { ca: /x } }\n  - { address: 'a:1' }\n  - { address: 'b:1', transport: tls, tls: { client_cert: /c } }\n  - { address: 'c:1', max_message_bytes: 10 }\n",
        );
        let e = errors(&c).join("\n");
        for want in [
            "siem.queue_size",
            "siem.app_name",
            "siem.targets[0].address",
            "siem.targets[1].tls is only used",
            "duplicate target",
            "client_cert and client_key",
            "max_message_bytes",
        ] {
            assert!(e.contains(want), "missing {want:?} in:\n{e}");
        }
    }

    #[test]
    fn facility_codes() {
        assert_eq!(SyslogFacility::Local0.code(), 16);
        assert_eq!(SyslogFacility::Local7.code(), 23);
        assert_eq!(SyslogFacility::Authpriv.code(), 10);
        assert_eq!(SyslogFacility::Audit.code(), 13);
    }

    #[test]
    fn udp_warns() {
        let c = parse("targets: [ { address: 'siem:514', transport: udp } ]");
        let mut w = Vec::new();
        warnings(&c, &mut w);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("UDP"));
    }
}
