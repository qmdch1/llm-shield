//! Per-connection logic: authorize the destination, then tunnel (CONNECT) or
//! forward one plain-HTTP request.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use shield_config::{
    normalize_host, AllowEntry, DnsGuardConfig, EgressBinding, EgressConfig, EgressDefault, Host,
    HostMatch,
};
use shield_core::{ActiveRequest, HaltHit, HaltSubject, Registry};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;

use crate::budget::{Budgets, Exhausted, Lease};
use crate::events::{candidates_text, deny_event, Aggregator, Reason};
use crate::http::{read_head, respond, split_absolute_http, split_authority, Head};
use crate::ipcheck::is_internal_ip;
use crate::resolver::Resolver;
use crate::sni::{inspect_client_hello, ClientHello, MAX_HELLO_BYTES};
use crate::splice::{pump, splice, Counters, Dir, End, Limits};

/// How often an open connection re-checks its request context.
const CONTEXT_POLL: Duration = Duration::from_millis(500);

/// Request headers never copied from the client's head (hop-by-hop and
/// Shield-internal). `Host` and `Content-Length` are written by the proxy
/// itself: the forwarded body is framed by the length the proxy read, and a
/// `Connection` list cannot remove that framing.
const DROP_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
    "transfer-encoding",
    "x-shield-request-id",
    "x-shield-egress-token",
];

pub(crate) struct Inner {
    pub cfg: EgressConfig,
    pub allow: Vec<AllowEntry>,
    pub registry: Registry,
    pub resolver: Arc<dyn Resolver>,
    pub events: Aggregator,
    pub budgets: Budgets,
    /// Bumped after every change of the kill switch (an observer of
    /// `registry.halts`); open connections wait on it.
    pub halt_wake: Arc<tokio::sync::watch::Sender<u64>>,
}

/// The request a connection is attributed to (D78, EGR-1).
struct Context {
    bound: Option<ActiveRequest>,
    /// The connection presented the egress token of `bound`: it is that
    /// request's for sure (else it was attributed by `any_active`, or to
    /// nothing).
    named: bool,
    /// Every in-flight request that could have authorized the connection.
    candidates: Vec<Uuid>,
    lease: Option<Lease>,
}

struct Authorized {
    host: Host,
    ips: Vec<IpAddr>,
    bound: Option<ActiveRequest>,
    named: bool,
    candidates: Vec<Uuid>,
    lease: Option<Lease>,
}

struct Denial {
    target: String,
    reason: Reason,
    detail: String,
    bound: Option<ActiveRequest>,
    candidates: Vec<Uuid>,
}

enum AuthError {
    Deny(Box<Denial>),
    /// Not a policy violation (e.g. DNS failure): plain status, no event.
    Status(u16),
}

/// Printable, bounded rendering of client-supplied text for logs/events.
pub(crate) fn sanitize(s: &str) -> String {
    s.chars()
        .take(200)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

/// D80 heuristic: does a label (below a wildcard entry) look like encoded data?
pub(crate) fn looks_encoded(label: &str, g: &DnsGuardConfig) -> bool {
    if !g.entropy_check || label.len() < g.entropy_min_len {
        return false;
    }
    let b = label.as_bytes();
    let hex_run = b.len() >= 16
        && b.iter().all(u8::is_ascii_hexdigit)
        && b.iter().any(u8::is_ascii_digit)
        && b.iter().any(u8::is_ascii_alphabetic);
    let transitions = if label.starts_with("xn--") {
        0 // punycode legitimately mixes letters and digits
    } else {
        b.windows(2)
            .filter(|w| {
                w[0].is_ascii_alphanumeric()
                    && w[1].is_ascii_alphanumeric()
                    && w[0].is_ascii_digit() != w[1].is_ascii_digit()
            })
            .count()
    };
    hex_run || transitions >= 4 || (b.len() >= 20 && shannon(b) >= g.max_entropy)
}

fn shannon(b: &[u8]) -> f64 {
    let mut counts = [0u32; 256];
    for &c in b {
        counts[c as usize] += 1;
    }
    let n = b.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / n;
            -p * p.log2()
        })
        .sum()
}

fn parse_content_length(values: &[&[u8]]) -> Result<u64, ()> {
    let mut len: Option<u64> = None;
    for v in values {
        let s = std::str::from_utf8(v).map_err(|_| ())?;
        for tok in s.split(',') {
            let tok = tok.trim();
            if tok.is_empty() || !tok.bytes().all(|b| b.is_ascii_digit()) {
                return Err(());
            }
            let n: u64 = tok.parse().map_err(|_| ())?;
            if len.is_some_and(|l| l != n) {
                return Err(());
            }
            len = Some(n);
        }
    }
    Ok(len.unwrap_or(0))
}

impl Inner {
    fn limits(&self) -> Limits {
        Limits {
            upload: self.cfg.max_upload_bytes,
            total: self.cfg.max_total_bytes,
            idle: self.cfg.idle_timeout.0,
        }
    }

    /// Publishes a denial (aggregated) and logs it.
    pub async fn report(
        &self,
        peer: IpAddr,
        target: &str,
        reason: Reason,
        detail: &str,
        bound: Option<&ActiveRequest>,
        candidates: &[Uuid],
    ) {
        tracing::warn!(
            target: "shield::egress",
            %peer,
            dest = target,
            reason = reason.code(),
            detail,
            request_id = ?bound.map(|b| b.request_id),
            candidates = %candidates_text(candidates),
            "egress denied"
        );
        let ev = deny_event(peer, target, reason, detail, bound, candidates);
        for e in self.events.record(target.to_string(), reason, ev) {
            self.registry.publish(&e).await;
        }
    }

    pub async fn flush_events(&self) {
        for e in self.events.flush() {
            self.registry.publish(&e).await;
        }
    }

    /// D78 + EGR-1: attribute the connection to exactly one in-flight
    /// request and take one of its tunnel slots. A valid egress token picks
    /// that request; otherwise (`any_active`) the candidate with the most
    /// remaining budget is chosen. Every candidate id is kept for events.
    fn context(&self, head: &Head) -> Result<Context, (Reason, Vec<Uuid>)> {
        let table = &self.registry.active_requests;
        let tokens = head.egress_tokens();
        let named = tokens.iter().find_map(|t| table.find_by_egress_token(t));
        let snapshot = table.snapshot();
        let all: Vec<Uuid> = snapshot.iter().map(|r| r.request_id).collect();
        let pool: Vec<ActiveRequest> = match (&named, self.cfg.binding) {
            (Some(r), _) => vec![r.clone()],
            (None, EgressBinding::AnyActive) => snapshot,
            (None, EgressBinding::Token) => Vec::new(),
        };
        if !self.cfg.require_request_context {
            // No context required: only a named request is charged.
            if named.is_none() {
                return Ok(Context {
                    bound: None,
                    named: false,
                    candidates: all,
                    lease: None,
                });
            }
        } else if all.is_empty() {
            return Err((Reason::Unsolicited, all));
        } else if pool.is_empty() {
            let reason = if tokens.is_empty() {
                Reason::MissingToken
            } else {
                Reason::UnknownToken
            };
            return Err((reason, all));
        }
        let candidates = if named.is_some() {
            pool.iter().map(|r| r.request_id).collect()
        } else {
            all
        };
        match self.budgets.acquire(table, &pool) {
            Ok((bound, lease)) => Ok(Context {
                bound: Some(bound),
                named: named.is_some(),
                candidates,
                lease: Some(lease),
            }),
            Err(Exhausted::Tunnels) => Err((Reason::RequestTunnelCap, candidates)),
            Err(Exhausted::Upload) => Err((Reason::RequestUploadCap, candidates)),
            Err(Exhausted::Gone) if self.cfg.binding == EgressBinding::Token => {
                Err((Reason::UnknownToken, candidates))
            }
            Err(Exhausted::Gone) => Err((Reason::Unsolicited, candidates)),
        }
    }

    async fn authorize(
        &self,
        head: &Head,
        raw_host: &str,
        port: u16,
    ) -> Result<Authorized, AuthError> {
        let raw_target = format!("{}:{port}", sanitize(raw_host));
        let Context {
            bound,
            named,
            candidates,
            lease,
        } = self.context(head).map_err(|(reason, candidates)| {
            let detail = match reason {
                Reason::RequestTunnelCap => {
                    format!("limit {} per request", self.cfg.max_tunnels_per_request)
                }
                Reason::RequestUploadCap => format!(
                    "limit {} bytes per request",
                    self.cfg.max_upload_bytes_per_request
                ),
                _ => String::new(),
            };
            AuthError::Deny(Box::new(Denial {
                target: raw_target.clone(),
                reason,
                detail,
                bound: None,
                candidates,
            }))
        })?;
        // Kill switch: agent traffic of a halted service or principal
        // gets no new connection (the lease taken above is given back when
        // the denial is dropped).
        if let Some(hit) = self.halt_hit(bound.as_ref(), named) {
            self.registry.halts.refused(&hit);
            return Err(AuthError::Deny(Box::new(Denial {
                target: raw_target,
                reason: Reason::Halted,
                detail: format!("{} halted ({})", hit.target, hit.scope),
                bound,
                candidates,
            })));
        }
        let host = match normalize_host(raw_host) {
            Ok(h) => h,
            Err(e) => {
                return Err(AuthError::Deny(Box::new(Denial {
                    target: raw_target,
                    reason: Reason::InvalidHost,
                    detail: e,
                    bound,
                    candidates,
                })))
            }
        };
        let target = format!("{host}:{port}");
        let deny = |reason, detail: String, bound: Option<ActiveRequest>| {
            AuthError::Deny(Box::new(Denial {
                target: target.clone(),
                reason,
                detail,
                bound,
                candidates: candidates.clone(),
            }))
        };
        let guard = &self.cfg.dns_guard;
        if let Host::Name(n) = &host {
            if let Some(l) = n.split('.').find(|l| l.len() > guard.max_label_len) {
                return Err(deny(
                    Reason::LabelTooLong,
                    format!("label of {} chars", l.len()),
                    bound,
                ));
            }
        }

        let mut exact = false;
        let mut wildcard: Option<String> = None;
        for e in self
            .allow
            .iter()
            .filter(|e| e.port_matches(port, &self.cfg.default_ports))
        {
            match e.match_host(&host) {
                HostMatch::Exact => {
                    exact = true;
                    break;
                }
                HostMatch::Wildcard { prefix } => {
                    wildcard.get_or_insert(prefix);
                }
                HostMatch::None => {}
            }
        }
        if !exact {
            match &wildcard {
                Some(prefix) => {
                    if let Some(l) = prefix.split('.').find(|l| looks_encoded(l, guard)) {
                        return Err(deny(Reason::EncodedLabel, format!("label {l:?}"), bound));
                    }
                }
                None if self.cfg.default == EgressDefault::Deny => {
                    return Err(deny(Reason::NotAllowlisted, String::new(), bound));
                }
                None => {}
            }
        }

        let mut ips = match &host {
            Host::Ip(ip) => vec![*ip],
            Host::Name(n) => {
                match tokio::time::timeout(self.cfg.connect_timeout.0, self.resolver.resolve(n))
                    .await
                {
                    Ok(Ok(v)) if !v.is_empty() => v,
                    Ok(_) => {
                        tracing::warn!(target: "shield::egress", dest = %target, "egress DNS resolution failed");
                        return Err(AuthError::Status(502));
                    }
                    Err(_) => {
                        tracing::warn!(target: "shield::egress", dest = %target, "egress DNS resolution timed out");
                        return Err(AuthError::Status(504));
                    }
                }
            }
        };
        ips.dedup();
        if let Some(bad) = ips.iter().find(|ip| {
            is_internal_ip(**ip) && !self.cfg.allow_private.iter().any(|n| n.contains(*ip))
        }) {
            return Err(deny(
                Reason::PrivateAddress,
                format!("resolves to {bad}"),
                bound,
            ));
        }
        Ok(Authorized {
            host,
            ips,
            bound,
            named,
            candidates,
            lease,
        })
    }

    async fn refuse(&self, client: &mut TcpStream, peer: IpAddr, e: AuthError) {
        match e {
            AuthError::Deny(d) => {
                let Denial {
                    target,
                    reason,
                    detail,
                    bound,
                    candidates,
                } = *d;
                self.report(peer, &target, reason, &detail, bound.as_ref(), &candidates)
                    .await;
                let extra = if reason == Reason::MissingToken {
                    "Proxy-Authenticate: Bearer realm=\"shield-egress\"\r\n"
                } else {
                    ""
                };
                respond(client, reason.status(), extra).await;
            }
            AuthError::Status(st) => respond(client, st, "").await,
        }
    }

    /// The halt that covers a connection attributed to `bound` (every
    /// connection is agent traffic); without a request, only a global one.
    /// A connection that did not present its request's egress token
    /// (`named` false) is also stopped by
    /// [`shield_core::HaltSwitch::egress_without_token`]
    /// (`halt.egress_without_token: refuse`).
    fn halt_hit(&self, bound: Option<&ActiveRequest>, named: bool) -> Option<HaltHit> {
        let who = bound.map_or_else(HaltSubject::default, |r| HaltSubject {
            ip: Some(r.client_ip),
            key_id: r.key_id.as_deref().filter(|k| !k.is_empty()),
            user_id: r.user_id.as_deref().filter(|u| !u.is_empty()),
        });
        let halts = &self.registry.halts;
        let hit = halts.check(&who, true);
        if hit.is_some() || named {
            return hit;
        }
        halts.egress_without_token()
    }

    /// Resolves once a halt covers the connection: at once when one does
    /// already, else at the change of the kill switch that brings one.
    async fn halted(&self, auth: &Authorized) -> HaltHit {
        let mut wake = self.halt_wake.subscribe();
        loop {
            if let Some(hit) = self.halt_hit(auth.bound.as_ref(), auth.named) {
                self.registry.halts.refused(&hit);
                return hit;
            }
            if wake.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
    }

    /// Resolves once the request the connection is attributed to has ended
    /// (D78: egress only while that request is in flight), with either
    /// binding. Another request still being open does not keep it alive.
    async fn context_lost(&self, auth: &Authorized) {
        if !self.cfg.require_request_context {
            return std::future::pending().await;
        }
        let table = &self.registry.active_requests;
        let named = auth.bound.as_ref().map(|b| b.request_id);
        let mut tick = tokio::time::interval(CONTEXT_POLL);
        loop {
            tick.tick().await;
            let lost = match named {
                Some(id) => !table.contains(&id),
                None => table.is_empty(),
            };
            if lost {
                return;
            }
        }
    }

    /// Connects to the first reachable vetted address (no second lookup).
    async fn dial(&self, ips: &[IpAddr], port: u16) -> Option<(TcpStream, IpAddr)> {
        for ip in ips {
            let addr = SocketAddr::new(*ip, port);
            if let Ok(Ok(s)) =
                tokio::time::timeout(self.cfg.connect_timeout.0, TcpStream::connect(addr)).await
            {
                let _ = s.set_nodelay(true);
                return Some((s, *ip));
            }
        }
        None
    }

    pub async fn handle(self: Arc<Self>, mut client: TcpStream, peer: SocketAddr) {
        let _ = client.set_nodelay(true);
        let head = match read_head(
            &mut client,
            self.cfg.max_header_bytes,
            self.cfg.header_timeout.0,
        )
        .await
        {
            Ok(h) => h,
            Err(e) => {
                tracing::debug!(target: "shield::egress", %peer, error = ?e, "bad proxy request head");
                if let Some(st) = e.status() {
                    respond(&mut client, st, "").await;
                }
                return;
            }
        };
        if head.method == "CONNECT" {
            self.connect(client, peer.ip(), head).await;
        } else {
            self.forward(client, peer.ip(), head).await;
        }
    }

    pub async fn reject_busy(&self, mut client: TcpStream, peer: SocketAddr) {
        self.report(
            peer.ip(),
            "*",
            Reason::TooManyConnections,
            &format!("limit {}", self.cfg.max_tunnels),
            None,
            &[],
        )
        .await;
        respond(&mut client, Reason::TooManyConnections.status(), "").await;
    }

    async fn end_event(
        &self,
        peer: IpAddr,
        target: &str,
        end: &End,
        c: &Counters,
        auth: &Authorized,
    ) {
        let reason = match end {
            End::UploadCap => Reason::UploadCap,
            End::TotalCap => Reason::TotalCap,
            End::RequestUploadCap => Reason::RequestUploadCap,
            End::Halted => Reason::Halted,
            _ => return,
        };
        let mut detail = format!("closed after {} bytes up / {} bytes down", c.up(), c.down());
        if let Some(total) = c.request_up() {
            detail.push_str(&format!(", {total} bytes up for the request"));
        }
        self.report(
            peer,
            target,
            reason,
            &detail,
            auth.bound.as_ref(),
            &auth.candidates,
        )
        .await;
    }

    fn log_close(
        &self,
        peer: IpAddr,
        target: &str,
        ip: IpAddr,
        c: &Counters,
        end: &End,
        auth: &Authorized,
    ) {
        tracing::info!(
            target: "shield::egress",
            %peer,
            dest = target,
            %ip,
            bytes_up = c.up(),
            bytes_down = c.down(),
            duration_ms = c.elapsed().as_millis() as u64,
            end = %end.describe(),
            request_id = ?auth.bound.as_ref().map(|b| b.request_id),
            candidates = %candidates_text(&auth.candidates),
            "egress connection closed"
        );
    }

    async fn connect(&self, mut client: TcpStream, peer: IpAddr, head: Head) {
        let Ok((raw_host, port)) = split_authority(&head.target, None) else {
            respond(&mut client, 400, "").await;
            return;
        };
        let raw_host = raw_host.to_string();
        let mut auth = match self.authorize(&head, &raw_host, port).await {
            Ok(a) => a,
            Err(e) => return self.refuse(&mut client, peer, e).await,
        };
        let counters = Counters::new(auth.lease.take());
        let target = format!("{}:{port}", auth.host);
        if client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }

        // Until the first bytes are on their way, the tunnel exists only if
        // its request is still in flight (D78): the ClientHello check, the
        // connection and the first write race against the request's end,
        // so nothing of the client leaves after it.
        let limits = self.limits();
        let mut first = head.rest;
        let opened = async {
            match self.check_hello(&mut client, &mut first, &auth.host).await {
                Ok(()) => {}
                Err(Some((reason, detail))) => {
                    self.report(
                        peer,
                        &target,
                        reason,
                        &detail,
                        auth.bound.as_ref(),
                        &auth.candidates,
                    )
                    .await;
                    return None; // dropping the socket closes the tunnel
                }
                Err(None) => {
                    tracing::debug!(target: "shield::egress", %peer, dest = %target, "tunnel closed before ClientHello");
                    return None;
                }
            }
            let Some((mut upstream, ip)) = self.dial(&auth.ips, port).await else {
                tracing::warn!(target: "shield::egress", %peer, dest = %target, "egress connect failed");
                return None;
            };
            if let Err(end) = counters.account(Dir::Up, first.len() as u64, &limits) {
                self.end_event(peer, &target, &end, &counters, &auth).await;
                return None;
            }
            if upstream.write_all(&first).await.is_err() {
                return None;
            }
            Some((upstream, ip))
        };
        let (upstream, ip) = tokio::select! {
            opened = opened => match opened {
                Some(v) => v,
                None => return,
            },
            hit = self.halted(&auth) => {
                tracing::info!(
                    target: "shield::egress",
                    %peer,
                    dest = %target,
                    halt = %hit.target,
                    request_id = ?auth.bound.as_ref().map(|b| b.request_id),
                    "egress tunnel not opened: halted"
                );
                return;
            }
            _ = self.context_lost(&auth) => {
                tracing::info!(
                    target: "shield::egress",
                    %peer,
                    dest = %target,
                    request_id = ?auth.bound.as_ref().map(|b| b.request_id),
                    "egress tunnel not opened: its request ended first"
                );
                return;
            }
        };
        let end = tokio::select! {
            e = splice(client, upstream, &counters, &limits) => e,
            _ = self.halted(&auth) => End::Halted,
            _ = self.context_lost(&auth) => End::ContextEnded,
        };
        self.end_event(peer, &target, &end, &counters, &auth).await;
        self.log_close(peer, &target, ip, &counters, &end, &auth);
    }

    /// D79: the tunnel must start with a ClientHello whose SNI (if any)
    /// names the CONNECT host. `Err(None)` = client went away / timed out.
    async fn check_hello(
        &self,
        client: &mut TcpStream,
        buf: &mut Vec<u8>,
        host: &Host,
    ) -> Result<(), Option<(Reason, String)>> {
        let plain_ok = self.cfg.allow_non_tls_connect;
        let wait = if plain_ok {
            self.cfg.header_timeout.0.min(Duration::from_secs(1))
        } else {
            self.cfg.header_timeout.0
        };
        let deadline = tokio::time::Instant::now() + wait;
        let mut chunk = vec![0u8; 4096];
        loop {
            match inspect_client_hello(buf) {
                ClientHello::Incomplete => {}
                ClientHello::NotTls if plain_ok => return Ok(()),
                ClientHello::NotTls => return Err(Some((Reason::NonTls, String::new()))),
                ClientHello::Malformed => {
                    return Err(Some((Reason::MalformedHello, String::new())))
                }
                ClientHello::Tls { sni: None } => return Ok(()),
                ClientHello::Tls { sni: Some(s) } => {
                    return match normalize_host(&s) {
                        Ok(h) if &h == host => Ok(()),
                        Ok(h) => Err(Some((Reason::SniMismatch, format!("sni {h}")))),
                        Err(_) => Err(Some((
                            Reason::SniMismatch,
                            format!("invalid sni {:?}", sanitize(&s)),
                        ))),
                    };
                }
            }
            if buf.len() > MAX_HELLO_BYTES {
                return Err(Some((Reason::MalformedHello, "oversized".into())));
            }
            match tokio::time::timeout_at(deadline, client.read(&mut chunk)).await {
                Ok(Ok(0)) | Ok(Err(_)) => return Err(None),
                Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                // Server-speaks-first protocols when plain tunnels are allowed.
                Err(_) if plain_ok && buf.is_empty() => return Ok(()),
                Err(_) => return Err(None),
            }
        }
    }

    async fn forward(&self, mut client: TcpStream, peer: IpAddr, head: Head) {
        let Ok((authority, path)) = split_absolute_http(&head.target) else {
            respond(&mut client, 400, "").await;
            return;
        };
        let Ok((raw_host, port)) = split_authority(authority, Some(80)) else {
            respond(&mut client, 400, "").await;
            return;
        };
        let raw_host = raw_host.to_string();
        let mut auth = match self.authorize(&head, &raw_host, port).await {
            Ok(a) => a,
            Err(e) => return self.refuse(&mut client, peer, e).await,
        };
        let counters = Counters::new(auth.lease.take());
        let target = format!("{}:{port}", auth.host);

        // Host header must agree with the request target (no vhost fronting).
        let hosts = head.header_values("host");
        if hosts.len() > 1 {
            respond(&mut client, 400, "").await;
            return;
        }
        if let Some(h) = hosts.first() {
            let text = String::from_utf8_lossy(h);
            let matches = split_authority(text.trim(), Some(80))
                .ok()
                .and_then(|(hh, hp)| normalize_host(hh).ok().map(|n| (n, hp)))
                .is_some_and(|(n, hp)| n == auth.host && hp == port);
            if !matches {
                let detail = format!("host header {:?}", sanitize(&text));
                self.report(
                    peer,
                    &target,
                    Reason::HostMismatch,
                    &detail,
                    auth.bound.as_ref(),
                    &auth.candidates,
                )
                .await;
                respond(&mut client, Reason::HostMismatch.status(), "").await;
                return;
            }
        }

        // Body framing: Content-Length only (one request per connection).
        if !head.header_values("transfer-encoding").is_empty() {
            let st = if !head.header_values("content-length").is_empty() {
                400
            } else {
                411
            };
            respond(&mut client, st, "").await;
            return;
        }
        let cls = head.header_values("content-length");
        let Ok(body_len) = parse_content_length(&cls) else {
            respond(&mut client, 400, "").await;
            return;
        };
        let listed: Vec<String> = head
            .header_values("connection")
            .into_iter()
            .flat_map(|v| {
                String::from_utf8_lossy(v)
                    .split(',')
                    .map(|t| t.trim().to_ascii_lowercase())
                    .collect::<Vec<_>>()
            })
            .collect();
        let host_value = if port == 80 {
            auth.host.to_string()
        } else {
            format!("{}:{port}", auth.host)
        };
        let mut out =
            format!("{} {path} HTTP/1.1\r\nHost: {host_value}\r\n", head.method).into_bytes();
        for (name, value) in &head.headers {
            let lname = name.to_ascii_lowercase();
            if DROP_HEADERS.contains(&lname.as_str()) || listed.contains(&lname) {
                continue;
            }
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
        // The body is forwarded with exactly the length read here (one
        // value, also for a repeated or listed `Content-Length`), so the
        // upstream frames it as the proxy did and never reads part of it
        // as a request of its own.
        if !cls.is_empty() {
            out.extend_from_slice(format!("Content-Length: {body_len}\r\n").as_bytes());
        }
        out.extend_from_slice(b"Connection: close\r\n\r\n");

        // The forwarded head carries client data too: charge head + declared
        // body up front (per connection and against the request budget).
        let limits = self.limits();
        let charged = body_len.saturating_add(out.len() as u64);
        if let Err(end) = counters.account(Dir::Up, charged, &limits) {
            let reason = match end {
                End::UploadCap => Reason::UploadCap,
                End::RequestUploadCap => Reason::RequestUploadCap,
                _ => Reason::TotalCap,
            };
            let detail = format!("content-length {body_len}, head {} bytes", out.len());
            self.report(
                peer,
                &target,
                reason,
                &detail,
                auth.bound.as_ref(),
                &auth.candidates,
            )
            .await;
            respond(&mut client, reason.status(), "").await;
            return;
        }

        // From the connection to the last byte of the body, the request
        // goes out only while the request it is attributed to is in flight
        // (D78: like a tunnel, it is cut when that request ends, also in
        // the middle of the body).
        let sent = async {
            let Some((mut upstream, ip)) = self.dial(&auth.ips, port).await else {
                tracing::warn!(target: "shield::egress", %peer, dest = %target, "egress connect failed");
                respond(&mut client, 502, "").await;
                return None;
            };
            let early = head.rest.len().min(body_len as usize);
            if upstream.write_all(&out).await.is_err()
                || upstream.write_all(&head.rest[..early]).await.is_err()
            {
                respond(&mut client, 502, "").await;
                return None;
            }
            let mut remaining = body_len - early as u64;
            let mut buf = vec![0u8; 16 * 1024];
            while remaining > 0 {
                let want = buf.len().min(remaining as usize);
                match tokio::time::timeout(limits.idle, client.read(&mut buf[..want])).await {
                    Ok(Ok(n)) if n > 0 => {
                        if upstream.write_all(&buf[..n]).await.is_err() {
                            return None;
                        }
                        remaining -= n as u64;
                    }
                    _ => return None, // client went away or stalled mid-body
                }
            }
            Some((upstream, ip))
        };
        let (mut upstream, ip) = tokio::select! {
            sent = sent => match sent {
                Some(v) => v,
                None => return,
            },
            hit = self.halted(&auth) => {
                tracing::info!(
                    target: "shield::egress",
                    %peer,
                    dest = %target,
                    halt = %hit.target,
                    request_id = ?auth.bound.as_ref().map(|b| b.request_id),
                    "egress request cut before it was sent: halted"
                );
                return;
            }
            _ = self.context_lost(&auth) => {
                tracing::info!(
                    target: "shield::egress",
                    %peer,
                    dest = %target,
                    bytes_up = counters.up(),
                    request_id = ?auth.bound.as_ref().map(|b| b.request_id),
                    "egress request cut before it was sent: its request ended"
                );
                return;
            }
        };

        let end = tokio::select! {
            e = pump(&mut upstream, &mut client, Dir::Down, &counters, &limits) => e,
            _ = self.halted(&auth) => End::Halted,
            _ = self.context_lost(&auth) => End::ContextEnded,
        };
        self.end_event(peer, &target, &end, &counters, &auth).await;
        self.log_close(peer, &target, ip, &counters, &end, &auth);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_labels() {
        let g = DnsGuardConfig::default();
        for l in [
            "mfrggzdfmztwq2lknnwg23tpobyxe43u",
            "85304b84a606fd12048a79127c64840a",
            "de76bf060a9a1687",
            "tuv66swfbydk6idm",
            "cgfzc3dvcmq9ahvudgvymg",
        ] {
            assert!(looks_encoded(l, &g), "{l}");
        }
        for l in [
            "download-mirror-01",
            "eu-west-1-cache-node",
            "huggingface-models",
            "production-registry",
            "cdn",
            "xn--80ak6aa92e",
        ] {
            assert!(!looks_encoded(l, &g), "{l}");
        }
    }

    #[test]
    fn content_length() {
        assert_eq!(parse_content_length(&[]), Ok(0));
        assert_eq!(parse_content_length(&[b"5"]), Ok(5));
        assert_eq!(parse_content_length(&[b"5, 5", b"5"]), Ok(5));
        assert!(parse_content_length(&[b"5", b"6"]).is_err());
        assert!(parse_content_length(&[b"+5"]).is_err());
    }
}
