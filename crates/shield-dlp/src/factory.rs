//! Combines all DLP scanners into one [`ResponseInspectorFactory`].

use std::collections::HashMap;
use std::sync::Arc;

use shield_config::{DangerousCodeConfig, DlpAction, ResponseDlpConfig};
use shield_core::{
    InspectCtx, InspectOutcome, InspectorChain, Registry, ResponseInspector,
    ResponseInspectorFactory,
};

use crate::canary::{self, CanarySet};
use crate::exfil::{self, Allowlist};
use crate::pii::{self, Kind, PiiMask};
use crate::secrets::HighEntropy;
use crate::{code, ctrl, leak, sanitize, secrets, smuggle};

/// Settings that have no counterpart in `response_dlp` yet.
#[derive(Debug, Clone)]
pub struct DlpOptions {
    /// Unicode Tag characters in output.
    pub smuggle_tags: Option<DlpAction>,
    /// Zero-width / bidi / other invisible characters in output.
    pub smuggle_invisible: Option<DlpAction>,
    /// Raw terminal control / escape sequences (ESC, C0, C1) in output (D96).
    pub ctrl_raw: DlpAction,
    /// Textual escaped forms (`\u001b`, `\x1b[`, `\033[`, `\e[`); `None` = off.
    pub ctrl_text: Option<DlpAction>,
    /// Dangerous code fragments (shell, SQL, path traversal, template
    /// injection, CSV formulas), one action per category (D96, code part).
    pub code: DangerousCodeConfig,
    /// `<script>`, `on*=` handlers, `javascript:` URLs.
    pub sanitize: Option<DlpAction>,
    /// System prompt overlap.
    pub leak: Option<DlpAction>,
    /// Minimum overlap (chars) to count as a leak.
    pub leak_min_chars: usize,
    /// Number of unknown PII values in one response that counts as bulk exposure (0 = off).
    pub pii_bulk_threshold: usize,
    /// Opt-in keyword-free high-entropy secret rule (off by default). Only
    /// used when `response_dlp.secrets` is enabled; it reuses that action.
    pub secrets_high_entropy: Option<HighEntropy>,
    /// Redacted PII keeps its non-identifying part (`Partial`, default:
    /// `900101-1******`) or loses every digit (`Full`: `******-*******`).
    pub pii_mask: PiiMask,
}

impl Default for DlpOptions {
    fn default() -> Self {
        Self {
            smuggle_tags: Some(DlpAction::Block),
            smuggle_invisible: Some(DlpAction::Redact),
            ctrl_raw: DlpAction::Redact,
            ctrl_text: Some(DlpAction::Alert),
            code: DangerousCodeConfig::default(),
            sanitize: Some(DlpAction::Redact),
            leak: Some(DlpAction::Redact),
            leak_min_chars: 48,
            pii_bulk_threshold: 5,
            secrets_high_entropy: None,
            pii_mask: PiiMask::Partial,
        }
    }
}

impl DlpOptions {
    /// Defaults plus the options `response_dlp` exposes (`pii_mask`,
    /// `terminal_control`, `dangerous_code`, `secrets_high_entropy`).
    pub fn from_config(cfg: &ResponseDlpConfig) -> Self {
        Self {
            pii_mask: match cfg.pii_mask {
                shield_config::PiiMaskMode::Partial => PiiMask::Partial,
                shield_config::PiiMaskMode::Full => PiiMask::Full,
            },
            ctrl_raw: cfg.terminal_control.raw,
            ctrl_text: cfg.terminal_control.escaped_text,
            code: cfg.dangerous_code,
            secrets_high_entropy: cfg.secrets_high_entropy.as_ref().map(|h| HighEntropy {
                min_len: h.min_len,
                min_entropy: h.min_entropy,
                action: Some(h.action),
            }),
            ..Self::default()
        }
    }
}

/// Runs every enabled DLP detector over the response.
pub struct DlpFactory {
    factories: Vec<Box<dyn ResponseInspectorFactory>>,
}

impl DlpFactory {
    /// Builds the factory from the config ([`DlpOptions::from_config`]).
    pub fn new(cfg: &ResponseDlpConfig) -> anyhow::Result<Self> {
        Self::with_options(cfg, &DlpOptions::from_config(cfg))
    }

    pub fn with_options(cfg: &ResponseDlpConfig, opts: &DlpOptions) -> anyhow::Result<Self> {
        let mut factories: Vec<Box<dyn ResponseInspectorFactory>> = Vec::new();
        if !cfg.enabled {
            return Ok(Self { factories });
        }
        let hb = cfg.holdback_chars;

        // Order: strip invisible/active content first so later detectors see clean text.
        if let Some(f) = smuggle::factory(opts.smuggle_tags, opts.smuggle_invisible, hb) {
            factories.push(Box::new(f));
        }
        factories.push(Box::new(ctrl::factory(opts.ctrl_raw, opts.ctrl_text, hb)));
        if let Some(a) = opts.sanitize {
            factories.push(Box::new(sanitize::factory(a, hb)));
        }
        if let Some(f) = code::factory(opts.code, hb) {
            factories.push(Box::new(f));
        }
        if let Some(c) = &cfg.canary {
            let set = Arc::new(CanarySet::from_file(&c.tokens_file)?);
            if !set.is_empty() {
                factories.push(Box::new(canary::factory(set, c.action, hb)));
            }
        }
        if let Some(a) = opts.leak {
            factories.push(Box::new(leak::factory(opts.leak_min_chars, a, hb)));
        }
        if let Some(m) = &cfg.markdown_exfil {
            let allow = Arc::new(Allowlist::new(&m.url_allowlist));
            factories.push(Box::new(exfil::factory(allow, m.action, hb)));
        }
        if let Some(a) = cfg.secrets {
            factories.push(Box::new(secrets::factory_with(
                a,
                hb,
                opts.secrets_high_entropy,
            )));
        }
        let mut actions: HashMap<Kind, DlpAction> = HashMap::new();
        for (k, a) in &cfg.pii {
            let kind = Kind::from_key(k)
                .ok_or_else(|| anyhow::anyhow!("unknown response_dlp.pii kind: {k}"))?;
            actions.insert(kind, *a);
        }
        if let Some(f) = pii::factory_with(actions, hb, opts.pii_bulk_threshold, opts.pii_mask) {
            factories.push(Box::new(f));
        }
        Ok(Self { factories })
    }

    pub fn is_empty(&self) -> bool {
        self.factories.is_empty()
    }
}

impl ResponseInspectorFactory for DlpFactory {
    fn id(&self) -> &'static str {
        "dlp"
    }

    fn create(&self, ctx: &InspectCtx) -> Option<Box<dyn ResponseInspector>> {
        let inspectors: Vec<_> = self
            .factories
            .iter()
            .filter_map(|f| f.create(ctx))
            .collect();
        if inspectors.is_empty() {
            return None;
        }
        Some(Box::new(Chain {
            inner: InspectorChain::new(inspectors),
            pending: String::new(),
            pending_chars: 0,
        }))
    }
}

/// Streamed text is handed to the scanners in pieces of at least this many
/// chars. Every scanner re-scans its whole hold-back window on each feed,
/// so feeding token-sized (2..6 char) chunks one by one costs ~10x more
/// than necessary. Coalescing is equivalent to the upstream sending larger
/// chunks (results do not depend on chunking) and adds at most this many
/// chars to the hold-back delay (64+ chars).
pub const COALESCE_CHARS: usize = 32;

struct Chain {
    inner: InspectorChain,
    pending: String,
    pending_chars: usize,
}

impl ResponseInspector for Chain {
    fn feed(&mut self, chunk: &str) -> InspectOutcome {
        if self.inner.is_blocked() {
            return InspectOutcome::blocked(Vec::new());
        }
        self.pending.push_str(chunk);
        self.pending_chars += chunk.chars().count();
        if self.pending_chars < COALESCE_CHARS {
            return InspectOutcome::default();
        }
        self.pending_chars = 0;
        let text = std::mem::take(&mut self.pending);
        self.inner.feed(&text)
    }

    fn finish(&mut self) -> InspectOutcome {
        if self.pending.is_empty() {
            return self.inner.finish();
        }
        self.pending_chars = 0;
        let text = std::mem::take(&mut self.pending);
        let mut o = self.inner.feed(&text);
        if o.block {
            return o;
        }
        let f = self.inner.finish();
        o.emit_text.push_str(&f.emit_text);
        o.findings.extend(f.findings);
        o.block = f.block;
        if o.block {
            o.emit_text.clear();
        }
        o
    }
}

/// One-line integration: adds the DLP inspector to the registry.
pub fn register(registry: Registry, cfg: &ResponseDlpConfig) -> anyhow::Result<Registry> {
    let f = DlpFactory::new(cfg)?;
    if f.is_empty() {
        return Ok(registry);
    }
    Ok(registry.with_response_inspector(Arc::new(f)))
}
