//! Shared types and extension-point traits for LLM Shield.
//!
//! Every pluggable component (detectors, normalizer, policy engine, response
//! inspectors, event sinks, block list) is a trait object defined here and
//! collected in a [`Registry`]. `bin/shield` builds the registry and hands it
//! to `shield-proxy`; feature crates only depend on `shield-core`.
#![forbid(unsafe_code)]

pub mod access;
pub mod active;
pub mod audit;
pub mod blocklist;
pub mod browser;
pub mod budget;
pub mod datetime;
pub mod detector;
pub mod event;
pub mod halt;
pub mod inspect;
pub mod inspect_cache;
pub mod moderate;
pub mod normalize;
pub mod policy;
pub mod prompt;
pub mod registry;
pub mod sink;
pub mod types;

pub use access::{AccessRecord, AccessVerdict, RequestRecorder};
pub use active::{ActiveRequest, ActiveRequestGuard, ActiveRequestTable};
pub use audit::{AdminAuditOutcome, AdminAuditRecord, AdminAuditSink};
pub use blocklist::{BlockInfo, BlockList, NoopBlockList, Violation};
pub use detector::{Cost, Detector, DetectorError};
pub use event::{severity_for, EventKind, SecurityEvent};
pub use halt::{
    AutoHalt, HaltHit, HaltObserver, HaltScope, HaltSubject, HaltSwitch, HaltTarget, NoHalt,
};
pub use inspect::{InspectOutcome, InspectorChain, ResponseInspector, ResponseInspectorFactory};
pub use inspect_cache::{CacheKey, CachedInspection, InspectCache, InspectCacheStats};
pub use moderate::ResponseModerator;
pub use normalize::{IdentityNormalizer, NormalizedText, Normalizer};
pub use policy::{PolicyEngine, ThresholdPolicy, Thresholds};
pub use prompt::{PromptAction, PromptInspector, PromptMatch};
pub use registry::Registry;
pub use sink::{EventSink, MemorySink, TracingSink};
pub use types::{
    truncate_evidence, Action, Category, DeclaredTool, Finding, InspectCtx, Method, Principal,
    RequestTools, SessionTaint, Severity, Source, Stage, ToolChoiceSpec, MAX_EVIDENCE_CHARS,
    UNKNOWN_TOOL_RESULT,
};
