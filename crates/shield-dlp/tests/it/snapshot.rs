//! DLP snapshot: bench responses and edge cases through the full inspector
//! chain under several configurations and chunkings, written verbatim to
//! `$SHIELD_DLP_DUMP` (released text, findings with spans, block flag and
//! the number of chars released by every `feed`).
//!
//! Used to prove that performance work does not change DLP results: dump
//! before and after a change and diff the files.
//!
//! ```text
//! SHIELD_DLP_DUMP=/tmp/before.txt cargo test -p shield-dlp --release \
//!     --test it -- --ignored snapshot
//! ```

#[path = "../../benches/inputs.rs"]
mod inputs;

use std::fmt::Write as _;

use shield_config::DlpAction;
use shield_core::{InspectCtx, ResponseInspectorFactory, Source, Stage};
use shield_dlp::{DlpFactory, DlpOptions, HighEntropy};

fn ctx() -> InspectCtx {
    let mut c = InspectCtx::new(
        uuid::Uuid::nil(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::ResponseChunk,
        "/v1/chat/completions",
    );
    c.system_prompt = Some(inputs::SYSTEM_PROMPT.into());
    c.prompt_text = Some("제 번호는 010-9876-5432 입니다. 요약해 주세요.".into());
    c
}

fn factories() -> Vec<(&'static str, DlpFactory)> {
    let alert = DlpOptions {
        smuggle_tags: Some(DlpAction::Alert),
        smuggle_invisible: Some(DlpAction::Alert),
        sanitize: Some(DlpAction::Alert),
        leak: Some(DlpAction::Alert),
        pii_bulk_threshold: 3,
        secrets_high_entropy: Some(HighEntropy::default()),
        ..Default::default()
    };
    let alert_cfg: shield_config::ResponseDlpConfig = serde_yaml::from_str(&format!(
        "pii: {{ rrn: alert, phone: alert, card: alert, account: alert, email: alert, \
         brn: alert, passport: alert, driver_license: alert }}\nsecrets: alert\n\
         canary: {{ tokens_file: \"{}\", action: alert }}\n\
         markdown_exfil: {{ action: alert }}\n",
        inputs::canary_file().display()
    ))
    .unwrap();
    let block = DlpOptions {
        leak: Some(DlpAction::Block),
        secrets_high_entropy: Some(HighEntropy::default()),
        ..Default::default()
    };
    vec![
        (
            "full_redact",
            DlpFactory::new(&inputs::full_redact_config()).unwrap(),
        ),
        (
            "default_block",
            DlpFactory::with_options(&inputs::default_block_config(), &block).unwrap(),
        ),
        (
            "all_alert",
            DlpFactory::with_options(&alert_cfg, &alert).unwrap(),
        ),
    ]
}

#[test]
#[ignore = "writes a DLP snapshot to $SHIELD_DLP_DUMP"]
fn dlp_snapshot() {
    let path = std::env::var_os("SHIELD_DLP_DUMP").expect("set SHIELD_DLP_DUMP");
    let mut texts: Vec<(String, String, bool)> = vec![
        ("clean_8k".into(), inputs::response_clean(8 * 1024), true),
        ("pii_8k".into(), inputs::response_pii(8 * 1024), true),
        ("clean_64k".into(), inputs::response_clean(64 * 1024), false),
        ("pii_64k".into(), inputs::response_pii(64 * 1024), false),
    ];
    for (i, t) in inputs::tricky().into_iter().enumerate() {
        texts.push((format!("tricky{i}"), t, true));
    }
    let c = ctx();
    let mut out = String::new();
    for (cfg_name, f) in factories() {
        for (name, text, all_chunkings) in &texts {
            let whole = text.chars().count().max(1);
            let mut chunkings: Vec<(String, Vec<String>)> = vec![
                ("tok".into(), inputs::token_chunks(text, 7)),
                ("whole".into(), inputs::fixed_chunks(text, whole)),
            ];
            if *all_chunkings {
                for n in [1, 2, 3, 5, 7, 16] {
                    chunkings.push((n.to_string(), inputs::fixed_chunks(text, n)));
                }
            }
            for (chunking, pieces) in chunkings {
                let mut insp = f.create(&c).expect("inspector");
                let mut released = String::new();
                let mut findings = Vec::new();
                let mut blocked = false;
                let mut emits = Vec::new();
                for p in &pieces {
                    let o = insp.feed(p);
                    emits.push(o.emit_text.chars().count());
                    released.push_str(&o.emit_text);
                    findings.extend(o.findings);
                    if o.block {
                        blocked = true;
                        break;
                    }
                }
                if !blocked {
                    let o = insp.finish();
                    emits.push(o.emit_text.chars().count());
                    released.push_str(&o.emit_text);
                    findings.extend(o.findings);
                    blocked = o.block;
                }
                writeln!(out, "=== cfg={cfg_name} input={name} chunk={chunking}").unwrap();
                writeln!(out, "blocked: {blocked}").unwrap();
                writeln!(out, "text: {released:?}").unwrap();
                for f in &findings {
                    writeln!(out, "finding: {f:?}").unwrap();
                }
                writeln!(out, "emits: {emits:?}").unwrap();
            }
        }
    }
    std::fs::write(&path, out).unwrap();
    eprintln!("wrote {}", std::path::Path::new(&path).display());
}
