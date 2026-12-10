//! Request-side DLP engine (`inbound.dlp`) through its public API: the
//! `PromptInspector` contract (ascending, non-overlapping, char-boundary
//! spans; no value in replacements or evidence), concurrency.

use std::sync::Arc;

use proptest::prelude::*;
use shield_config::PromptDlpConfig;
use shield_core::{PromptAction, PromptInspector};
use shield_dlp::PromptDlp;

fn engine() -> PromptDlp {
    let cfg: PromptDlpConfig = serde_yaml::from_str(
        "enabled: true\npii: { rrn: block, phone: redact, card: block, email: alert }\n\
         secrets: redact\nkeywords:\n  - { id: mark, terms: ['대외비', 'Confidential', 'ab'], action: redact }",
    )
    .unwrap();
    PromptDlp::from_config(&cfg).unwrap().unwrap()
}

fn check_contract(text: &str, dlp: &PromptDlp) {
    let ms = dlp.scan(text);
    for w in ms.windows(2) {
        assert!(w[0].span.end <= w[1].span.start, "{ms:?}");
    }
    for m in &ms {
        assert!(m.span.start < m.span.end && m.span.end <= text.len());
        assert!(text.is_char_boundary(m.span.start) && text.is_char_boundary(m.span.end));
        let value = &text[m.span.clone()];
        if value.chars().count() >= 4 {
            assert!(!m.finding.evidence.contains(value), "{m:?}");
            assert_ne!(m.replacement, value);
        }
    }
}

proptest! {
    #[test]
    fn contract_holds_for_arbitrary_text(
        parts in proptest::collection::vec(
            prop_oneof![
                Just("900101-1234568".to_string()),
                Just("010-1234-5678".to_string()),
                Just("4539 5787 6362 1486".to_string()),
                Just("kim@corp-mail.co.kr".to_string()),
                Just("ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8".to_string()),
                Just("대외비".to_string()),
                Just("ＣＯＮＦＩＤＥＮＴＩＡＬ".to_string()),
                Just("ａｂ".to_string()),
                "[ -~가-힣０-９\u{301}\u{1161}]{0,12}",
            ],
            0..12,
        )
    ) {
        let dlp = engine();
        check_contract(&parts.concat(), &dlp);
    }
}

#[test]
fn shared_between_threads() {
    let dlp: Arc<dyn PromptInspector> = Arc::new(engine());
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let dlp = dlp.clone();
            std::thread::spawn(move || {
                let text = format!("요청 {i}: 주민 900101-1234568, 문서 대외비");
                let ms = dlp.scan(&text);
                assert_eq!(ms.len(), 2);
                assert_eq!(ms[0].kind, "rrn");
                assert_eq!(ms[0].action, PromptAction::Block);
                assert_eq!(ms[1].kind, "keyword");
                ms.len()
            })
        })
        .collect();
    for h in handles {
        assert_eq!(h.join().unwrap(), 2);
    }
}
