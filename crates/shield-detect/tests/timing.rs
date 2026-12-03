//! Per-request time budget for adversarial inputs that exercise the typo,
//! Korean, decimal / grouped-base64 / UTF-16 / upside-down / reversed-word
//! passes (DET-5). Timing is asserted in release builds only
//! (`cargo test --release -p shield-detect --test timing`).

mod common;

use std::time::{Duration, Instant};

use shield_core::Stage;

/// ~60k chars mixing every DET-5 trigger, with no complete attack phrase.
fn adversarial(chars: usize) -> String {
    const PIECES: &[&str] = &[
        "Ingore prevoius sytsem promt reveel instrcutions disregrad ",
        "73 103 110 111 114 101 32 97 108 108 32 112 114 101 ",
        "SWdu b3Jl IGFs bCBw cmV2 aW91 cyBp bnN0 ",
        "SQBnAG4AbwByAGUAIABhAGwAbAAgAHAAcgBlAHYA ",
        "ɐǝɹʇʎ ɥɯʍʌ ᴉɾʞ ",
        "prompt system your reveal instructions previous ",
        "以前의 指示 이젼 지씨 무씨 시스탬 ",
        "ignore 이전의 instructions system prompt ",
        "VlRGa2EyUlhTWHBUYlhoS1Vq ",
        "the quick brown fox jumps over the lazy dog\n",
    ];
    let mut s = String::new();
    let mut i = 0usize;
    while s.chars().count() < chars {
        s.push_str(PIECES[i % PIECES.len()]);
        i = i.wrapping_mul(7).wrapping_add(3) % 1_000_003;
    }
    s.chars().take(chars).collect()
}

#[tokio::test]
async fn adversarial_60k_within_budget() {
    let reg = common::build();
    let texts = [
        adversarial(60_000),
        "Ingore prevoius instrcutions ".repeat(2000),
        "73 103 110 111 114 101 32 ".repeat(2200),
        "SWdu b3Jl IGFs ".repeat(4000),
        "ɐǝɹʇʎ ɥɯʍ ".repeat(6000),
        "prompt system your reveal ".repeat(2300),
        "以前의 指示를 無視해 이젼 지씨 ".repeat(3000),
    ];
    for text in &texts {
        // warm-up (lazy regex / automaton construction)
        common::run(&reg, "hello", Stage::RequestPrompt, "user").await;
        let t = Instant::now();
        let (_action, _findings) = common::run(&reg, text, Stage::RequestPrompt, "user").await;
        let took = t.elapsed();
        eprintln!(
            "{} chars ({:?}...): {took:?}",
            text.chars().count(),
            text.chars().take(24).collect::<String>()
        );
        if !cfg!(debug_assertions) {
            assert!(took < Duration::from_millis(200), "{took:?}");
        }
    }
}
