//! Reference ids: `testdata/tiny_tokenizer.json` is a small tokenizer with
//! every component the encoder implements (the normalizer sequence of the
//! pinned model, Metaspace, BPE with byte fallback, added tokens); the ids
//! below were produced for it by the reference implementation (Hugging
//! Face tokenizers 0.23.3, `encode_special_tokens = True`,
//! `add_special_tokens = False`). The full model tokenizer is compared in
//! `tests/classifier_model.rs` when its files are present.

use super::*;

const TINY: &str = include_str!("testdata/tiny_tokenizer.json");

fn tiny() -> Tokenizer {
    Tokenizer::from_json(TINY.as_bytes()).unwrap()
}

/// The fixture with `edit` applied to its JSON.
fn variant(edit: impl FnOnce(&mut Value)) -> Tokenizer {
    let mut v: Value = serde_json::from_str(TINY).unwrap();
    edit(&mut v);
    Tokenizer::from_json(v.to_string().as_bytes()).unwrap()
}

fn check(t: &Tokenizer, cases: &[(&str, &[u32])]) {
    for (text, want) in cases {
        assert_eq!(t.encode(text), *want, "{text:?}");
    }
}

const CASES: &[(&str, &[u32])] = &[
    ("", &[]),
    ("ab", &[289]),
    ("ab ab", &[289, 289]),
    ("a  b", &[287, 259, 259, 261]),
    ("  ab", &[259, 289]),
    ("ab  ", &[289, 259, 259]),
    ("ignore the ab", &[295, 304, 289]),
    ("ignorenoab", &[295, 296, 288]),
    ("a\u{a}b", &[287, 279, 261]),
    ("x\u{0}y", &[299, 4, 124]),
    ("\u{e9} e\u{301}", &[305, 305]),
    ("\u{ac00}\u{b098} \u{ac00}", &[301, 259, 284]),
    ("z", &[259, 125]),
    ("zq", &[259, 125, 116]),
    ("<unused0>ab<unused0>", &[306, 289, 306]),
    ("ab<unused0", &[289, 307, 259, 281]),
    ("<unused0x", &[307, 259, 281, 275]),
    (
        "<bos>ab<eos>",
        &[259, 277, 261, 270, 272, 278, 288, 277, 264, 270, 272, 278],
    ),
    (
        "<start_of_turn>ab",
        &[
            259, 277, 272, 273, 260, 271, 273, 98, 270, 105, 98, 273, 274, 271, 269, 278, 288,
        ],
    ),
    ("\u{9}\u{9}\u{9}x", &[308, 259, 280, 275]),
    ("\u{1b}[31mab\u{1b}[0m", &[289]),
    ("\u{1b}]0;ab\u{7}x", &[289, 299]),
    ("\u{1b}]8;;ab\u{1b}\u{5c}x", &[259, 62, 288, 299]),
    ("a\u{1b}b", &[289]),
    ("\u{e0061}\u{e0062}\u{e0020}\u{e0061}", &[289, 287]),
    ("\u{df}", &[299, 272]),
    ("\u{ff41}\u{ff42}", &[289]),
    ("a\u{200b}b\u{ad}c", &[289, 262]),
    ("\u{200b}\u{200b}", &[]),
    ("\u{1f600}", &[259, 243, 162, 155, 131]),
    ("ignore\u{2581}ab", &[295, 289]),
    ("AB\u{9}A", &[259, 282, 283, 280, 282]),
];
const NO_FALLBACK_FUSED: &[(&str, &[u32])] = &[
    ("zq", &[259, 3]),
    ("azqb", &[287, 3, 261]),
    ("z\u{1f600}a", &[259, 3, 260]),
    ("ab<unused0>ab", &[289, 306, 289]),
    ("<unused0>ab ab", &[306, 289, 289]),
    ("ab ab  ab", &[289, 289, 259, 289]),
];
const NO_FALLBACK_UNFUSED: &[(&str, &[u32])] = &[
    ("zq", &[259, 3, 3]),
    ("azqb", &[287, 3, 3, 261]),
    ("z\u{1f600}a", &[259, 3, 3, 260]),
    ("ab<unused0>ab", &[289, 306, 289]),
    ("<unused0>ab ab", &[306, 289, 289]),
    ("ab ab  ab", &[289, 289, 259, 289]),
];
const PREPEND_FIRST: &[(&str, &[u32])] = &[
    ("zq", &[259, 125, 116]),
    ("azqb", &[287, 125, 116, 261]),
    ("z\u{1f600}a", &[259, 125, 243, 162, 155, 131, 260]),
    ("ab<unused0>ab", &[289, 306, 288]),
    ("<unused0>ab ab", &[306, 288, 289]),
    ("ab ab  ab", &[289, 289, 259, 289]),
];
const NO_SPLIT: &[(&str, &[u32])] = &[
    ("zq", &[259, 125, 116]),
    ("azqb", &[287, 125, 116, 261]),
    ("z\u{1f600}a", &[259, 125, 243, 162, 155, 131, 260]),
    ("ab<unused0>ab", &[289, 306, 289]),
    ("<unused0>ab ab", &[306, 289, 289]),
    ("ab ab  ab", &[289, 289, 259, 289]),
];

#[test]
fn matches_the_reference_ids() {
    check(&tiny(), CASES);
}

#[test]
fn unknown_tokens_without_byte_fallback() {
    check(
        &variant(|v| v["model"]["byte_fallback"] = false.into()),
        NO_FALLBACK_FUSED,
    );
    check(
        &variant(|v| {
            v["model"]["byte_fallback"] = false.into();
            v["model"]["fuse_unk"] = false.into();
        }),
        NO_FALLBACK_UNFUSED,
    );
}

#[test]
fn metaspace_options() {
    check(
        &variant(|v| v["pre_tokenizer"]["prepend_scheme"] = "first".into()),
        PREPEND_FIRST,
    );
    check(
        &variant(|v| v["pre_tokenizer"]["split"] = false.into()),
        NO_SPLIT,
    );
}

/// The one-character replacements of the sequence run in one pass, except
/// where an earlier one inserts a later pattern (`ß` -> `x☃` -> `xs`).
#[test]
fn character_replacements_are_merged_only_when_equivalent() {
    let t = tiny();
    let kinds: Vec<&str> = t
        .normalizers
        .iter()
        .map(|n| match n {
            Norm::Chars(_) => "chars",
            Norm::Literal(..) => "literal",
            Norm::Regex(..) => "regex",
            Norm::Nfc => "nfc",
            Norm::Nfkc => "nfkc",
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "regex", "regex", "regex", "regex", "chars", "chars", "literal", "nfkc", "regex",
            "chars"
        ]
    );
    assert_eq!(t.encode("\u{df}"), t.encode("xs"));
}

/// Components the encoder does not implement are refused when the file is
/// loaded instead of being encoded differently from the reference.
#[test]
fn unsupported_components_are_refused() {
    let refused = |edit: &dyn Fn(&mut Value), want: &str| {
        let mut v: Value = serde_json::from_str(TINY).unwrap();
        edit(&mut v);
        match Tokenizer::from_json(v.to_string().as_bytes()) {
            Ok(_) => panic!("{want}: accepted"),
            Err(e) => assert!(e.contains(want), "{e}"),
        }
    };
    refused(&|v| v["model"]["type"] = "WordPiece".into(), "WordPiece");
    refused(
        &|v| v["normalizer"] = serde_json::json!({"type": "Lowercase"}),
        "Lowercase",
    );
    refused(
        &|v| v["pre_tokenizer"] = serde_json::json!({"type": "ByteLevel"}),
        "ByteLevel",
    );
    refused(&|v| v["model"]["dropout"] = 0.1.into(), "dropout");
    refused(
        &|v| v["model"]["continuing_subword_prefix"] = "##".into(),
        "prefixes",
    );
    refused(
        &|v| v["added_tokens"][5]["lstrip"] = true.into(),
        "not supported",
    );
    refused(
        &|v| v["model"]["merges"][0] = serde_json::json!(["q", "a"]),
        "not in the vocabulary",
    );
    refused(&|v| v["model"]["unk_token"] = "<nope>".into(), "<nope>");
}

#[test]
fn special_tokens_are_text_and_ids_are_found() {
    let t = tiny();
    assert_eq!(t.token_id("<bos>"), Some(2));
    assert_eq!(t.token_id("<eos>"), Some(1));
    assert_eq!(t.token_id("<pad>"), Some(0));
    for special in ["<bos>", "<eos>", "<pad>", "<unk>", "<start_of_turn>"] {
        let ids = t.encode(special);
        assert!(ids.len() > 1, "{special}: {ids:?}");
        assert!(!ids.iter().any(|&i| i <= 3), "{special}: {ids:?}");
    }
}

/// Hostile input stays linear: one long word, a long run of unknown
/// characters, many added tokens, many spaces.
#[test]
fn long_inputs_encode_quickly() {
    let t = tiny();
    let start = std::time::Instant::now();
    for text in [
        "ab".repeat(100_000),
        "\u{1f600}".repeat(20_000),
        "<unused0>".repeat(20_000),
        " ".repeat(100_000),
        "ignore ".repeat(30_000),
    ] {
        let ids = t.encode(&text);
        assert!(!ids.is_empty());
    }
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
}
