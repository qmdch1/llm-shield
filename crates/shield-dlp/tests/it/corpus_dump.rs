//! Every finding of the DLP (secrets and all kinds of personal data) over
//! the text files under `$SHIELD_DLP_CORPUS` (directories or files,
//! separated by `:`), one line each, written to `$SHIELD_DLP_DUMP`. Dump
//! before and after a change and diff the files: the new lines are the
//! collisions (or finds) of the change on that text.
//!
//! ```text
//! SHIELD_DLP_CORPUS=docs:crates SHIELD_DLP_DUMP=/tmp/a.txt cargo test \
//!     -p shield-dlp --release --test it -- --ignored corpus_findings
//! ```

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use shield_config::PromptDlpConfig;
use shield_core::PromptInspector;
use shield_dlp::PromptDlp;

use crate::support::EVERY_PII_KIND;

/// Bytes of one text handed to the DLP at once.
const PIECE: usize = 256 * 1024;

fn files(p: &Path, out: &mut Vec<PathBuf>) {
    let Ok(meta) = std::fs::symlink_metadata(p) else {
        return;
    };
    if meta.is_file() {
        out.push(p.to_path_buf());
    } else if meta.is_dir() && !p.ends_with("target") && !p.ends_with(".git") {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(p)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        entries.iter().for_each(|e| files(e, out));
    }
}

#[test]
#[ignore = "writes the findings on $SHIELD_DLP_CORPUS to $SHIELD_DLP_DUMP"]
fn corpus_findings() {
    let corpus = std::env::var("SHIELD_DLP_CORPUS").expect("set SHIELD_DLP_CORPUS");
    let dump = std::env::var_os("SHIELD_DLP_DUMP").expect("set SHIELD_DLP_DUMP");
    // the request-side engine: every rule, spans in the text as it is
    let cfg: PromptDlpConfig = serde_yaml::from_str(&format!(
        "enabled: true\nsecrets: alert\n{}",
        EVERY_PII_KIND.replace("redact", "alert")
    ))
    .unwrap();
    let dlp = PromptDlp::from_config(&cfg).unwrap().unwrap();
    let mut list = Vec::new();
    corpus
        .split(':')
        .for_each(|p| files(Path::new(p), &mut list));
    let (mut out, mut bytes) = (String::new(), 0usize);
    for path in list {
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut at = 0;
        while at < text.len() {
            let mut end = (at + PIECE).min(text.len());
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            let piece = &text[at..end];
            for m in dlp.scan(piece) {
                let sp = m.span.clone();
                let shown: String = piece[sp.clone()].chars().take(120).collect();
                writeln!(
                    out,
                    "{} {} {}..{} {shown:?} {}",
                    path.display(),
                    m.finding.rule_id,
                    at + sp.start,
                    at + sp.end,
                    m.finding.evidence
                )
                .unwrap();
            }
            at = end;
        }
        bytes += text.len();
    }
    std::fs::write(dump, out).unwrap();
    eprintln!("{bytes} bytes read");
}
