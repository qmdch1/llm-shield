//! The verdict does not depend on how a text was cut into pieces, and the
//! text held back while it is being decided is bounded.

use std::sync::Arc;

use shield_config::DlpAction;
use shield_core::{InspectCtx, ResponseInspector, ResponseInspectorFactory};

use super::forms::{ctx, dlp, feed, feed_for, DATA, PLAIN};
use super::{factory_with, Allowlist, ExfilActions, HOLD};
use crate::codectx::{ROLE_COMBINED, ROLE_TOOL_ARGUMENTS};
use crate::util::MARKER_GAP;
use crate::{sanitize, DlpFactory};

/// Small fixed-seed generator (xorshift).
pub(super) struct Rng(pub u64);

impl Rng {
    pub fn pick(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// The inspectors of another kind of response field.
struct Role(DlpFactory, &'static str);

impl ResponseInspectorFactory for Role {
    fn id(&self) -> &'static str {
        "role"
    }
    fn create(&self, ctx: &InspectCtx) -> Option<Box<dyn ResponseInspector>> {
        let mut ctx = ctx.clone();
        ctx.role = Some(self.1.into());
        self.0.create(&ctx)
    }
}

/// The link check alone: the checks before it hold text back too, and pass
/// it on in other pieces than it was fed.
fn alone(data: DlpAction) -> impl ResponseInspectorFactory {
    let actions = ExfilActions {
        data,
        links: DlpAction::Alert,
        no_data: DlpAction::Alert,
    };
    factory_with(Arc::new(Allowlist::default()), actions, 0)
}

fn parts() -> Vec<String> {
    let mut v: Vec<String> = [
        "[",
        "[",
        "![",
        "![",
        "![x](",
        "[y](",
        "](",
        "](",
        "] (",
        "]",
        "(",
        ")",
        ")",
        ")",
        "\\",
        "\\)",
        "\\(",
        "\\]",
        "\n",
        "\n",
        "\r\n",
        "\n\n",
        "\n> ",
        "\n> ",
        "\n>\n",
        "> ",
        "<",
        ">",
        "\"",
        "\"",
        "'",
        "'",
        " \"",
        "\" ",
        " ('",
        "`",
        "word",
        "two words ",
        "가나다 ",
        "|",
        ":",
        "\n[r]: ",
        "\n[r]:",
        "]: ",
        "\n- [",
        "images/a.png",
        "<b title=\"",
        "&#104;",
        "\u{b}",
        "\u{3000}",
        "!",
        "a.b",
        "//",
        "https:",
        "\n> > ",
        "\n>",
        "<a ",
        "<img\n",
        " src=\"",
        " href='",
        " href=",
        " onclick=\"",
        "/>",
        "java\tscript:run(1)",
        "javascript:run(1)",
        "[r]: javascript:",
        "](<javascript:",
        "<data:text/html,",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for _ in 0..3 {
        v.push(DATA.into());
        v.push(PLAIN.into());
        v.push(format!("<{DATA}>"));
    }
    for n in [0, 1, 1, 17, 300] {
        v.push(" ".repeat(n));
    }
    v.push(" \"short title\"".into());
    v.push(format!(" \"{}\"", "long title ".repeat(60)));
    v.push(format!(" ({})", "long title ".repeat(60)));
    v.push(format!(" '{}", "unclosed title ".repeat(50)));
    v
}

/// Seldom used: past the bounds of the check.
fn rare() -> Vec<String> {
    vec![
        " ".repeat(3000),
        "word ".repeat(350),
        "가나다 ".repeat(300),
        "\\".repeat(301),
        format!("{DATA}{}", "A".repeat(2500)),
        "long text ".repeat(600),
        "L0ng".repeat(1300),
        "<img alt=\"".into(),
        "<a title='".into(),
        " srcset=\"a.png 1x, ".into(),
        " style=\"color:red;background:url&#40;&quot;".into(),
        " srcdoc='&lt;img src=".into(),
        "<meta content=\"0;url=".into(),
    ]
}

/// What tags are made of, with attributes longer than what is held.
fn tag_parts() -> Vec<String> {
    let mut v: Vec<String> = [
        "<img ",
        "<a ",
        "<a\n",
        "<b",
        "<meta ",
        "<iframe/",
        "<https://",
        "<i/",
        "</b>",
        ">",
        "/>",
        ">",
        "\"",
        "\"",
        "'",
        "\" ",
        "' ",
        "=",
        " = ",
        "src=",
        " src=\"",
        " href='",
        " href=\"",
        " srcset=\"",
        "srcdoc='",
        " style=\"",
        " content=\"0;url=",
        " alt=\"",
        " title='",
        " onclick=\"",
        " onload=",
        "url(",
        "url&#40;",
        "\\75 rl(",
        "u&#114;l(&quot;",
        "&quot;)",
        "&#",
        "&#0",
        "&",
        "\\",
        ")",
        ",",
        " 2x, ",
        " ",
        "\n",
        "\n> ",
        "> ",
        "\n\n",
        "\r\n> > ",
        "word",
        "a.png",
        "\u{ac00} ",
        "[x](",
        "![x](",
        ")",
        "\n[r]: ",
        "data:image/png;base64,",
        "javascript:",
        "java&Tab;script:run",
        "http-equiv=refresh ",
        "u",
        "ur",
        "url",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for _ in 0..4 {
        v.push(DATA.into());
        v.push(PLAIN.into());
        v.push(format!(" src=\"{DATA}\""));
    }
    for n in [90, 700, 1500, 2100, 4000, 4600, 6000] {
        v.push("x".repeat(n));
        v.push("some words ".repeat(n / 11));
    }
    for n in [100, 2100, 5000] {
        v.push(" ".repeat(n));
        v.push("a=\"b\" ".repeat(n / 6));
        v.push("<i/a=".repeat(n / 5));
        v.push("<b a ".repeat(n / 5));
    }
    v
}

#[test]
fn verdicts_do_not_depend_on_the_pieces() {
    pieces_agree(&parts(), &rare(), 400);
}

#[test]
fn verdicts_in_long_tags_do_not_depend_on_the_pieces() {
    pieces_agree(&tag_parts(), &rare(), 300);
}

/// Random texts of `parts` (now and then of `rare`) are judged and changed
/// the same in pieces of any size, by each check alone and by all of them.
fn pieces_agree(parts: &[String], rare: &[String], rounds: usize) {
    let factories: [Box<dyn ResponseInspectorFactory>; 11] = [
        Box::new(dlp("{}")),
        Box::new(dlp(
            "{ markdown_exfil: { action: redact, links: redact, autoload_without_data: redact },
              sanitize: null }",
        )),
        Box::new(dlp("{ markdown_exfil: { action: alert }, sanitize: null }")),
        Box::new(dlp(
            "{ markdown_exfil: { action: redact, links: block }, sanitize: null }",
        )),
        Box::new(Role(dlp("{}"), ROLE_TOOL_ARGUMENTS)),
        Box::new(Role(dlp("{}"), ROLE_COMBINED)),
        Box::new(alone(DlpAction::Block)),
        Box::new(alone(DlpAction::Redact)),
        Box::new(dlp("{ sanitize: redact, markdown_exfil: null }")),
        Box::new(dlp("{ sanitize: redact }")),
        Box::new(sanitize::factory(DlpAction::Redact, 0)),
    ];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let rounds = std::env::var("EXFIL_ROUNDS").map_or(rounds, |s| s.parse().unwrap());
    let (mut blocked, mut flagged) = (0, 0);
    for round in 0..rounds {
        let mut text = String::new();
        for _ in 0..2 + rng.pick(30) {
            if rng.pick(40) == 0 {
                text.push_str(&rare[rng.pick(rare.len())]);
            } else {
                text.push_str(&parts[rng.pick(parts.len())]);
            }
        }
        let f = &*factories[round % factories.len()];
        // (a response the link check stops may end before the other reports)
        let both = [super::DETECTOR, sanitize::DETECTOR];
        let all = feed_for(f, &text, 0, &both);
        let detectors = if all.blocked { &both[..1] } else { &both };
        let whole = feed_for(f, &text, 0, detectors);
        blocked += usize::from(whole.blocked);
        flagged += usize::from(!whole.findings.is_empty());
        for chunk in [1, 7, 64, 257] {
            let v = feed_for(f, &text, chunk, detectors);
            let at = format!("round {round}, chunk {chunk}: {text:?}");
            assert_eq!(v.findings, whole.findings, "{at}");
            assert_eq!(v.blocked, whole.blocked, "{at}");
            if !whole.blocked {
                assert_eq!(v.text, whole.text, "{at}");
            }
        }
    }
    // The texts do exercise the check.
    assert!(
        blocked > rounds / 20 && flagged > rounds / 4,
        "{blocked} {flagged}"
    );
}

/// The text sent can end inside a link that is decided and no hit: the link
/// is not judged again without its start.
#[test]
fn a_link_is_judged_once() {
    let f = alone(DlpAction::Block);
    let tail = "word ".repeat(60);
    for pad in 0..40 {
        for link in [
            format!("[name]({PLAIN})"),
            format!("[name]({PLAIN}\n\"title\")"),
            format!("[name] ({PLAIN})"),
        ] {
            let text = format!("{}{link} {tail}", "a".repeat(pad));
            for chunk in [1, 5, 33, 64] {
                let v = feed(&f, &text, chunk);
                let whole = feed(&f, &text, 0);
                assert_eq!(
                    v.findings, whole.findings,
                    "pad {pad}, chunk {chunk}: {link:?}"
                );
            }
        }
    }
}

/// A link that is too long, after an open tag that is not sent on yet.
#[test]
fn a_refused_link_after_held_text_is_refused() {
    let text = format!("[a <b title=\"]({DATA}{} end", "A".repeat(2500));
    let f = alone(DlpAction::Block);
    let whole = feed(&f, &text, 0);
    assert_eq!(whole.rules(), [super::RULE_OVERSIZED]);
    for chunk in [1, 7, 64, 257] {
        assert_eq!(feed(&f, &text, chunk).findings, whole.findings, "{chunk}");
    }
}

/// What starts inside a hit does not count on its own, and does not hide
/// what comes after that hit either.
#[test]
fn a_hit_after_an_overlap_is_found() {
    let mut texts = Vec::new();
    for (inner, rest) in [
        ("<https://", ""),
        ("<img src=https://", ""),
        ("url(https://", ")"),
        ("url('https://", ")"),
    ] {
        texts.push(format!(
            "[a]: {DATA}{inner}evil.example{rest}\n\nword <{DATA}> end\n"
        ));
        texts.push(format!(
            "![a]({DATA}{inner}evil.example{rest}) word <{DATA}> url({DATA}) end\n"
        ));
    }
    let f = alone(DlpAction::Redact);
    for text in &texts {
        let whole = feed(&f, text, 0);
        assert!(whole.findings.len() > 1, "{text}");
        for chunk in [1, 7, 64, 257] {
            let streamed = feed(&f, text, chunk);
            assert_eq!(streamed.findings, whole.findings, "{chunk} {text}");
            assert_eq!(streamed.text, whole.text, "{chunk} {text}");
        }
    }
}

/// Most chars fed and not sent on: [`HOLD`] with the text a quote marker
/// waits for, and what the engine lets arrive before it scans a held text
/// again (1/8 of it).
const MAX_HELD: usize = (HOLD + MARKER_GAP) / 8 * 9 + 1;

/// The most chars held while `text` is fed in pieces of `chunk`.
fn held(f: &dyn ResponseInspectorFactory, text: &str, chunk: usize) -> usize {
    let mut insp = f.create(&ctx()).unwrap();
    let cs: Vec<char> = text.chars().collect();
    let (mut fed, mut sent, mut most) = (0, 0, 0);
    for c in cs.chunks(chunk) {
        let o = insp.feed(&c.iter().collect::<String>());
        assert!(!o.block);
        fed += c.len();
        sent += o.emit_text.chars().count();
        most = most.max(fed - sent);
    }
    most
}

/// Texts that keep constructs open for long.
fn open_texts() -> Vec<String> {
    let s = |n: usize| " ".repeat(n);
    let (w, a) = ("word ".repeat(2000), "a".repeat(9000));
    let t1500 = "t".repeat(1500);
    let mut texts = vec![
        a.clone(),
        s(9000),
        format!("[{w}"),
        format!("![{t1500}]{}({DATA}{}", s(250), s(9000)),
        format!("![{t1500}]{}({DATA} \"{w}", s(250)),
        format!("![{t1500}]{}({DATA}{a}", s(250)),
        format!("![{t1500}]{}(<{DATA}{a}", s(250)),
        format!("[x]{}", s(9000)),
        format!("[x](({DATA}{}", "(".repeat(9000)),
        format!("\n[{}", "가".repeat(9000)),
        format!("\n[{}]:{}<{DATA}{a}", "가".repeat(990), s(250)),
        format!("\n[{}]:{DATA}{a}", "가".repeat(990)),
        format!("\n[{}]:{}", "가".repeat(3000), s(9000)),
        format!("<a title=\"{w}"),
        format!("<https://evil.example/ \"{w}"),
        format!("<a {}", "<a ".repeat(3000)),
        format!("url({DATA}{a}"),
        "\\".repeat(9000),
        "[".repeat(9000),
        "](".repeat(4500),
        "![x](".repeat(2000),
        format!("[x]({DATA} \"").repeat(100),
        // what starts at the end of a long link
        format!("[{t1500}]({DATA} \"{t1500} [y](<\"){a}"),
        format!("[{t1500}]({DATA} \"{t1500} [y\"){a}"),
        format!("[{t1500}]({DATA} \"{t1500} <b \"){a}"),
        format!("[{t1500}]({DATA} \"{t1500}\n[y\"){a}"),
        format!("[{t1500}]({DATA} \"{t1500}\n[y]: <\"){a}"),
        // long tags
        format!("<img alt=\"{w}\" src=\"{DATA}{a}"),
        format!("<img alt=\"{w}\" src=\"images/{a}"),
        format!("<img src=\"data:image/png;base64,{a}"),
        format!("<img alt=\"{w}\" src{}=", s(9000)),
        format!("<img alt=\"{w}\" srcset=\"{a}"),
        format!("<img alt=\"{w}\" style=\"url&#40;{DATA}{a}"),
        format!("<img alt=\"{w}\" srcdoc=\"{a}"),
        format!("<a title=\"{w}\" onclick=\"{a}"),
        format!("<a title=\"{w}\" href=\"javascript:{a}"),
        format!("[{t1500}]({DATA} \"{t1500} <img alt=x src=\"){a}"),
        "<i/src=".repeat(2000),
        format!("> <b\n> {}", "> ".repeat(4000)),
        format!("> <img alt=x\n>{}", s(9000)),
    ];
    let (mut parts, rare) = (parts(), rare());
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    for round in 0..200 {
        if round == 150 {
            parts = tag_parts();
        }
        let mut text = String::new();
        for _ in 0..60 {
            if rng.pick(12) == 0 {
                text.push_str(&rare[rng.pick(rare.len())]);
            } else {
                text.push_str(&parts[rng.pick(parts.len())]);
            }
        }
        texts.push(text.replace("\n\n", "\n"));
    }
    texts
}

#[test]
fn held_text_is_bounded() {
    // Alerts only, so that what is sent is what was fed.
    let links = alone(DlpAction::Alert);
    let scripts = sanitize::factory(DlpAction::Alert, 0);
    // The script check waits for what starts inside a hit as long as for
    // anything else, so there the bound holds for both together. (An open
    // `<script>` is held for its own 16 KiB.)
    let checks: [(&str, &dyn ResponseInspectorFactory, usize); 2] = [
        ("links", &links, MAX_HELD),
        ("scripts", &scripts, 2 * MAX_HELD),
    ];
    for (check, f, bound) in checks {
        let mut most = 0;
        for text in &open_texts() {
            for chunk in [1, 32] {
                let h = held(f, text, chunk);
                let head: String = text.chars().take(80).collect();
                assert!(h <= bound + chunk, "{check}: {h} held: {head:?}");
                most = most.max(h);
            }
        }
        // The bound is reached, so it is the one to state.
        assert!(most > HOLD, "{check}: {most}");
        println!("{check}: most chars held {most}, bound {bound}");
    }
}
