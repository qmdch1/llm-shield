//! Helpers shared by the tests of written forms.

use shield_config::ResponseDlpConfig;
use shield_core::{
    Category, Finding, InspectCtx, InspectOutcome, ResponseInspectorFactory, Source, Stage,
};
use shield_dlp::DlpFactory;
use uuid::Uuid;

pub fn ctx() -> InspectCtx {
    InspectCtx::new(
        Uuid::nil(),
        Source::from_peer("127.0.0.1".parse().unwrap()),
        Stage::ResponseChunk,
        "/v1/chat/completions",
    )
}

pub fn factory(yaml: &str) -> DlpFactory {
    let cfg: ResponseDlpConfig = serde_yaml::from_str(yaml).unwrap();
    DlpFactory::new(&cfg).unwrap()
}

pub const EVERY_PII_KIND: &str = "pii: { rrn: redact, phone: redact, card: redact, \
     account: redact, brn: redact, passport: redact, driver_license: redact, email: redact, \
     address: redact, name: redact }";

/// Secrets and every kind of personal data.
pub fn everything() -> DlpFactory {
    factory(&format!("secrets: redact\n{EVERY_PII_KIND}"))
}

#[derive(Default, Debug)]
pub struct Run {
    pub text: String,
    pub findings: Vec<Finding>,
    pub blocked: bool,
    /// Most chars held back after any chunk.
    pub held: usize,
}

impl Run {
    pub fn has(&self, rule: &str) -> bool {
        self.findings.iter().any(|f| f.rule_id == rule)
    }

    pub fn kinds(&self) -> Vec<String> {
        self.findings
            .iter()
            .filter_map(|f| match &f.category {
                Category::Pii(k) => Some(k.clone()),
                _ => None,
            })
            .collect()
    }
}

fn collect(r: &mut Run, o: InspectOutcome) -> usize {
    r.text.push_str(&o.emit_text);
    r.findings.extend(o.findings);
    r.blocked |= o.block;
    o.emit_text.chars().count()
}

/// `s` fed to one inspector for `c` in chunks of `n` chars.
pub fn run_ctx(f: &DlpFactory, c: &InspectCtx, s: &str, n: usize) -> Run {
    let mut insp = f.create(c).expect("inspector");
    let mut r = Run::default();
    let cs: Vec<char> = s.chars().collect();
    let (mut fed, mut out) = (0, 0);
    for ch in cs.chunks(n) {
        out += collect(&mut r, insp.feed(&ch.iter().collect::<String>()));
        if r.blocked {
            return r;
        }
        fed += ch.len();
        r.held = r.held.max(fed.saturating_sub(out));
    }
    collect(&mut r, insp.finish());
    r
}

pub fn run(f: &DlpFactory, s: &str, n: usize) -> Run {
    run_ctx(f, &ctx(), s, n)
}

/// Whole-text result, asserted identical for several chunk sizes.
pub fn run_all(f: &DlpFactory, s: &str) -> Run {
    let whole = run(f, s, s.chars().count().max(1));
    for n in [1, 2, 3, 7, 16, 64, 700] {
        let r = run(f, s, n);
        assert_eq!(r.blocked, whole.blocked, "chunk {n}: {s:?}");
        assert_eq!(r.text, whole.text, "text differs, chunk {n}: {s:?}");
    }
    whole
}

pub fn base32(data: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    for c in data.chunks(5) {
        let mut b = [0u8; 8];
        b[3..3 + c.len()].copy_from_slice(c);
        let v = u64::from_be_bytes(b);
        let n = (c.len() * 8).div_ceil(5);
        for i in 0..8 {
            if i < n {
                out.push(A[(v >> (35 - 5 * i)) as usize & 31] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Ascii85 with its `<~` `~>` marks.
pub fn ascii85(data: &[u8]) -> String {
    let mut out = String::from("<~");
    for c in data.chunks(4) {
        let mut b = [0u8; 4];
        b[..c.len()].copy_from_slice(c);
        let mut v = u32::from_be_bytes(b);
        if v == 0 && c.len() == 4 {
            out.push('z');
            continue;
        }
        let mut g = [0u8; 5];
        for x in g.iter_mut().rev() {
            *x = (v % 85) as u8 + b'!';
            v /= 85;
        }
        out.extend(g[..=c.len()].iter().map(|&x| x as char));
    }
    out + "~>"
}

/// Every byte escaped.
pub fn percent(s: &str) -> String {
    s.bytes().map(|b| format!("%{b:02X}")).collect()
}

pub fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            c => c,
        })
        .collect()
}

/// Seeded pseudo-random numbers.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    pub fn string(&mut self, alphabet: &[u8], len: usize) -> String {
        (0..len)
            .map(|_| alphabet[self.below(alphabet.len())] as char)
            .collect()
    }

    pub fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }
}
