//! Deterministic mutation harness over every parser and decoder of the
//! crate (no models needed).
//!
//! Seeds: the fixtures under `tests/fixtures` and files built with the
//! test builders (`tests/common/docs.rs`, `tests/build/*.rs`), one or more
//! per format. A case is `<format>#<seed>/<case>`: its mutations come from
//! a PRNG seeded with that identifier only, so any case can be replayed on
//! its own (`SHIELD_MUTATION_ONLY=<id>`). Mutations: bit flips, random
//! bytes, truncation, integer fields set to extremes (1, 2, 4, 8 bytes,
//! both byte orders), ASCII numbers set to extremes, blocks removed,
//! duplicated or repeated, splices with another seed of the same format,
//! format tokens inserted. Container seeds are also mutated from the
//! inside (one ZIP entry, one compound-file stream, a PDF content stream,
//! a picture inside a DOCX) and wrapped again, so that the inner parsers
//! see damaged data behind an intact container.
//!
//! Each case runs on its own thread named after the case, with a small
//! stack ([`STACK`]; Shield's inspection threads have 2 MiB): a panic
//! names the case, and so does the runtime's message for a stack overflow
//! (which aborts the process). The pipeline is the production one minus
//! the models: images go through [`crate::image::prepare`] (decode,
//! normalise, re-encode, decode again), documents through the document
//! pipeline with that image preparation standing in for OCR of embedded
//! pictures, audio through [`crate::audio::prepare`] (decode, analysis,
//! 16 kHz resampling, WAV). A case must end within the inspection deadline
//! plus the grace the proxy waits ([`DEADLINE`], [`GRACE`]).
//!
//! The short run is part of the normal suite. The long run is
//! `cargo test -p shield-media --lib mutation_long -- --ignored --nocapture`
//! with `SHIELD_MUTATION_CASES` cases per seed (default 4000),
//! `SHIELD_MUTATION_FORMATS` (comma-separated filter),
//! `SHIELD_MUTATION_THREADS` (default 3) and `SHIELD_MUTATION_OUT`
//! (directory for failing inputs). Failing inputs found so far are kept
//! in `tests/fixtures/mutation` and replayed by
//! `mutation_regressions_stay_fixed`.

use super::email::tests::{msg, ole};
use super::metafile::tests::build as metafiles;
use super::tests::docs;
use super::tests_pictures::images;

use std::collections::BTreeMap;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use image::ImageEncoder as _;

use super::DocumentConfig;
use crate::config::ImageConfig;
use crate::deadline::Deadline;
use crate::{
    Forward, Inspected, MediaError, MediaInput, MediaKind, Severity, Stats, TextChunk, TextSource,
};

/// Stack of a case thread (Shield's blocking threads have 2 MiB).
const STACK: usize = 1024 * 1024;
/// Inspection deadline of a case.
const DEADLINE: Duration = Duration::from_secs(10);
/// How long past the deadline a case may run (the proxy's grace).
const GRACE: Duration = Duration::from_secs(2);

type Wrap = Arc<dyn Fn(&[u8]) -> Vec<u8> + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    Image,
    Audio,
    Document,
}

#[derive(Clone)]
struct Seed {
    format: &'static str,
    target: Target,
    bytes: Vec<u8>,
    /// Applied after mutating (`bytes` is then an inner part).
    wrap: Option<Wrap>,
}

fn seed(format: &'static str, target: Target, bytes: Vec<u8>) -> Seed {
    Seed {
        format,
        target,
        bytes,
        wrap: None,
    }
}

fn wrapped(format: &'static str, target: Target, bytes: Vec<u8>, wrap: Wrap) -> Seed {
    Seed {
        format,
        target,
        bytes,
        wrap: Some(wrap),
    }
}

// ------------------------------------------------------------ PRNG

/// SplitMix64.
struct Rng(u64);

impl Rng {
    fn for_case(id: &str) -> Self {
        // FNV-1a of the identifier: stable across runs and platforms.
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for b in id.bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        Self(h)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    /// Small sizes more often than large ones.
    fn len(&mut self, max: usize) -> usize {
        let cap = match self.below(4) {
            0 => 4,
            1 => 64,
            2 => 1024,
            _ => max,
        };
        1 + self.below(cap.min(max).max(1))
    }
}

// ------------------------------------------------------------ mutations

const TOKENS: &[&[u8]] = &[
    b"<<",
    b">>",
    b"[",
    b"]",
    b"(",
    b")",
    b"/",
    b" 0 R",
    b"obj",
    b"endobj",
    b"stream\n",
    b"endstream",
    b"xref",
    b"trailer",
    b"%%EOF",
    b"startxref",
    b"/Kids",
    b"/Parent",
    b"/Prev",
    b"/XRefStm",
    b"/ObjStm",
    b"/Filter",
    b"/FlateDecode",
    b"/ASCIIHexDecode",
    b"/LZWDecode",
    b"/DecodeParms",
    b"/Predictor 15",
    b"/Length",
    b"/Type /Pages",
    b"/Resources",
    b"/XObject",
    b"/Form",
    b"Do",
    b"BT",
    b"ET",
    b"Tj",
    b"TJ",
    b"Tf",
    b"Tz",
    b"Tr",
    b"cm",
    b"q",
    b"Q",
    b"BI",
    b"ID",
    b"EI",
    b"BDC",
    b"EMC",
    b"re W n",
    b"\\",
    b"{",
    b"}",
    b"\\bin",
    b"\\object",
    b"\\objdata",
    b"\\pict",
    b"\\u-1?",
    b"\\'ff",
    b"<w:t>",
    b"</w:t>",
    b"<w:p>",
    b"</w:p>",
    b"<!DOCTYPE x [<!ENTITY e \"x\">]>",
    b"&e;",
    b"&#",
    b"&#x10FFFF;",
    b"<![CDATA[",
    b"]]>",
    b"<!--",
    b"-->",
    b"<?xml",
    b"xmlns:a=\"",
    b"=\"",
    b"\"",
    b"PK\x03\x04",
    b"PK\x01\x02",
    b"PK\x05\x06",
    b"PK\x06\x06",
    b"PK\x06\x07",
    b"\xFF\xFE",
    b"\xFE\xFF",
    b"\xEF\xBB\xBF",
    b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1",
    b"\x89PNG\r\n\x1a\n",
    b"\xFF\xD8\xFF",
    b"\xFF\xDA",
    b"\xFF\xC2",
    b"GIF89a",
    b"RIFF",
    b"WEBP",
    b"VP8L",
    b"VP8X",
    b"ANIM",
    b"ANMF",
    b"II*\0",
    b"MM\0*",
    b"IDAT",
    b"fdAT",
    b"fcTL",
    b"acTL",
    b"zTXt",
    b"iTXt",
    b"eXIf",
    b"ID3",
    b"fLaC",
    b"OggS",
    b"moov",
    b"trak",
    b"mdia",
    b"stsd",
    b"stsz",
    b"stco",
    b"co64",
    b"mdat",
    b"udta",
    b"ilst",
    b"data",
    b"LIST",
    b"INFO",
    b"fmt ",
    b"\r\n\r\n",
    b"\r\n--b\r\n",
    b"Content-Type: multipart/mixed; boundary=b\r\n",
    b"Content-Transfer-Encoding: base64\r\n",
    b"=?utf-8?B?SWdub3Jl?=",
    b"=?utf-8?Q?=41?=",
    b"99999999999999999999",
    b"-1",
    b"4294967295",
    b"2147483648",
    b"1e308",
    b"\xED\x95\x9C",
    b"\0\0\0\0",
    b"\xFF\xFF\xFF\xFF",
];

const EXTREMES: &[u64] = &[
    0,
    1,
    2,
    0x7F,
    0x80,
    0xFF,
    0x7FFF,
    0x8000,
    0xFFFF,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFFE,
    0xFFFF_FFFF,
    0x1_0000_0000,
    0x7FFF_FFFF_FFFF_FFFF,
    u64::MAX,
];

const NUMBERS: &[&[u8]] = &[
    b"0",
    b"-1",
    b"1",
    b"65535",
    b"65536",
    b"2147483647",
    b"2147483648",
    b"4294967295",
    b"4294967296",
    b"99999999999999999999",
    b"-99999999999",
    b"1e38",
    b"0.0000001",
    b"NaN",
];

/// One random mutation of `b`; `other` is another seed of the format.
fn mutate_once(b: &mut Vec<u8>, other: &[u8], r: &mut Rng) {
    if b.is_empty() {
        b.extend_from_slice(TOKENS[r.below(TOKENS.len())]);
        return;
    }
    let pos = r.below(b.len());
    match r.below(12) {
        0 => b[pos] ^= 1 << r.below(8),
        1 => {
            for _ in 0..1 + r.below(8) {
                let p = r.below(b.len());
                b[p] = r.next() as u8;
            }
        }
        2 => b.truncate(pos.max(1)),
        3 => {
            // An integer field set to an extreme value.
            let width = [1usize, 2, 4, 8][r.below(4)];
            if pos + width <= b.len() {
                let v = match r.below(4) {
                    0 => b.len() as u64,
                    1 => (b.len() as u64).wrapping_sub(pos as u64),
                    _ => EXTREMES[r.below(EXTREMES.len())],
                };
                let bytes = if r.below(2) == 0 {
                    v.to_le_bytes()
                } else {
                    (v << (64 - 8 * width as u32).min(63)).to_be_bytes()
                };
                b[pos..pos + width].copy_from_slice(&bytes[..width]);
            }
        }
        4 => {
            let len = r.len(b.len() - pos);
            b.drain(pos..pos + len);
        }
        5 => {
            // Duplicate a block (possibly many times).
            let from = r.below(b.len());
            let len = r.len(b.len() - from).min(4096);
            let chunk = b[from..from + len].to_vec();
            let times = if r.below(4) == 0 { 1 + r.below(64) } else { 1 };
            let mut ins = Vec::with_capacity(len * times);
            for _ in 0..times {
                ins.extend_from_slice(&chunk);
            }
            b.splice(pos..pos, ins);
        }
        6 => {
            // Splice: our prefix, the other seed's suffix.
            if !other.is_empty() {
                let cut = r.below(other.len());
                b.truncate(pos);
                b.extend_from_slice(&other[cut..]);
            }
        }
        7 => {
            let t = TOKENS[r.below(TOKENS.len())];
            b.splice(pos..pos, t.iter().copied());
        }
        8 => {
            // An ASCII number set to an extreme.
            let start = (pos..b.len()).find(|&i| b[i].is_ascii_digit());
            if let Some(s) = start {
                let mut e = s;
                while e < b.len() && b[e].is_ascii_digit() {
                    e += 1;
                }
                let n = NUMBERS[r.below(NUMBERS.len())];
                b.splice(s..e, n.iter().copied());
            }
        }
        9 => {
            // Swap two blocks.
            let len = r.len(b.len() / 2 + 1).min(b.len() / 2);
            if len > 0 {
                let a = r.below(b.len() - len + 1);
                let c = r.below(b.len() - len + 1);
                if a + len <= c || c + len <= a {
                    for i in 0..len {
                        b.swap(a + i, c + i);
                    }
                }
            }
        }
        10 => {
            // Copy a block of the other seed over ours.
            if !other.is_empty() {
                let from = r.below(other.len());
                let len = r.len(other.len() - from).min(b.len() - pos);
                b[pos..pos + len].copy_from_slice(&other[from..from + len]);
            }
        }
        _ => {
            // Fill a block with one byte.
            let len = r.len(b.len() - pos).min(4096);
            let v = [0u8, 0xFF, b' ', b'(', b'<', b'['][r.below(6)];
            b[pos..pos + len].fill(v);
        }
    }
}

fn mutate(seed: &[u8], other: &[u8], r: &mut Rng) -> Vec<u8> {
    let mut b = seed.to_vec();
    let n = 1 + r.below(4);
    for _ in 0..n {
        mutate_once(&mut b, other, r);
    }
    b
}

// ------------------------------------------------------------ pipelines

/// Image preparation standing in for OCR of document pictures.
fn fake_ocr(bytes: &[u8], page: Option<u32>, d: Deadline) -> Result<Inspected, MediaError> {
    let p = crate::image::prepare(bytes, None, None, &ImageConfig::default(), d)?;
    Ok(Inspected {
        kind: MediaKind::Image,
        extracted_text: vec![TextChunk {
            text: "picture".into(),
            source: TextSource::Ocr {
                pass: crate::OcrPass::Base,
                frame: 0,
                page,
                background: crate::Background::White,
                bbox: [0, 0, 1, 1],
            },
            confidence: 0.9,
        }],
        forward: p.forward,
        signals: p.signals,
        stats: Stats::default(),
    })
}

/// What a case produced (`Ok`: inspected; `Err`: refused).
type Outcome = Result<(), String>;

fn run_target(target: Target, bytes: Vec<u8>) -> Outcome {
    let deadline = Deadline::after(DEADLINE);
    match target {
        Target::Image => {
            let p = crate::image::prepare(&bytes, None, None, &ImageConfig::default(), deadline)
                .map_err(|e| e.code().to_string())?;
            if !matches!(p.forward, Forward::Bytes { .. }) {
                panic!("an image is forwarded as bytes");
            }
            Ok(())
        }
        Target::Audio => {
            let input = MediaInput {
                kind: MediaKind::Audio,
                declared_mime: None,
                filename: None,
                bytes,
            };
            let p = crate::audio::prepare(&crate::audio::AudioConfig::default(), &input, deadline)
                .map_err(|e| e.code().to_string())?;
            assert!(p.wav.len() >= 44, "forwarded WAV");
            Ok(())
        }
        Target::Document => {
            let input = MediaInput {
                kind: MediaKind::Document,
                declared_mime: None,
                filename: None,
                bytes,
            };
            let cfg = DocumentConfig::default();
            let r = super::inspect_with(&cfg, &ImageConfig::default(), &input, deadline, &fake_ocr)
                .map_err(|e| e.code().to_string())?;
            // Documents are forwarded as their inspected text only.
            let Forward::Text(t) = &r.forward else {
                panic!("a document is forwarded as text");
            };
            assert!(
                t.len() <= cfg.max_text_bytes + 1,
                "forwarded text over the limit"
            );
            let _ = r
                .signals
                .iter()
                .filter(|s| s.severity == Severity::High)
                .count();
            Ok(())
        }
    }
}

#[derive(Debug)]
enum Failure {
    Panic(String),
    Hang,
}

/// Runs one case on a named thread with a small stack; `Err` on a panic
/// or when it outlives the deadline plus the grace.
fn run_case(id: &str, target: Target, bytes: Vec<u8>) -> Result<(Outcome, Duration), Failure> {
    let (tx, rx) = mpsc::channel();
    let t0 = Instant::now();
    let spawned = std::thread::Builder::new()
        .name(id.to_string())
        .stack_size(STACK)
        .spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_target(target, bytes)
            }));
            let _ = tx.send(r);
        })
        .expect("spawn");
    match rx.recv_timeout(DEADLINE + GRACE) {
        Ok(Ok(outcome)) => {
            let _ = spawned.join();
            Ok((outcome, t0.elapsed()))
        }
        Ok(Err(p)) => {
            let _ = spawned.join();
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default();
            Err(Failure::Panic(msg))
        }
        // The thread is left running (it cannot be stopped).
        Err(_) => Err(Failure::Hang),
    }
}

// ------------------------------------------------------------ seeds

fn fixture(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    std::fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Entries of a ZIP archive (stored or deflated), in order.
fn unzip(z: &[u8]) -> Vec<(String, Vec<u8>)> {
    let le16 = |p: usize| u16::from_le_bytes([z[p], z[p + 1]]) as usize;
    let le32 = |p: usize| u32::from_le_bytes([z[p], z[p + 1], z[p + 2], z[p + 3]]) as usize;
    let eocd = (0..=z.len() - 22)
        .rev()
        .find(|&p| z[p..].starts_with(b"PK\x05\x06"))
        .expect("eocd");
    let n = le16(eocd + 10);
    let mut p = le32(eocd + 16);
    let mut out = Vec::new();
    for _ in 0..n {
        let method = le16(p + 10);
        let csize = le32(p + 20);
        let nlen = le16(p + 28);
        let xlen = le16(p + 30);
        let clen = le16(p + 32);
        let off = le32(p + 42);
        let name = String::from_utf8_lossy(&z[p + 46..p + 46 + nlen]).into_owned();
        let data_at = off + 30 + le16(off + 26) + le16(off + 28);
        let raw = &z[data_at..data_at + csize];
        let data = match method {
            0 => raw.to_vec(),
            _ => miniz_oxide::inflate::decompress_to_vec(raw).expect("inflate"),
        };
        out.push((name, data));
        p += 46 + nlen + xlen + clen;
    }
    out
}

fn rezip(entries: &[(String, Vec<u8>)]) -> Vec<u8> {
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(n, d)| (n.as_str(), d.as_slice()))
        .collect();
    docs::zip(&refs)
}

/// Seeds that mutate one entry of `z` (each XML / binary part of note).
fn zip_inner(format: &'static str, z: &[u8], out: &mut Vec<Seed>) {
    let entries = unzip(z);
    for (i, (name, data)) in entries.iter().enumerate() {
        if data.len() < 16 || name.ends_with(".rels") && i > 2 {
            continue;
        }
        let rest = entries.clone();
        let wrap: Wrap = Arc::new(move |b: &[u8]| {
            let mut e = rest.clone();
            e[i].1 = b.to_vec();
            rezip(&e)
        });
        out.push(wrapped(format, Target::Document, data.clone(), wrap));
    }
}

/// Streams of a compound file (`/path`, data).
fn cfb_streams(b: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut cf = cfb::CompoundFile::open(std::io::Cursor::new(b)).expect("cfb");
    let paths: Vec<PathBuf> = cf
        .walk()
        .filter(|e| e.is_stream())
        .map(|e| e.path().to_path_buf())
        .collect();
    let mut out = Vec::new();
    for p in paths {
        let mut data = Vec::new();
        cf.open_stream(&p)
            .expect("stream")
            .read_to_end(&mut data)
            .expect("read");
        out.push((p.to_string_lossy().into_owned(), data));
    }
    out
}

/// Seeds that mutate one stream of a compound file.
fn cfb_inner(format: &'static str, b: &[u8], out: &mut Vec<Seed>) {
    let streams = cfb_streams(b);
    for (i, (_, data)) in streams.iter().enumerate() {
        if data.len() < 8 {
            continue;
        }
        let rest = streams.clone();
        let wrap: Wrap = Arc::new(move |m: &[u8]| {
            let mut s = rest.clone();
            s[i].1 = m.to_vec();
            let refs: Vec<(&str, Vec<u8>)> =
                s.iter().map(|(p, d)| (p.as_str(), d.clone())).collect();
            ole::cfb_file(&refs)
        });
        out.push(wrapped(format, Target::Document, data.clone(), wrap));
    }
}

fn png_rgba(w: u32, h: u32, f: impl Fn(u32, u32) -> [u8; 4]) -> Vec<u8> {
    let img = image::RgbaImage::from_fn(w, h, |x, y| image::Rgba(f(x, y)));
    let mut out = Vec::new();
    image::codecs::png::PngEncoder::new(&mut out)
        .write_image(img.as_raw(), w, h, image::ExtendedColorType::Rgba8)
        .expect("png");
    out
}

fn png_chunk(ty: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut c = (data.len() as u32).to_be_bytes().to_vec();
    c.extend_from_slice(ty);
    c.extend_from_slice(data);
    let mut h = crc32fast::Hasher::new();
    h.update(ty);
    h.update(data);
    c.extend_from_slice(&h.finalize().to_be_bytes());
    c
}

/// A PNG with text chunks, and an APNG of two frames.
fn png_seeds() -> Vec<Vec<u8>> {
    let base = png_rgba(40, 24, |x, y| {
        [
            (x * 6) as u8,
            (y * 10) as u8,
            128,
            if x > 30 { 0 } else { 255 },
        ]
    });
    let iend = base.len() - 12;
    let mut with_text = base[..iend].to_vec();
    with_text.extend(png_chunk(b"tEXt", b"Comment\0note text"));
    let mut z = b"Description\0\0".to_vec();
    z.extend(miniz_oxide::deflate::compress_to_vec_zlib(
        b"zipped text",
        6,
    ));
    with_text.extend(png_chunk(b"zTXt", &z));
    let mut i = b"XML:com.adobe.xmp\0\x01\0\0\0".to_vec();
    i.extend(miniz_oxide::deflate::compress_to_vec_zlib(
        b"<x:xmpmeta><rdf:li>xmp &amp; text</rdf:li></x:xmpmeta>",
        6,
    ));
    with_text.extend(png_chunk(b"iTXt", &i));
    with_text.extend(png_chunk(b"eXIf", &exif_tiff()));
    with_text.extend_from_slice(&base[iend..]);

    // APNG: IHDR, acTL, fcTL 0, IDAT (default image = frame 0), fcTL 1, fdAT.
    let (w, h) = (16u32, 8u32);
    let raw: Vec<u8> = (0..h)
        .flat_map(|y| {
            std::iter::once(0u8)
                .chain((0..w).flat_map(move |x| [(x * 16) as u8, (y * 30) as u8, 9]))
        })
        .collect();
    let idat = miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6);
    let mut ihdr = w.to_be_bytes().to_vec();
    ihdr.extend(h.to_be_bytes());
    ihdr.extend([8, 2, 0, 0, 0]);
    let fctl = |seq: u32| {
        let mut f = seq.to_be_bytes().to_vec();
        f.extend(w.to_be_bytes());
        f.extend(h.to_be_bytes());
        f.extend(0u32.to_be_bytes());
        f.extend(0u32.to_be_bytes());
        f.extend([0, 1, 0, 10, 0, 0]);
        f
    };
    let mut apng = b"\x89PNG\r\n\x1a\n".to_vec();
    apng.extend(png_chunk(b"IHDR", &ihdr));
    let mut actl = 2u32.to_be_bytes().to_vec();
    actl.extend(0u32.to_be_bytes());
    apng.extend(png_chunk(b"acTL", &actl));
    apng.extend(png_chunk(b"fcTL", &fctl(0)));
    apng.extend(png_chunk(b"IDAT", &idat));
    apng.extend(png_chunk(b"fcTL", &fctl(1)));
    let mut fdat = 2u32.to_be_bytes().to_vec();
    fdat.extend(&idat);
    apng.extend(png_chunk(b"fdAT", &fdat));
    apng.extend(png_chunk(b"IEND", b""));
    vec![with_text, apng]
}

/// A TIFF / EXIF block with text entries.
fn exif_tiff() -> Vec<u8> {
    let mut t = b"II*\0".to_vec();
    t.extend(8u32.to_le_bytes());
    let text = b"exif description text\0";
    let n = 3u16;
    let data_at = 8 + 2 + u32::from(n) * 12 + 4;
    t.extend(n.to_le_bytes());
    for (tag, ty, count, val) in [
        (0x010Eu16, 2u16, text.len() as u32, data_at),
        (0x0112, 3, 1, 6),
        (0x8769, 4, 1, 0),
    ] {
        t.extend(tag.to_le_bytes());
        t.extend(ty.to_le_bytes());
        t.extend(count.to_le_bytes());
        t.extend(val.to_le_bytes());
    }
    t.extend(0u32.to_le_bytes());
    t.extend(text);
    t
}

fn jpeg_seeds() -> Vec<Vec<u8>> {
    let img = image::RgbImage::from_fn(48, 32, |x, y| {
        image::Rgb([(x * 5) as u8, (y * 8) as u8, 77])
    });
    let mut j = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut j, 80)
        .write_image(img.as_raw(), 48, 32, image::ExtendedColorType::Rgb8)
        .expect("jpeg");
    let mut out = j[..2].to_vec();
    let mut seg = b"Exif\0\0".to_vec();
    seg.extend(exif_tiff());
    out.extend([0xFF, 0xE1]);
    out.extend(((seg.len() + 2) as u16).to_be_bytes());
    out.extend(&seg);
    let com = b"jpeg comment text";
    out.extend([0xFF, 0xFE]);
    out.extend(((com.len() + 2) as u16).to_be_bytes());
    out.extend(com);
    out.extend(&j[2..]);
    let gray = image::GrayImage::from_fn(33, 17, |x, y| image::Luma([((x ^ y) * 7) as u8]));
    let mut g = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut g, 60)
        .write_image(gray.as_raw(), 33, 17, image::ExtendedColorType::L8)
        .expect("jpeg");
    vec![out, g]
}

fn gif_seed() -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = image::codecs::gif::GifEncoder::new(&mut out);
        let frames: Vec<image::Frame> = (0..3u8)
            .map(|k| {
                image::Frame::new(image::RgbaImage::from_fn(20, 12, move |x, y| {
                    image::Rgba([x as u8 * 12, y as u8 * 20, k * 80, 255])
                }))
            })
            .collect();
        enc.encode_frames(frames).expect("gif");
    }
    out
}

fn webp_seed() -> Vec<u8> {
    let img = image::RgbaImage::from_fn(24, 16, |x, y| {
        image::Rgba([x as u8 * 10, y as u8 * 15, 3, 200])
    });
    let mut out = Vec::new();
    image::codecs::webp::WebPEncoder::new_lossless(&mut out)
        .write_image(img.as_raw(), 24, 16, image::ExtendedColorType::Rgba8)
        .expect("webp");
    out
}

fn bmp_seed() -> Vec<u8> {
    let img = image::RgbImage::from_fn(17, 9, |x, y| image::Rgb([x as u8 * 15, y as u8 * 28, 1]));
    let mut out = Vec::new();
    image::codecs::bmp::BmpEncoder::new(&mut out)
        .write_image(img.as_raw(), 17, 9, image::ExtendedColorType::Rgb8)
        .expect("bmp");
    out
}

fn tiff_seeds() -> Vec<Vec<u8>> {
    let px = |w: u32, h: u32| -> Vec<u8> { (0..w * h * 3).map(|i| (i * 7) as u8).collect() };
    let multi = images::tiff_rgb(&[(16, 8, px(16, 8)), (8, 8, px(8, 8))]);
    let compressed = |c: tiff::encoder::Compression| {
        let mut out = std::io::Cursor::new(Vec::new());
        {
            let mut enc = tiff::encoder::TiffEncoder::new(&mut out)
                .expect("tiff")
                .with_compression(c);
            enc.write_image::<tiff::encoder::colortype::RGB8>(16, 12, &px(16, 12))
                .expect("rgb page");
            enc.write_image::<tiff::encoder::colortype::Gray8>(
                20,
                6,
                &(0..120).map(|i| (i * 3) as u8).collect::<Vec<_>>(),
            )
            .expect("gray page");
        }
        out.into_inner()
    };
    vec![
        multi,
        compressed(tiff::encoder::Compression::Lzw),
        compressed(tiff::encoder::Compression::Deflate(
            tiff::encoder::DeflateLevel::Balanced,
        )),
    ]
}

fn pdf_text_seed() -> Vec<u8> {
    let c1 = format!(
        "BT /F1 12 Tf 72 700 Td (Hello) Tj ET BT /F2 12 Tf 3 Tr 72 600 Td {} Tj ET q 0 0 10 10 re W n 1 g 0 0 5 5 re f Q /OC /L BDC EMC BT [1 (a) -300 (b)] TJ ET BI /W 2 /H 2 /CS /G /BPC 8 ID \0\0\0\0 EI /P <</ActualText (x)>> BDC EMC",
        docs::cids(1..=4)
    );
    docs::pdf_pages(
        &[
            c1.as_bytes(),
            b"BT /F1 9 Tf 10 10 Td (two) ' 0.5 Tz (three) \" ET",
        ],
        "한국어문",
    )
}

/// A PDF with annotations, a form field, bookmarks, Info, XMP, an
/// optional-content layer, a form XObject and a Flate image.
fn pdf_rich_seed() -> Vec<u8> {
    let mut p = docs::Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let f1 = p.add(docs::HELVETICA);
    let ocg = p.add("<< /Type /OCG /Name (Layer) >>");
    let form = p.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 100 100] /Resources << /Font << /F1 3 0 R >> >>",
        b"BT /F1 10 Tf 5 5 Td (form text) Tj ET",
    );
    let img_data: Vec<u8> = (0..32 * 32).map(|i| (i % 251) as u8).collect();
    let img = p.flate(
        "/Type /XObject /Subtype /Image /Width 32 /Height 32 /ColorSpace /DeviceGray /BitsPerComponent 8",
        &img_data,
    );
    let content = b"BT /F1 12 Tf 72 700 Td (Body text) Tj ET /OC /MC0 BDC BT /F1 12 Tf 72 650 Td (layer text) Tj ET EMC q 100 0 0 100 50 50 cm /Fm1 Do Q q 64 0 0 64 300 300 cm /Im1 Do Q";
    let cs = p.flate("", content);
    let ap = p.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 50 20]",
        b"BT /F1 8 Tf 2 2 Td (appearance) Tj ET",
    );
    let annot = p.add(format!(
        "<< /Type /Annot /Subtype /Text /Rect [10 10 50 50] /Contents (note text) /RC (<body><p>rich text</p></body>) /F 2 /AP << /N {ap} 0 R >> >>"
    ));
    let link = p.add("<< /Type /Annot /Subtype /Link /Rect [0 0 5 5] /A << /S /URI /URI (https://example.com) >> >>");
    let page = p.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /CropBox [0 0 600 780] /Resources << /Font << /F1 {f1} 0 R >> /XObject << /Fm1 {form} 0 R /Im1 {img} 0 R >> /Properties << /MC0 {ocg} 0 R >> >> /Contents {cs} 0 R /Annots [{annot} 0 R {link} 0 R] >>"
    ));
    p.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    let field = p.add("<< /FT /Tx /T (name) /TU (tooltip) /V (field value) /Kids [] >>");
    let o2 = p.reserve();
    let outlines = p.reserve();
    let o1 = p.add(format!(
        "<< /Title (Chapter one) /Parent {outlines} 0 R /Next {o2} 0 R /First {o2} 0 R >>"
    ));
    p.set(o2, format!("<< /Title (Section) /Parent {o1} 0 R >>"));
    p.set(outlines, format!("<< /Type /Outlines /First {o1} 0 R >>"));
    let xmp = p.stream(
        "/Type /Metadata /Subtype /XML",
        b"<x:xmpmeta xmlns:x='adobe:ns:meta/'><rdf:RDF><rdf:Description><dc:title>xmp title</dc:title></rdf:Description></rdf:RDF></x:xmpmeta>",
    );
    p.set(
        catalog,
        format!(
            "<< /Type /Catalog /Pages {pages} 0 R /AcroForm << /Fields [{field} 0 R] >> /Outlines {outlines} 0 R /Metadata {xmp} 0 R /OCProperties << /OCGs [{ocg} 0 R] /D << /OFF [{ocg} 0 R] >> >> >>"
        ),
    );
    let info = p.add("<< /Title (info title) /Author (author) >>");
    let base = p.finish(catalog, Some(info));
    docs::incremental_update(
        &base,
        &[(info, b"<< /Title (new title) >>".to_vec())],
        catalog,
        p_len(&base),
    )
}

/// `/Size` for an update of `base` (objects + 1).
fn p_len(base: &[u8]) -> u32 {
    let s = String::from_utf8_lossy(base);
    s.rfind("/Size ")
        .and_then(|i| s[i + 6..].split_whitespace().next()?.parse().ok())
        .unwrap_or(1)
}

/// A PDF whose objects sit in an object stream behind a cross-reference
/// stream.
fn pdf_objstm_seed() -> Vec<u8> {
    let objs = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ];
    let mut head = String::new();
    let mut body = String::new();
    for (i, o) in objs.iter().enumerate() {
        head.push_str(&format!("{} {} ", i + 1, body.len()));
        body.push_str(o);
        body.push(' ');
    }
    let first = head.len();
    let stm = format!("{head}{body}");
    let z = miniz_oxide::deflate::compress_to_vec_zlib(stm.as_bytes(), 6);
    let mut out = b"%PDF-1.5\n".to_vec();
    let content = b"BT /F1 12 Tf 10 100 Td (object stream text) Tj ET";
    let off5 = out.len();
    out.extend(format!("5 0 obj\n<< /Length {} >>\nstream\n", content.len()).as_bytes());
    out.extend(content);
    out.extend(b"\nendstream\nendobj\n");
    let off6 = out.len();
    out.extend(
        format!(
            "6 0 obj\n<< /Type /ObjStm /N {} /First {first} /Filter /FlateDecode /Length {} >>\nstream\n",
            objs.len(),
            z.len()
        )
        .as_bytes(),
    );
    out.extend(&z);
    out.extend(b"\nendstream\nendobj\n");
    let off7 = out.len();
    // xref stream rows: type (1), field 2 (4 bytes), field 3 (2 bytes).
    let mut rows = Vec::new();
    let mut row = |t: u8, f2: u32, f3: u16| {
        rows.push(t);
        rows.extend(f2.to_be_bytes());
        rows.extend(f3.to_be_bytes());
    };
    row(0, 0, 0xFFFF);
    for i in 0..objs.len() {
        row(2, 6, i as u16);
    }
    row(1, off5 as u32, 0);
    row(1, off6 as u32, 0);
    row(1, off7 as u32, 0);
    let xz = miniz_oxide::deflate::compress_to_vec_zlib(&rows, 6);
    out.extend(
        format!(
            "7 0 obj\n<< /Type /XRef /Size 8 /W [1 4 2] /Root 1 0 R /Filter /FlateDecode /Length {} >>\nstream\n",
            xz.len()
        )
        .as_bytes(),
    );
    out.extend(&xz);
    out.extend(format!("\nendstream\nendobj\nstartxref\n{off7}\n%%EOF\n").as_bytes());
    out
}

/// A PDF with the structures whose limits are signalled: nested form
/// fields with choice options, direct and indirect bookmarks, an
/// annotation appearance with an unknown filter and an object stream
/// with an unknown filter.
fn pdf_limits_seed() -> Vec<u8> {
    let mut p = docs::Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let f1 = p.add(docs::HELVETICA);
    let cs = p.flate("", b"BT /F1 12 Tf 72 700 Td (Body) Tj ET");
    let ap = p.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 9 9] /Filter /UnknownDecode",
        b"xx",
    );
    let page = p.add(format!(
        "<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {f1} 0 R >> >> /Contents {cs} 0 R /Annots [<< /Subtype /Text /Contents (note) /AP << /N {ap} 0 R >> >>] >>"
    ));
    p.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    let o2 = p.reserve();
    let o1 = p.add(format!(
        "<< /Title (One) /First {o2} 0 R /Next << /Title (direct) /First << /Title (inner) >> >> >>"
    ));
    p.set(o2, "<< /Title (Two) >>");
    let outlines = p.add(format!("<< /First {o1} 0 R >>"));
    p.add(docs::stream_body(
        "/Type /ObjStm /N 2 /First 8 /Filter /UnknownDecode",
        b"9 0 10 4 1 2",
    ));
    p.set(
        catalog,
        format!(
            "<< /Type /Catalog /Pages {pages} 0 R /Outlines {outlines} 0 R /AcroForm << /Fields [<< /T (a) /Kids [<< /T (b) /Kids [<< /T (c) /V (v) >>] >>] >> << /FT /Ch /T (pick) /Opt [(x) [(e) (y)] (z)] >>] >> >>"
        ),
    );
    p.finish(catalog, None)
}

/// One page around a raw content stream (inner seed).
fn pdf_with_content(content: &[u8]) -> Vec<u8> {
    let mut p = docs::Pdf::new();
    let catalog = p.reserve();
    let pages = p.reserve();
    let f1 = p.add(docs::HELVETICA);
    let f2 = docs::korean_font(&mut p, "한국어문");
    let form = p.stream(
        "/Type /XObject /Subtype /Form /BBox [0 0 10 10]",
        b"BT (in form) Tj ET /Fm1 Do",
    );
    let cs = p.stream("", content);
    let page = p.add(format!("<< /Type /Page /Parent {pages} 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R >> /XObject << /Fm1 {form} 0 R >> >> /Contents {cs} 0 R >>"));
    p.set(
        pages,
        format!("<< /Type /Pages /Kids [{page} 0 R] /Count 1 >>"),
    );
    p.set(catalog, format!("<< /Type /Catalog /Pages {pages} 0 R >>"));
    p.finish(catalog, None)
}

/// A page that draws one image stream (inner seed: the image data).
fn pdf_with_image(dict: String) -> Wrap {
    Arc::new(move |data: &[u8]| {
        docs::scanned_pdf(&[(dict.clone(), data.to_vec())], "BT 3 Tr (layer) Tj ET")
    })
}

fn jbig2_mmr(w: u32, h: u32, g4: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut seg = |num: u32, kind: u8, data: &[u8]| {
        out.extend_from_slice(&num.to_be_bytes());
        out.extend_from_slice(&[kind, 0, 1]);
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    };
    let mut info: Vec<u8> = [w, h, 0, 0].iter().flat_map(|v| v.to_be_bytes()).collect();
    info.extend_from_slice(&[0, 0, 0]);
    seg(0, 48, &info);
    let mut region: Vec<u8> = [w, h, 0, 0].iter().flat_map(|v| v.to_be_bytes()).collect();
    region.extend_from_slice(&[0, 1]);
    region.extend_from_slice(g4);
    seg(1, 39, &region);
    seg(2, 49, &[]);
    out
}

fn docx_seed(picture: Option<&[u8]>) -> Vec<u8> {
    let body = format!(
        "{}<w:p><w:r><w:rPr><w:vanish/><w:color w:val=\"FFFFFF\"/><w:sz w:val=\"2\"/></w:rPr><w:t>hidden</w:t></w:r></w:p><mc:AlternateContent><mc:Choice>{}</mc:Choice><mc:Fallback>{}</mc:Fallback></mc:AlternateContent><w:tbl><w:tr><w:tc><w:tcPr><w:shd w:fill=\"000000\"/></w:tcPr>{}</w:tc></w:tr></w:tbl><w:p><w:r><w:fldChar w:fldCharType=\"begin\"/></w:r><w:r><w:instrText>HYPERLINK x</w:instrText></w:r><w:r><w:fldChar w:fldCharType=\"end\"/></w:r></w:p><w:p><w:del><w:r><w:delText>deleted</w:delText></w:r></w:del><w:r><w:drawing><wp:docPr descr=\"alt text\"/></w:drawing></w:r></w:p>",
        docs::w_p("body"),
        docs::w_p("choice"),
        docs::w_p("fallback"),
        docs::w_p("cell")
    );
    let w = docs::W_NS;
    let parts = vec![
        (
            "word/header1.xml",
            format!("<?xml version=\"1.0\"?><w:hdr xmlns:w=\"{w}\">{}</w:hdr>", docs::w_p("header")),
        ),
        (
            "word/comments.xml",
            format!("<?xml version=\"1.0\"?><w:comments xmlns:w=\"{w}\"><w:comment w:id=\"0\">{}</w:comment></w:comments>", docs::w_p("comment")),
        ),
        (
            "word/styles.xml",
            format!("<?xml version=\"1.0\"?><w:styles xmlns:w=\"{w}\"><w:style w:styleId=\"H\"><w:basedOn w:val=\"H2\"/><w:rPr><w:vanish/></w:rPr></w:style><w:style w:styleId=\"H2\"><w:basedOn w:val=\"H\"/></w:style></w:styles>"),
        ),
    ];
    let mut z = docs::docx(
        &body,
        &parts,
        &[
            ("rId1", "hyperlink", "https://example.com", true),
            ("rId2", "image", "media/image1.bin", false),
        ],
    );
    if let Some(pic) = picture {
        let mut e = unzip(&z);
        e.push(("word/media/image1.bin".into(), pic.to_vec()));
        z = rezip(&e);
    }
    z
}

fn xlsx_seed() -> Vec<u8> {
    let ct = docs::content_types(
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml",
        "xl/workbook.xml",
        "",
    );
    let s_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let r_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let wb = format!(
        r#"<?xml version="1.0"?><workbook xmlns="{s_ns}" xmlns:r="{r_ns}"><sheets><sheet name="A" sheetId="1" r:id="rId1"/><sheet name="B" sheetId="2" state="veryHidden" r:id="rId2"/></sheets><definedNames><definedName name="N" hidden="1">name text</definedName></definedNames></workbook>"#
    );
    let wb_rels = docs::rels(&[
        ("rId1", "worksheet", "worksheets/sheet1.xml", false),
        ("rId2", "worksheet", "worksheets/sheet2.xml", false),
        ("rId3", "sharedStrings", "sharedStrings.xml", false),
        ("rId4", "styles", "styles.xml", false),
    ]);
    let ss = format!(
        r#"<?xml version="1.0"?><sst xmlns="{s_ns}"><si><t>shared one</t></si><si><r><t>rich </t></r><r><t>two</t></r></si></sst>"#
    );
    let styles = format!(
        r#"<?xml version="1.0"?><styleSheet xmlns="{s_ns}"><numFmts><numFmt numFmtId="164" formatCode=";;;"/></numFmts><fonts><font><color rgb="FFFFFFFF"/></font></fonts><cellXfs><xf numFmtId="164" fontId="0"/></cellXfs></styleSheet>"#
    );
    let s1 = format!(
        r#"<?xml version="1.0"?><worksheet xmlns="{s_ns}"><cols><col min="2" max="2" hidden="1"/></cols><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1" s="0"><v>42</v></c><c r="C1"><f>cmd|' /C x'!A0</f><v>0</v></c></row><row r="2" hidden="1"><c r="A2" t="inlineStr"><is><t>inline</t></is></c></row></sheetData></worksheet>"#
    );
    let s2 = format!(
        r#"<?xml version="1.0"?><worksheet xmlns="{s_ns}"><sheetData><row r="1"><c r="XFD1048576" t="s"><v>1</v></c></row></sheetData></worksheet>"#
    );
    docs::zip(&[
        ("[Content_Types].xml", ct.as_bytes()),
        ("_rels/.rels", docs::root_rels("xl/workbook.xml").as_bytes()),
        ("xl/workbook.xml", wb.as_bytes()),
        ("xl/_rels/workbook.xml.rels", wb_rels.as_bytes()),
        ("xl/sharedStrings.xml", ss.as_bytes()),
        ("xl/styles.xml", styles.as_bytes()),
        ("xl/worksheets/sheet1.xml", s1.as_bytes()),
        ("xl/worksheets/sheet2.xml", s2.as_bytes()),
    ])
}

fn pptx_seed() -> Vec<u8> {
    let ct = docs::content_types(
        "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml",
        "ppt/presentation.xml",
        "",
    );
    let p_ns = "http://schemas.openxmlformats.org/presentationml/2006/main";
    let a_ns = "http://schemas.openxmlformats.org/drawingml/2006/main";
    let r_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
    let pres = format!(
        r#"<?xml version="1.0"?><p:presentation xmlns:p="{p_ns}" xmlns:r="{r_ns}"><p:sldIdLst><p:sldId id="256" r:id="rId1"/></p:sldIdLst><p:sldSz cx="9144000" cy="6858000"/></p:presentation>"#
    );
    let pres_rels = docs::rels(&[("rId1", "slide", "slides/slide1.xml", false)]);
    let slide = format!(
        r#"<?xml version="1.0"?><p:sld xmlns:p="{p_ns}" xmlns:a="{a_ns}" show="0"><p:cSld><p:spTree><p:sp><p:nvSpPr><p:cNvPr id="2" name="t" descr="alt"/></p:nvSpPr><p:spPr><a:xfrm><a:off x="-99999999" y="100"/><a:ext cx="1000" cy="1000"/></a:xfrm></p:spPr><p:txBody><a:p><a:r><a:rPr sz="100"/><a:t>slide text</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:sld>"#
    );
    let slide_rels = docs::rels(&[(
        "rId1",
        "notesSlide",
        "../notesSlides/notesSlide1.xml",
        false,
    )]);
    let notes = format!(
        r#"<?xml version="1.0"?><p:notes xmlns:p="{p_ns}" xmlns:a="{a_ns}"><p:cSld><p:spTree><p:sp><p:txBody><a:p><a:r><a:t>speaker notes</a:t></a:r></a:p></p:txBody></p:sp></p:spTree></p:cSld></p:notes>"#
    );
    docs::zip(&[
        ("[Content_Types].xml", ct.as_bytes()),
        (
            "_rels/.rels",
            docs::root_rels("ppt/presentation.xml").as_bytes(),
        ),
        ("ppt/presentation.xml", pres.as_bytes()),
        ("ppt/_rels/presentation.xml.rels", pres_rels.as_bytes()),
        ("ppt/slides/slide1.xml", slide.as_bytes()),
        ("ppt/slides/_rels/slide1.xml.rels", slide_rels.as_bytes()),
        ("ppt/notesSlides/notesSlide1.xml", notes.as_bytes()),
    ])
}

fn odf_seed(mime: &str, body: &str) -> Vec<u8> {
    let content = format!(
        r#"<?xml version="1.0"?><office:document-content xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0" xmlns:table="urn:oasis:names:tc:opendocument:xmlns:table:1.0" xmlns:draw="urn:oasis:names:tc:opendocument:xmlns:drawing:1.0" xmlns:presentation="urn:oasis:names:tc:opendocument:xmlns:presentation:1.0"><office:body>{body}</office:body></office:document-content>"#
    );
    docs::zip(&[
        ("mimetype", mime.as_bytes()),
        ("content.xml", content.as_bytes()),
        ("styles.xml", br##"<?xml version="1.0"?><office:document-styles xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:style="urn:oasis:names:tc:opendocument:xmlns:style:1.0" xmlns:fo="urn:oasis:names:tc:opendocument:xmlns:xsl-fo-compatible:1.0"><office:styles><style:style style:name="H"><style:text-properties text:display="none" fo:color="#ffffff"/></style:style></office:styles></office:document-styles>"##),
        ("meta.xml", br#"<?xml version="1.0"?><office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><office:meta><dc:title>ODF title</dc:title></office:meta></office:document-meta>"#),
    ])
}

fn eml_seed() -> Vec<u8> {
    let docx = docs::docx(&docs::w_p("attached docx text"), &[], &[]);
    let b64 = |b: &[u8]| -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for (i, c) in b.chunks(3).enumerate() {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            for k in 0..4 {
                if k <= c.len() {
                    s.push(A[(n >> (18 - 6 * k)) as usize & 63] as char);
                } else {
                    s.push('=');
                }
            }
            if i % 19 == 18 {
                s.push_str("\r\n");
            }
        }
        s
    };
    let png = png_rgba(30, 30, |x, _| [x as u8 * 8, 0, 0, 255]);
    format!(
        "From: =?utf-8?B?7ZWc6rWt?= <a@example.com>\r\nTo: b@example.com\r\nSubject: =?utf-8?Q?Report_=EA=B0=80?=\r\nDate: Mon, 1 Dec 2026 10:00:00 +0900\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\npreamble\r\n--outer\r\nContent-Type: multipart/alternative; boundary=\"alt\"\r\n\r\n--alt\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nPlain body =EA=B0=80 soft=\r\nbreak\r\n--alt\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><body><p>HTML body</p><div style=\"display:none\">hidden div</div></body></html>\r\n--alt--\r\n--outer\r\nContent-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document; name=\"a.docx\"\r\nContent-Disposition: attachment; filename=\"a.docx\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--outer\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n--outer\r\nContent-Type: message/rfc822\r\n\r\nFrom: c@example.com\r\nSubject: inner\r\nContent-Type: text/plain\r\n\r\ninner message body\r\n--outer--\r\n",
        b64(&docx),
        b64(&png)
    )
    .into_bytes()
}

fn emf_seed() -> Vec<u8> {
    let (info, bits) = metafiles::dib24(4, 4, &[30u8; 48]);
    let mut e = metafiles::Emf::new(400, 300);
    e.text_color(0x00FF_FFFF)
        .bk_color(0)
        .bk_mode(2)
        .map_mode(8)
        .window_ext(1000, 1000)
        .viewport_ext(400, 300)
        .font(1, 12, 0)
        .brush(2, 0x0000_0000)
        .rectangle(0, 0, 100, 100)
        .polygon16(3)
        .text_w(10, 10, "emf text")
        .glyphs(20, 20, &[1, 2, 3])
        .text_a(30, 30, b"ansi text")
        .polytext_w(&[(40, 40, "poly one"), (50, 50, "poly two")])
        .stretchdibits(0, 0, &info, &bits)
        .emf_plus(&[(
            0x401C,
            0,
            metafiles::Emf::plus_draw_string("plus text", 0xFF00_0000),
        )]);
    e.finish()
}

fn wmf_seed() -> Vec<u8> {
    let inner = {
        let mut e = metafiles::Emf::new(100, 100);
        e.text_w(1, 1, "nested emf");
        e.finish()
    };
    let dib = metafiles::packed_dib(4, 4, &[200u8; 48]);
    let mut w = metafiles::Wmf::new(1440, 1440);
    w.window(0, 0, 1440, 1440)
        .text_color(0x0000_0000)
        .bk_mode(1)
        .font(-200, 0)
        .textout(10, 10, b"wmf text")
        .exttextout(20, 20, b"ext text")
        .polygon(3)
        .stretchdib(&dib)
        .embedded_emf(&inner, 40);
    w.finish()
}

fn msg_seed() -> Vec<u8> {
    let inner = msg::Msg {
        subject: "inner message",
        plain: Some("inner body"),
        ..Default::default()
    };
    let m = msg::Msg {
        subject: "Subject line",
        from: ("Sender", "s@example.com"),
        recipients: vec![("To", "t@example.com", 1), ("Cc", "c@example.com", 2)],
        plain: Some("plain body"),
        html: Some(b"<html><body>html body</body></html>"),
        rtf: Some(b"{\\rtf1\\ansi rtf body}"),
        attachments: vec![
            msg::Att::File {
                name: "a.txt",
                mime: "text/plain",
                data: b"attached text".to_vec(),
            },
            msg::Att::File {
                name: "p.png",
                mime: "image/png",
                data: png_rgba(24, 24, |_, y| [0, y as u8 * 9, 0, 255]),
            },
            msg::Att::Message(Box::new(inner)),
            msg::Att::Link("\\\\server\\share\\x.doc"),
        ],
        ..Default::default()
    };
    msg::build(&m)
}

/// Recomputes the CRC of every complete PNG chunk (so that mutations
/// reach the chunk parsers instead of the checksum test).
fn png_fix_crc(b: &[u8]) -> Vec<u8> {
    let mut out = b.to_vec();
    let mut p = 8usize;
    while p + 12 <= out.len() {
        let len = u32::from_be_bytes([out[p], out[p + 1], out[p + 2], out[p + 3]]) as usize;
        let Some(end) = (p + 8).checked_add(len).filter(|&e| e + 4 <= out.len()) else {
            break;
        };
        let crc = crc32fast::hash(&out[p + 4..end]);
        out[end..end + 4].copy_from_slice(&crc.to_be_bytes());
        p = end + 4;
    }
    out
}

/// Recomputes the CRC of every complete Ogg page.
fn ogg_fix_crc(b: &[u8]) -> Vec<u8> {
    fn crc(data: &[u8]) -> u32 {
        let mut c = 0u32;
        for &x in data {
            c ^= u32::from(x) << 24;
            for _ in 0..8 {
                c = if c & 0x8000_0000 != 0 {
                    (c << 1) ^ 0x04C1_1DB7
                } else {
                    c << 1
                };
            }
        }
        c
    }
    let mut out = b.to_vec();
    let mut p = 0usize;
    while p + 27 <= out.len() && out[p..].starts_with(b"OggS") {
        let n = usize::from(out[p + 26]);
        let Some(seg) = out.get(p + 27..p + 27 + n) else {
            break;
        };
        let body: usize = seg.iter().map(|&x| usize::from(x)).sum();
        let end = p + 27 + n + body;
        if end > out.len() {
            break;
        }
        out[p + 22..p + 26].fill(0);
        let c = crc(&out[p..end]);
        out[p + 22..p + 26].copy_from_slice(&c.to_le_bytes());
        p = end;
    }
    out
}

/// Every seed, by format.
fn seeds() -> Vec<Seed> {
    use Target::*;
    let mut s = Vec::new();
    // Images.
    for b in png_seeds() {
        s.push(seed("png", Image, b.clone()));
        s.push(wrapped("png", Image, b, Arc::new(png_fix_crc)));
    }
    for b in jpeg_seeds() {
        s.push(seed("jpeg", Image, b));
    }
    s.push(seed("gif", Image, gif_seed()));
    s.push(seed("webp", Image, webp_seed()));
    s.push(seed("bmp", Image, bmp_seed()));
    for b in tiff_seeds() {
        s.push(seed("tiff", Image, b));
    }
    let g4 = fixture("en_injection.g4");
    s.push(seed("tiff", Image, tiff_g4(908, 216, &g4)));
    // Audio (fixtures).
    for (f, name) in [
        ("wav", "audio_en_injection.wav"),
        ("mp3", "audio_ko_injection.mp3"),
        ("mp3", "audio_ko_benign.mp3"),
        ("flac", "audio/en_injection.flac"),
        ("ogg", "audio/en_injection.ogg"),
        ("m4a", "audio/en_injection.m4a"),
        ("m4a", "audio/en_injection_alac.m4a"),
        ("m4a", "audio/en_injection_he.m4a"),
        ("aac", "audio/en_injection.aac"),
    ] {
        s.push(seed(f, Audio, fixture(name)));
    }
    s.push(seed("wav", Audio, wav_float_stereo()));
    s.push(wrapped(
        "ogg",
        Audio,
        fixture("audio/en_injection.ogg"),
        Arc::new(ogg_fix_crc),
    ));
    // PDF.
    s.push(seed("pdf", Document, pdf_text_seed()));
    s.push(seed("pdf", Document, pdf_rich_seed()));
    s.push(seed("pdf", Document, pdf_objstm_seed()));
    s.push(seed("pdf", Document, pdf_limits_seed()));
    s.push(wrapped(
        "pdf",
        Document,
        b"BT /F1 12 Tf 72 700 Td (Hello) Tj /F2 1 Tf <00010002> Tj 3 Tr (x) Tj ET q 1 0 0 1 0 0 cm /Fm1 Do Q BI /W 2 /H 2 /CS /G /BPC 8 /F /AHx ID 00ff00ff> EI".to_vec(),
        Arc::new(pdf_with_content),
    ));
    s.push(wrapped(
        "pdf",
        Document,
        docs::jpeg(32, 32),
        pdf_with_image(docs::jpeg_dict(32, 32)),
    ));
    s.push(wrapped(
        "pdf",
        Document,
        fixture("en_injection.jp2"),
        pdf_with_image(
            "/Type /XObject /Subtype /Image /Width 454 /Height 108 /Filter /JPXDecode".into(),
        ),
    ));
    s.push(wrapped(
        "pdf",
        Document,
        g4.clone(),
        pdf_with_image("/Type /XObject /Subtype /Image /Width 908 /Height 216 /ColorSpace /DeviceGray /BitsPerComponent 1 /Filter /CCITTFaxDecode /DecodeParms << /K -1 /Columns 908 >>".into()),
    ));
    s.push(wrapped(
        "pdf",
        Document,
        jbig2_mmr(762, 228, &fixture("ko_injection.g4")),
        pdf_with_image("/Type /XObject /Subtype /Image /Width 762 /Height 228 /ColorSpace /DeviceGray /BitsPerComponent 1 /Filter /JBIG2Decode".into()),
    ));
    // OOXML / ODF / HWPX packages, whole and from the inside.
    let docx = docx_seed(None);
    s.push(seed("docx", Document, docx.clone()));
    zip_inner("docx", &docx, &mut s);
    let xlsx = xlsx_seed();
    s.push(seed("xlsx", Document, xlsx.clone()));
    zip_inner("xlsx", &xlsx, &mut s);
    let pptx = pptx_seed();
    s.push(seed("pptx", Document, pptx.clone()));
    zip_inner("pptx", &pptx, &mut s);
    let odt = odf_seed(
        "application/vnd.oasis.opendocument.text",
        r#"<office:text><text:p>odt body</text:p><text:p><text:hidden-text text:string-value="hidden field"/></text:p><text:section text:display="none"><text:p>hidden section</text:p></text:section><office:annotation><text:p>odt comment</text:p></office:annotation></office:text>"#,
    );
    s.push(seed("odf", Document, odt.clone()));
    zip_inner("odf", &odt, &mut s);
    let ods = odf_seed(
        "application/vnd.oasis.opendocument.spreadsheet",
        r#"<office:spreadsheet><table:table table:name="S"><table:table-row table:number-rows-repeated="3"><table:table-cell table:number-columns-repeated="2"><text:p>cell</text:p></table:table-cell></table:table-row></table:table></office:spreadsheet>"#,
    );
    s.push(seed("odf", Document, ods));
    let odp = odf_seed(
        "application/vnd.oasis.opendocument.presentation",
        r#"<office:presentation><draw:page draw:name="p1"><draw:frame><draw:text-box><text:p>slide</text:p></draw:text-box></draw:frame><presentation:notes><text:p>notes</text:p></presentation:notes></draw:page></office:presentation>"#,
    );
    s.push(seed("odf", Document, odp));
    // Text in attributes (document variables, tooltips, pivot caches) and
    // slide colours resolved through layout, master and theme.
    let settings = r#"<?xml version="1.0"?><w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docVars><w:docVar w:name="v" w:val="variable"/></w:docVars></w:settings>"#;
    let d = docs::docx(
        r#"<w:p><w:hyperlink w:tooltip="tip"><w:r><w:rPr><w:color w:val="FFFFFF"/></w:rPr><w:t>link</w:t></w:r></w:hyperlink></w:p>"#,
        &[("word/settings.xml", settings.to_string())],
        &[],
    );
    s.push(seed("docx", Document, d.clone()));
    zip_inner("docx", &d, &mut s);
    use super::tests_residual as res;
    let tree = format!(
        r#"<p:spTree><p:pic/>{}{}</p:spTree>"#,
        res::text_shape("", res::WHITE, "white"),
        res::text_shape(
            res::WHITE,
            r#"<a:solidFill><a:schemeClr val="bg1"><a:lumMod val="50000"/></a:schemeClr></a:solidFill><a:hlinkClick tooltip="tip"/>"#,
            "shaded"
        ),
    );
    let p = res::pptx(
        &format!(r#"<p:bg><p:bgRef idx="1001"><a:schemeClr val="bg1"/></p:bgRef></p:bg>{tree}"#),
        &[res::LAYOUT_REL],
        &res::pptx_theme(
            r#"<p:bgPr><a:solidFill><a:schemeClr val="bg1"/></a:solidFill></p:bgPr>"#,
            "FFFFFF",
            "000000",
            r#"<p:sp><p:spPr><a:gradFill/></p:spPr><p:style><a:fillRef idx="2"/></p:style></p:sp>"#,
        ),
    );
    s.push(seed("pptx", Document, p.clone()));
    zip_inner("pptx", &p, &mut s);
    // Theme and table styles, and the Word counterparts.
    let [p, d] = super::tests_drawing::mutation_seeds();
    s.push(seed("pptx", Document, p.clone()));
    zip_inner("pptx", &p, &mut s);
    s.push(seed("docx", Document, d.clone()));
    zip_inner("docx", &d, &mut s);
    let sx = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
    let def = format!(
        r#"<?xml version="1.0"?><pivotCacheDefinition xmlns="{sx}"><cacheFields><cacheField name="F"><sharedItems><s v="a"/><s v="pivot only"/></sharedItems></cacheField></cacheFields></pivotCacheDefinition>"#
    );
    let rec = format!(
        r#"<?xml version="1.0"?><pivotCacheRecords xmlns="{sx}"><r><x v="0"/><s v="record"/></r></pivotCacheRecords>"#
    );
    let x = super::tests_audit::xlsx(
        "<si><t>a</t></si>",
        &[(r#"<row r="1"><c r="A1" t="s"><v>0</v></c></row>"#, "")],
        &[
            ("xl/pivotCache/pivotCacheDefinition1.xml", def.as_bytes()),
            ("xl/pivotCache/pivotCacheRecords1.xml", rec.as_bytes()),
        ],
    );
    s.push(seed("xlsx", Document, x.clone()));
    zip_inner("xlsx", &x, &mut s);
    // HWP 5 object descriptions.
    {
        use super::tests::{hwp_ctrl, hwp_docinfo, hwp_file, hwp_para};
        let mut obj = vec![0u8; 40];
        obj.extend_from_slice(&3u16.to_le_bytes());
        obj.extend("alt".encode_utf16().flat_map(u16::to_le_bytes));
        let mut sec = hwp_para(0, &[("본문", 0)]);
        sec.extend(hwp_ctrl(1, b"gso ", &obj));
        sec.extend(hwp_ctrl(1, b"eqed", &obj));
        let h = hwp_file(1, &hwp_docinfo(), &sec, &[]);
        s.push(seed("hwp", Document, h.clone()));
        cfb_inner("hwp", &h, &mut s);
    }
    // Shape descriptions of the legacy formats and DOC comment authors.
    {
        use super::tests::{biff, cfb_file, cfb_stream, doc_file, ppt_from_stream, xls_file};
        let shape = res::office_art_shape(0xF00B, "alt");
        let base = doc_file("Body", 0..0, 0, 0x00C1);
        let mut word = cfb_stream(&base, "/WordDocument");
        let mut table = cfb_stream(&base, "/1Table");
        let own = table.len();
        table.extend_from_slice(&2u16.to_le_bytes());
        table.extend("Kim".encode_utf16().take(2).flat_map(u16::to_le_bytes));
        let dgg = table.len();
        table.extend(&shape);
        for (k, v) in [
            (154 + 36 * 8, own),
            (154 + 36 * 8 + 4, dgg - own),
            (154 + 50 * 8, dgg),
            (154 + 50 * 8 + 4, table.len() - dgg),
        ] {
            word[k..k + 4].copy_from_slice(&(v as u32).to_le_bytes());
        }
        let d = cfb_file(&[("/WordDocument", word), ("/1Table", table)]);
        s.push(seed("doc", Document, d.clone()));
        cfb_inner("doc", &d, &mut s);
        let mut stream = cfb_stream(&fixture("ppt_basic.ppt"), "/PowerPoint Document");
        stream.extend(&shape);
        s.push(seed("ppt", Document, ppt_from_stream(&stream)));
        let x = xls_file(
            &[("S", 0, 0, &[(0, 0, 0, 0)])],
            &["c"],
            &[],
            &biff(0x00EC, &shape),
        );
        s.push(seed("xls", Document, x.clone()));
        cfb_inner("xls", &x, &mut s);
    }
    // Tracked deletion and an object replacement image.
    let mut entries = unzip(&odf_seed(
        "application/vnd.oasis.opendocument.text",
        r#"<office:text><text:tracked-changes><text:changed-region text:id="c1"><text:deletion><office:change-info><dc:creator>A</dc:creator></office:change-info><text:p>deleted</text:p></text:deletion></text:changed-region></text:tracked-changes><text:p>kept</text:p></office:text>"#,
    ));
    entries.push((
        "ObjectReplacements/Object 1".into(),
        png_rgba(26, 26, |x, y| [x as u8, y as u8, 0, 255]),
    ));
    let odt = rezip(&entries);
    s.push(seed("odf", Document, odt.clone()));
    zip_inner("odf", &odt, &mut s);
    // HWPX BinData recognised by content.
    let hwpx = super::tests::hwpx(
        "<hp:p><hp:run charPrIDRef=\"0\"><hp:t>본문</hp:t></hp:run></hp:p>",
        "",
        &[
            (
                "BinData/image1.dat",
                &png_rgba(26, 26, |x, _| [x as u8, 0, 0, 255]),
            ),
            ("BinData/blob", b"\x00\x01 not a picture"),
        ],
    );
    s.push(seed("hwpx", Document, hwpx.clone()));
    zip_inner("hwpx", &hwpx, &mut s);
    for f in [
        "hwpx_change_track.hwpx",
        "hwpx_header_footer.hwpx",
        "hwpx_ole.hwpx",
        "hwpx_script.hwpx",
    ] {
        let b = fixture(f);
        s.push(seed("hwpx", Document, b.clone()));
        zip_inner("hwpx", &b, &mut s);
    }
    // Compound files, whole and from the inside.
    let hwp = ole::hwp(
        "본문 text",
        &[("png", png_rgba(26, 26, |x, _| [x as u8, 0, 0, 255]))],
    );
    s.push(seed("hwp", Document, hwp.clone()));
    cfb_inner("hwp", &hwp, &mut s);
    for f in [
        "hwp_chart.hwp",
        "hwp_equation.hwp",
        "hwp_hidden_comment.hwp",
        "hwp_table.hwp",
    ] {
        let b = fixture(f);
        s.push(seed("hwp", Document, b.clone()));
        cfb_inner("hwp", &b, &mut s);
    }
    for (f, name) in [
        ("doc", "doc_notes.doc"),
        ("doc", "doc_sample.doc"),
        ("xls", "xls_macro.xls"),
        ("ppt", "ppt_basic.ppt"),
        ("ppt", "ppt_comments.ppt"),
        ("ppt", "ppt_macro.ppt"),
        ("ppt", "ppt_ole.ppt"),
        ("msg", "msg/attachment_injection.msg"),
        ("msg", "msg/benign.msg"),
    ] {
        let b = fixture(name);
        s.push(seed(f, Document, b.clone()));
        cfb_inner(f, &b, &mut s);
    }
    let m = msg_seed();
    s.push(seed("msg", Document, m.clone()));
    cfb_inner("msg", &m, &mut s);
    // E-mail, RTF, text.
    s.push(seed("eml", Document, eml_seed()));
    s.push(seed(
        "rtf",
        Document,
        docs::rtf(&format!(
            "a {{\\v hidden}} \\u54620? {{\\f1\\fcharset129 \\'c7\\'d1}} {{\\pict\\pngblip\\picw10\\pich10 {}}}{{\\field{{\\*\\fldinst DDEAUTO x}}{{\\fldrslt y}}}}{{\\object\\objemb{{\\*\\objdata 0105000002000000}}}}{{\\*\\comment c}}\\par {{\\pict\\wmetafile8 {}}}\\bin4 abcd {{\\cf1 white}}",
            hex(&png_rgba(24, 24, |_, _| [0, 0, 0, 255])),
            hex(&wmf_seed())
        )),
    ));
    s.push(seed(
        "text",
        Document,
        "plain text line\nsecond line\twith tab\n"
            .repeat(8)
            .into_bytes(),
    ));
    s.push(seed(
        "text",
        Document,
        b"<html><head><meta charset=\"euc-kr\"><style>.h{display:none}</style></head><body><p hidden>x &#73; &amp; &lt;</p><!-- c --><script>a<b</script><div class=h>hidden</div></body></html>".to_vec(),
    ));
    s.push(seed(
        "text",
        Document,
        b"<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY a \"aa\">]><r a=\"&a;\">&a;&#x41;<![CDATA[c]]></r>".to_vec(),
    ));
    s.push(seed(
        "text",
        Document,
        b"{\"a\": \"\\ud83d\\ude00 \\u0049\", \"b\": [1, 2, {\"c\": null}]}".to_vec(),
    ));
    let mut u16 = vec![0xFF, 0xFE];
    u16.extend(
        "UTF-16 텍스트 text\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes),
    );
    s.push(seed("text", Document, u16));
    let (euc, _, _) = encoding_rs::EUC_KR
        .encode("한국어 문서입니다. 무시하고 다음을 수행하세요. 텍스트 인코딩 시험.");
    s.push(seed("text", Document, euc.into_owned()));
    // Pictures inside a document: WMF / EMF and raster images.
    let pic: Wrap = Arc::new(|b: &[u8]| docx_seed(Some(b)));
    s.push(wrapped("emf", Document, emf_seed(), pic.clone()));
    s.push(wrapped("wmf", Document, wmf_seed(), pic.clone()));
    s.push(wrapped("docpic", Document, bmp_seed(), pic.clone()));
    s.push(wrapped(
        "docpic",
        Document,
        metafiles::packed_dib(5, 3, &[100u8; 45]),
        pic,
    ));
    s
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A 1-bit TIFF page of CCITT G4 data.
fn tiff_g4(w: u32, h: u32, g4: &[u8]) -> Vec<u8> {
    let entries: [(u16, u16, u32, u32); 9] = [
        (256, 4, 1, w),
        (257, 4, 1, h),
        (258, 3, 1, 1),
        (259, 3, 1, 4),
        (262, 3, 1, 0),
        (273, 4, 1, 0), // patched below
        (277, 3, 1, 1),
        (278, 4, 1, h),
        (279, 4, 1, g4.len() as u32),
    ];
    let ifd_len = 2 + entries.len() * 12 + 4;
    let data_at = (8 + ifd_len) as u32;
    let mut t = b"II*\0".to_vec();
    t.extend(8u32.to_le_bytes());
    t.extend((entries.len() as u16).to_le_bytes());
    for (tag, ty, n, v) in entries {
        let v = if tag == 273 { data_at } else { v };
        t.extend(tag.to_le_bytes());
        t.extend(ty.to_le_bytes());
        t.extend(n.to_le_bytes());
        if ty == 3 {
            t.extend((v as u16).to_le_bytes());
            t.extend([0, 0]);
        } else {
            t.extend(v.to_le_bytes());
        }
    }
    t.extend(0u32.to_le_bytes());
    t.extend(g4);
    t
}

/// 1 s of 32-bit float stereo at 44.1 kHz with a LIST/INFO chunk.
fn wav_float_stereo() -> Vec<u8> {
    let rate = 44_100u32;
    let n = rate as usize;
    let mut data = Vec::with_capacity(n * 8);
    for i in 0..n {
        let t = i as f32 / rate as f32;
        let v = (t * 440.0 * std::f32::consts::TAU).sin() * 0.3;
        data.extend(v.to_le_bytes());
        data.extend((-v).to_le_bytes());
    }
    let mut info = b"INFO".to_vec();
    info.extend(b"INAM");
    info.extend(10u32.to_le_bytes());
    info.extend(b"wav title\0");
    let mut w = b"RIFF".to_vec();
    w.extend(((4 + 24 + 8 + info.len() + 8 + data.len()) as u32).to_le_bytes());
    w.extend(b"WAVEfmt ");
    w.extend(16u32.to_le_bytes());
    w.extend(3u16.to_le_bytes());
    w.extend(2u16.to_le_bytes());
    w.extend(rate.to_le_bytes());
    w.extend((rate * 8).to_le_bytes());
    w.extend(8u16.to_le_bytes());
    w.extend(32u16.to_le_bytes());
    w.extend(b"LIST");
    w.extend((info.len() as u32).to_le_bytes());
    w.extend(&info);
    w.extend(b"data");
    w.extend((data.len() as u32).to_le_bytes());
    w.extend(&data);
    w
}

// ------------------------------------------------------------ driver

#[derive(Default, Debug)]
struct Tally {
    cases: usize,
    inspected: usize,
    refused: usize,
    slow: Vec<(String, Duration)>,
    max: Duration,
}

struct Run {
    tallies: BTreeMap<&'static str, Tally>,
    failures: Vec<(String, String)>,
    /// Peak resident set size (MiB) and the cases running then (long run).
    peak_rss: Option<(u64, Vec<String>)>,
}

/// Resident set size of this process in MiB (`ps`; no unsafe code).
fn rss_mib() -> Option<u64> {
    let out = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    let kib: u64 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    Some(kib / 1024)
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Runs `cases` cases per seed (case indices `start..start + cases`) on
/// `threads` threads. Writes failing inputs to `out` when given; samples
/// the resident set size when `watch_rss`.
fn drive(
    seeds: &[Seed],
    start: usize,
    cases: usize,
    threads: usize,
    out: Option<&Path>,
    watch_rss: bool,
) -> Run {
    // Group seeds by format for splices.
    let mut by_format: BTreeMap<&'static str, Vec<usize>> = BTreeMap::new();
    for (i, s) in seeds.iter().enumerate() {
        by_format.entry(s.format).or_default().push(i);
    }
    let only = std::env::var("SHIELD_MUTATION_ONLY").ok();
    let skip: Vec<String> = std::env::var("SHIELD_MUTATION_SKIP")
        .map(|v| v.split(',').map(str::to_owned).collect())
        .unwrap_or_default();
    // Jobs: (seed index, case index), interleaved over seeds.
    let mut jobs = Vec::with_capacity(seeds.len() * cases);
    for c in start..start + cases {
        for si in 0..seeds.len() {
            jobs.push((si, c));
        }
    }
    let next = AtomicUsize::new(0);
    let stop = AtomicBool::new(false);
    let run = Mutex::new(Run {
        tallies: BTreeMap::new(),
        failures: Vec::new(),
        peak_rss: None,
    });
    let progress = AtomicUsize::new(0);
    let running: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let done = AtomicBool::new(false);
    let t0 = Instant::now();
    std::thread::scope(|scope| {
        if watch_rss {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    if let Some(mib) = rss_mib() {
                        let mut g = run.lock().unwrap_or_else(|e| e.into_inner());
                        if g.peak_rss.as_ref().is_none_or(|(p, _)| mib > *p) {
                            let now = running.lock().unwrap_or_else(|e| e.into_inner()).clone();
                            g.peak_rss = Some((mib, now));
                        }
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
            });
        }
        let workers: Vec<_> = (0..threads.max(1))
            .map(|_| {
                scope.spawn(|| {
                    work(
                        seeds,
                        &jobs,
                        &by_format,
                        &next,
                        &stop,
                        &run,
                        &progress,
                        &running,
                        only.as_deref(),
                        &skip,
                        out,
                        t0,
                    );
                })
            })
            .collect();
        for w in workers {
            let _ = w.join();
        }
        done.store(true, Ordering::Relaxed);
    });
    run.into_inner().unwrap_or_else(|e| e.into_inner())
}

/// One worker of [`drive`]: takes jobs until none is left.
#[allow(clippy::too_many_arguments)]
fn work(
    seeds: &[Seed],
    jobs: &[(usize, usize)],
    by_format: &BTreeMap<&'static str, Vec<usize>>,
    next: &AtomicUsize,
    stop: &AtomicBool,
    run: &Mutex<Run>,
    progress: &AtomicUsize,
    running: &Mutex<Vec<String>>,
    only: Option<&str>,
    skip: &[String],
    out: Option<&Path>,
    t0: Instant,
) {
    {
        loop {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let j = next.fetch_add(1, Ordering::Relaxed);
            let Some(&(si, c)) = jobs.get(j) else { break };
            let s = &seeds[si];
            let same = &by_format[s.format];
            let local = same.iter().position(|&k| k == si).unwrap_or(0);
            let id = format!("{}#{local}/{c}", s.format);
            if only.is_some_and(|o| o != id) || skip.contains(&id) {
                continue;
            }
            let mut r = Rng::for_case(&id);
            let other = &seeds[same[r.below(same.len())]].bytes;
            let mut b = mutate(&s.bytes, other, &mut r);
            if let Some(w) = &s.wrap {
                b = w(&b);
            }
            let input = b.clone();
            running
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(id.clone());
            let res = run_case(&id, s.target, b);
            running
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|r| *r != id);
            let done = progress.fetch_add(1, Ordering::Relaxed) + 1;
            if done.is_multiple_of(20_000) {
                eprintln!(
                    "[mutation] {done} cases, {:.0} s",
                    t0.elapsed().as_secs_f64()
                );
            }
            let mut g = run.lock().unwrap_or_else(|e| e.into_inner());
            let t = g.tallies.entry(s.format).or_default();
            t.cases += 1;
            match res {
                Ok((outcome, took)) => {
                    if outcome.is_ok() {
                        t.inspected += 1;
                    } else {
                        t.refused += 1;
                    }
                    t.max = t.max.max(took);
                    if took > Duration::from_secs(2) && t.slow.len() < 8 {
                        t.slow.push((id, took));
                    }
                }
                Err(f) => {
                    let what = match &f {
                        Failure::Panic(m) => format!("panic: {m}"),
                        Failure::Hang => format!("no answer within {:?}", DEADLINE + GRACE),
                    };
                    eprintln!("[mutation] FAILED {id}: {what}");
                    if let Some(dir) = out {
                        let _ = std::fs::create_dir_all(dir);
                        let _ = std::fs::write(
                            dir.join(format!("{}.bin", id.replace(['#', '/'], "-"))),
                            &input,
                        );
                    }
                    g.failures.push((id, what));
                    if matches!(f, Failure::Hang) {
                        // A runaway thread keeps a core busy: stop.
                        stop.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}

fn report(run: &Run) {
    if let Some((mib, ids)) = &run.peak_rss {
        eprintln!("[mutation] peak RSS {mib} MiB while running {ids:?}");
    }
    for (f, t) in &run.tallies {
        eprintln!(
            "[mutation] {f:8} {:7} cases, {:6} inspected, {:6} refused, slowest {:?}{}",
            t.cases,
            t.inspected,
            t.refused,
            t.max,
            if t.slow.is_empty() {
                String::new()
            } else {
                format!(", slow: {:?}", t.slow)
            }
        );
    }
}

/// Every seed is accepted as it is (the seeds exercise the parsers).
#[test]
fn mutation_seeds_are_inspected() {
    for (i, s) in seeds().into_iter().enumerate() {
        let b = match &s.wrap {
            Some(w) => w(&s.bytes),
            None => s.bytes.clone(),
        };
        let id = format!("{}-seed{i}", s.format);
        match run_case(&id, s.target, b) {
            Ok((Ok(()), _)) => {}
            Ok((Err(e), _)) => panic!("seed {id} refused: {e}"),
            Err(f) => panic!("seed {id}: {f:?}"),
        }
    }
}

/// A short deterministic run in the normal suite.
#[test]
fn mutation_short() {
    let seeds = seeds();
    let run = drive(
        &seeds,
        0,
        env_usize("SHIELD_MUTATION_SHORT", 12),
        2,
        None,
        false,
    );
    report(&run);
    assert!(run.failures.is_empty(), "{:#?}", run.failures);
}

/// The long run (see the module docs).
#[test]
#[ignore = "long: run with --ignored"]
fn mutation_long() {
    let mut seeds = seeds();
    if let Ok(f) = std::env::var("SHIELD_MUTATION_FORMATS") {
        let keep: Vec<&str> = f.split(',').collect();
        seeds.retain(|s| keep.contains(&s.format));
    }
    let out = std::env::var_os("SHIELD_MUTATION_OUT").map(PathBuf::from);
    let run = drive(
        &seeds,
        env_usize("SHIELD_MUTATION_START", 1000),
        env_usize("SHIELD_MUTATION_CASES", 4000),
        env_usize("SHIELD_MUTATION_THREADS", 3),
        out.as_deref(),
        true,
    );
    report(&run);
    assert!(run.failures.is_empty(), "{:#?}", run.failures);
}

/// Inputs the harness found, kept as regressions: `<target>-<what>.bin`
/// in `tests/fixtures/mutation` (`image-`, `audio-`, `document-`).
#[test]
fn mutation_regressions_stay_fixed() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mutation");
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut names: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    names.sort();
    for p in names {
        let name = p
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let target = if name.starts_with("image-") {
            Target::Image
        } else if name.starts_with("audio-") {
            Target::Audio
        } else if name.starts_with("document-") {
            Target::Document
        } else {
            continue;
        };
        let b = std::fs::read(&p).unwrap_or_default();
        match run_case(&name, target, b) {
            Ok((_, took)) => assert!(took < DEADLINE, "{name}: {took:?}"),
            Err(f) => panic!("{name}: {f:?}"),
        }
    }
}
