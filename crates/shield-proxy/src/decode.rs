//! Content decoding of upstream response bodies.
//!
//! Shield asks the model server for `Accept-Encoding: identity`, but a hop
//! in between (a reverse proxy, an API gateway) may compress anyway. One
//! `gzip` (`x-gzip`), `deflate`, `br` or `zstd` layer is decoded here,
//! incrementally, with pure Rust decoders:
//!
//! - gzip / deflate: miniz_oxide's streaming inflate. The gzip framing
//!   (RFC 1952) is parsed here: header fields, the CRC-32 and length
//!   trailer of every member, concatenated members. `deflate` is accepted
//!   with the zlib wrapper (RFC 1950, Adler-32 checked) or as raw deflate
//!   (RFC 1951), like browsers do.
//! - br (RFC 7932): brotli-decompressor, standard windows only (at most
//!   16 MiB; large-window streams are refused).
//! - zstd (RFC 8878 / RFC 9659): ruzstd, fed one whole block at a time.
//!   Frames whose window exceeds 8 MiB (the RFC 9659 limit for HTTP) or
//!   that need a dictionary are refused; content checksums and declared
//!   frame sizes are checked; skippable frames are skipped. The decoder
//!   keeps the frame's window in its output buffer, so decoded bytes are
//!   released once more than a window has been decoded, or at the end of
//!   the frame: a zstd stream reaches the parsers in window-sized bursts
//!   (for a short answer, at its end), not event by event. A block decoded
//!   into that held window is still progress: [`Decoder::step`] reports it
//!   as an empty chunk, so the idle timer (`upstream.idle_timeout_s`) does
//!   not cut a long zstd stream whose output is being held.
//!
//! Any other coding (`compress`, ...) or more than one layer
//! (`gzip, br`) keeps the 502 `upstream_encoding`.
//!
//! [`body`] is the single entry point for upstream response bodies: the
//! buffered reader ([`crate::handler::read_limited`]) and the stream
//! parsers (SSE, NDJSON) only ever see decoded bytes, so an event split
//! across compressed chunks is reassembled by the parser as usual.
//!
//! Decompression bombs: output is produced in small steps (at most
//! [`MAX_STEP_OUTPUT`] bytes per item, whatever a compressed chunk expands
//! to), and the decoded total may not exceed `upstream.max_response_mb`
//! plus [`MAX_RATIO`] decoded bytes per compressed byte received.
//! Legitimate SSE compresses about 20-30x with per-event flushes and up to
//! about 250x when a hop compresses a whole degenerate stream; deflate
//! bombs reach about 1000x. A buffered body is additionally held to
//! `max_response_mb` (and the response budget) by `read_limited`. Over the
//! limit: 502 `upstream_response_too_large`, or an error event with that
//! code on a stream. The client response is always built by Shield, so
//! the upstream `Content-Encoding` / `Content-Length` never reach it.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::http::StatusCode;
use bytes::{Buf, Bytes};
use futures::{Stream, StreamExt};
use miniz_oxide::inflate::stream::{inflate, InflateState, MinReset};
use miniz_oxide::inflate::TINFLStatus;
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};
use ruzstd::decoding::{BlockDecodingStrategy, FrameDecoder};

use crate::error::ApiError;
use crate::sse::UpstreamFailure;
use crate::state::AppState;

/// Decoded bytes allowed per compressed byte received (beyond the
/// `max_response_mb` allowance).
pub(crate) const MAX_RATIO: u64 = 256;
/// Compressed bytes handed to the decoder per call.
const INPUT_STEP: usize = 16 * 1024;
/// Upper bound of one decoded item: the decoder's output buffer.
pub(crate) const MAX_STEP_OUTPUT: usize = 32 * 1024;
/// Upstream chunks consumed in one poll without decoded output before the
/// task yields (a stream of empty compressed blocks must not hog a worker).
const MAX_CHUNKS_PER_POLL: usize = 64;

/// The content coding of an upstream response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coding {
    Identity,
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

impl Coding {
    fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
            Self::Brotli => "br",
            Self::Zstd => "zstd",
        }
    }
}

/// Parses `Content-Encoding` (every header line, comma-separated codings,
/// `identity` ignored). `Err` carries the header text for the log.
fn parse_coding(headers: &reqwest::header::HeaderMap) -> Result<Coding, String> {
    let mut found = Coding::Identity;
    for v in headers.get_all(reqwest::header::CONTENT_ENCODING) {
        let text = v
            .to_str()
            .map_err(|_| String::from_utf8_lossy(v.as_bytes()).into_owned())?;
        for c in text.split(',').map(str::trim) {
            if c.is_empty() || c.eq_ignore_ascii_case("identity") {
                continue;
            }
            let this = if c.eq_ignore_ascii_case("gzip") || c.eq_ignore_ascii_case("x-gzip") {
                Coding::Gzip
            } else if c.eq_ignore_ascii_case("deflate") {
                Coding::Deflate
            } else if c.eq_ignore_ascii_case("br") {
                Coding::Brotli
            } else if c.eq_ignore_ascii_case("zstd") {
                Coding::Zstd
            } else {
                return Err(text.to_string());
            };
            // One layer only: `gzip, br` (or two header lines) is refused.
            if found != Coding::Identity {
                return Err(text.to_string());
            }
            found = this;
        }
    }
    Ok(found)
}

/// The coding of an upstream response, or 502 `upstream_encoding` for a
/// coding Shield does not decode.
pub(crate) fn coding(headers: &reqwest::header::HeaderMap) -> Result<Coding, ApiError> {
    parse_coding(headers).map_err(|text| {
        if let Some(n) = crate::handler::UPSTREAM_LOG.admit() {
            tracing::warn!(
                content_encoding = %crate::handler::log_text(text.as_bytes(), 64),
                suppressed = n,
                "upstream sent a response with a content coding Shield does not decode \
                 (only one gzip, deflate, br or zstd layer is); Shield asks for \
                 `Accept-Encoding: identity`: disable compression on the model server or \
                 the proxy in front of it"
            );
        }
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "server_error",
            "upstream_encoding",
            "The model server sent a compressed response, which is not supported.",
        )
    })
}

/// A decoded upstream body.
pub(crate) type Body = Pin<Box<dyn Stream<Item = Result<Bytes, UpstreamFailure>> + Send>>;

/// The body of `resp` with its content coding removed (502
/// `upstream_encoding` for a coding Shield does not decode).
pub(crate) fn body(state: &AppState, resp: reqwest::Response) -> Result<Body, ApiError> {
    let allowance = usize::try_from(state.config().upstream.max_response_mb.max(1))
        .unwrap_or(usize::MAX)
        .saturating_mul(1024 * 1024);
    body_with_allowance(resp, allowance as u64)
}

/// [`body`] with an explicit decoded-size allowance in bytes (instead of
/// `upstream.max_response_mb`), for upstream reads without an `AppState`
/// (the integrity probe).
pub(crate) fn body_with_allowance(
    resp: reqwest::Response,
    allowance: u64,
) -> Result<Body, ApiError> {
    let coding = coding(resp.headers())?;
    let raw = resp.bytes_stream();
    Ok(match coding {
        Coding::Identity => Box::pin(raw.map(|r| r.map_err(UpstreamFailure::Transport))),
        c => Box::pin(Decoded {
            inner: Box::pin(raw),
            dec: Decoder::new(c, allowance),
            inner_done: false,
            ended: false,
        }),
    })
}

/// Why a compressed body could not be decoded.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DecodeError {
    #[error("corrupt {0} body: {1}")]
    Corrupt(&'static str, io::Error),
    #[error("data after the end of the {0} stream")]
    Trailing(&'static str),
    #[error(
        "decoded body exceeds its limit ({decoded} bytes decoded from {encoded} compressed \
         bytes, allowed {allowed})"
    )]
    TooLarge {
        decoded: u64,
        encoded: u64,
        allowed: u64,
    },
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// One call of miniz_oxide's streaming inflate: (compressed bytes consumed,
/// decoded bytes written to `out`, end of the deflate stream). Bytes after
/// the end of the stream are not consumed.
fn inflate_step(
    st: &mut InflateState,
    input: &[u8],
    out: &mut [u8],
) -> io::Result<(usize, usize, bool)> {
    let r = inflate(st, input, out, MZFlush::None);
    match r.status {
        Ok(MZStatus::StreamEnd) => Ok((r.bytes_consumed, r.bytes_written, true)),
        // `Buf`: nothing more to do without more input.
        Ok(MZStatus::Ok) | Err(MZError::Buf) => Ok((r.bytes_consumed, r.bytes_written, false)),
        Ok(MZStatus::NeedDict) => Err(invalid("zlib stream needs a preset dictionary")),
        Err(_) => Err(invalid(match st.last_status() {
            TINFLStatus::Adler32Mismatch => "Adler-32 checksum mismatch",
            _ => "invalid deflate data",
        })),
    }
}

/// Longest gzip FNAME / FCOMMENT header field accepted.
const MAX_GZIP_FIELD: usize = 64 * 1024;
const FHCRC: u8 = 0x02;
const FEXTRA: u8 = 0x04;
const FNAME: u8 = 0x08;
const FCOMMENT: u8 = 0x10;

/// The gzip header field being read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderField {
    /// ID1 ID2 CM FLG MTIME(4) XFL OS.
    Fixed,
    /// XLEN of FEXTRA (2 bytes).
    ExtraLen,
    /// FEXTRA bytes left to skip.
    Extra(usize),
    /// Zero-terminated FNAME / FCOMMENT: bytes seen so far.
    Name(usize),
    Comment(usize),
    /// CRC16 of the header (2 bytes).
    Crc,
    Done,
}

/// An RFC 1952 member header, read incrementally (its fields may arrive
/// split across chunks).
struct GzipHeader {
    field: HeaderField,
    /// Bytes of the current fixed-size field.
    buf: [u8; 10],
    len: usize,
    flags: u8,
    /// CRC-32 of the header bytes so far (checked against FHCRC).
    crc: crc32fast::Hasher,
}

impl GzipHeader {
    fn new() -> Self {
        Self {
            field: HeaderField::Fixed,
            buf: [0; 10],
            len: 0,
            flags: 0,
            crc: crc32fast::Hasher::new(),
        }
    }

    /// Nothing of this header read yet.
    fn is_fresh(&self) -> bool {
        self.field == HeaderField::Fixed && self.len == 0
    }

    /// The field that follows `field`, given the flags.
    fn after(&self, field: HeaderField) -> HeaderField {
        use HeaderField as F;
        const ORDER: [(u8, HeaderField); 4] = [
            (FEXTRA, F::ExtraLen),
            (FNAME, F::Name(0)),
            (FCOMMENT, F::Comment(0)),
            (FHCRC, F::Crc),
        ];
        let from = match field {
            F::Fixed => 0,
            F::ExtraLen | F::Extra(_) => 1,
            F::Name(_) => 2,
            F::Comment(_) => 3,
            F::Crc | F::Done => 4,
        };
        ORDER[from..]
            .iter()
            .find(|(bit, _)| self.flags & bit != 0)
            .map_or(F::Done, |&(_, f)| f)
    }

    /// Reads up to `want` bytes of a fixed-size field into `buf`; true
    /// once it is complete.
    fn fill(&mut self, input: &[u8], i: &mut usize, want: usize, hash: bool) -> bool {
        let take = (want - self.len).min(input.len() - *i);
        let bytes = &input[*i..*i + take];
        self.buf[self.len..self.len + take].copy_from_slice(bytes);
        if hash {
            self.crc.update(bytes);
        }
        self.len += take;
        *i += take;
        if self.len < want {
            return false;
        }
        self.len = 0;
        true
    }

    /// Consumes header bytes of `input`: (bytes consumed, header complete).
    fn feed(&mut self, input: &[u8]) -> io::Result<(usize, bool)> {
        use HeaderField as F;
        let mut i = 0;
        loop {
            match self.field {
                F::Done => return Ok((i, true)),
                _ if i == input.len() => return Ok((i, false)),
                F::Fixed => {
                    if self.fill(input, &mut i, 10, true) {
                        let b = self.buf;
                        if b[0] != 0x1f || b[1] != 0x8b {
                            return Err(invalid("not a gzip member"));
                        }
                        if b[2] != 8 {
                            return Err(invalid("unknown gzip compression method"));
                        }
                        if b[3] & 0xe0 != 0 {
                            return Err(invalid("reserved gzip header flags set"));
                        }
                        self.flags = b[3];
                        self.field = self.after(F::Fixed);
                    }
                }
                F::ExtraLen => {
                    if self.fill(input, &mut i, 2, true) {
                        let n = usize::from(u16::from_le_bytes([self.buf[0], self.buf[1]]));
                        self.field = if n == 0 {
                            self.after(F::ExtraLen)
                        } else {
                            F::Extra(n)
                        };
                    }
                }
                F::Extra(left) => {
                    let take = left.min(input.len() - i);
                    self.crc.update(&input[i..i + take]);
                    i += take;
                    self.field = if take == left {
                        self.after(self.field)
                    } else {
                        F::Extra(left - take)
                    };
                }
                F::Name(seen) | F::Comment(seen) => {
                    let rest = &input[i..];
                    let (take, end) = match rest.iter().position(|&b| b == 0) {
                        Some(p) => (p + 1, true),
                        None => (rest.len(), false),
                    };
                    if seen + take > MAX_GZIP_FIELD {
                        return Err(invalid("gzip header field too long"));
                    }
                    self.crc.update(&rest[..take]);
                    i += take;
                    self.field = match (end, self.field) {
                        (true, f) => self.after(f),
                        (false, F::Name(_)) => F::Name(seen + take),
                        (false, _) => F::Comment(seen + take),
                    };
                }
                F::Crc => {
                    if self.fill(input, &mut i, 2, false) {
                        let want = u16::from_le_bytes([self.buf[0], self.buf[1]]);
                        // The low 16 bits of the CRC-32 of the header.
                        if want != self.crc.clone().finalize() as u16 {
                            return Err(invalid("gzip header CRC mismatch"));
                        }
                        self.field = F::Done;
                    }
                }
            }
        }
    }
}

/// The part of a gzip member being read.
enum GzipPart {
    Header(GzipHeader),
    Body,
    /// CRC-32 and ISIZE (8 bytes).
    Trailer([u8; 8], usize),
}

/// A gzip body: one or more members (RFC 1952 section 2.2), each with its
/// trailer checked.
struct Gzip {
    part: GzipPart,
    inflate: Box<InflateState>,
    /// CRC-32 and length (mod 2^32) of the member's decoded data.
    crc: crc32fast::Hasher,
    size: u32,
}

impl Gzip {
    fn new() -> Self {
        Self {
            part: GzipPart::Header(GzipHeader::new()),
            inflate: InflateState::new_boxed(DataFormat::Raw),
            crc: crc32fast::Hasher::new(),
            size: 0,
        }
    }

    /// The body ended after a complete member, not inside one.
    fn complete(&self) -> bool {
        matches!(&self.part, GzipPart::Header(h) if h.is_fresh())
    }

    /// Decodes from `input` until output is produced or the input is used
    /// up: (bytes consumed, bytes written to `out`).
    fn decode(&mut self, input: &[u8], out: &mut [u8]) -> io::Result<(usize, usize)> {
        let mut i = 0;
        loop {
            match &mut self.part {
                GzipPart::Header(h) => {
                    let (n, done) = h.feed(&input[i..])?;
                    i += n;
                    if !done {
                        return Ok((i, 0));
                    }
                    self.part = GzipPart::Body;
                }
                GzipPart::Body => {
                    let (n, w, end) = inflate_step(&mut self.inflate, &input[i..], out)?;
                    i += n;
                    self.crc.update(&out[..w]);
                    self.size = self.size.wrapping_add(w as u32);
                    if end {
                        self.part = GzipPart::Trailer([0; 8], 0);
                    }
                    if w > 0 || (n == 0 && !end) {
                        return Ok((i, w));
                    }
                }
                GzipPart::Trailer(buf, len) => {
                    let take = (8 - *len).min(input.len() - i);
                    buf[*len..*len + take].copy_from_slice(&input[i..i + take]);
                    *len += take;
                    i += take;
                    if *len < 8 {
                        return Ok((i, 0));
                    }
                    let crc = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
                    let size = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
                    let hasher = std::mem::take(&mut self.crc);
                    if crc != hasher.finalize() {
                        return Err(invalid("gzip CRC-32 mismatch"));
                    }
                    if size != self.size {
                        return Err(invalid("gzip length mismatch"));
                    }
                    // Another member may follow.
                    self.size = 0;
                    self.inflate.reset_as(MinReset);
                    self.part = GzipPart::Header(GzipHeader::new());
                }
            }
        }
    }
}

type BrotliState = brotli_decompressor::BrotliState<
    brotli_decompressor::StandardAlloc,
    brotli_decompressor::StandardAlloc,
    brotli_decompressor::StandardAlloc,
>;

fn brotli_state() -> Box<BrotliState> {
    use brotli_decompressor::StandardAlloc;
    // `new_strict`: RFC 7932 windows only (`new` also accepts the
    // large-window extension, up to 1 GiB).
    Box::new(BrotliState::new_strict(
        StandardAlloc::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
    ))
}

/// One call of the brotli decoder: (compressed bytes consumed, decoded
/// bytes written to `out`, end of the stream). Bytes after the end of the
/// stream are not consumed.
fn brotli_step(
    st: &mut BrotliState,
    input: &[u8],
    out: &mut [u8],
) -> io::Result<(usize, usize, bool)> {
    use brotli_decompressor::BrotliResult;
    let (mut avail_in, mut in_off) = (input.len(), 0);
    let (mut avail_out, mut out_off, mut total) = (out.len(), 0, 0);
    let r = brotli_decompressor::BrotliDecompressStream(
        &mut avail_in,
        &mut in_off,
        input,
        &mut avail_out,
        &mut out_off,
        out,
        &mut total,
        st,
    );
    match r {
        BrotliResult::ResultSuccess => Ok((in_off, out_off, true)),
        BrotliResult::NeedsMoreInput | BrotliResult::NeedsMoreOutput => {
            Ok((in_off, out_off, false))
        }
        BrotliResult::ResultFailure => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid brotli data ({:?})", st.error_code),
        )),
    }
}

/// Largest zstd window accepted: RFC 9659 limits the window of the HTTP
/// `zstd` coding to 8 MiB.
const MAX_ZSTD_WINDOW: u64 = 8 << 20;
const ZSTD_MAGIC: u32 = 0xFD2F_B528;
/// Skippable frames: magic 0x184D2A50..=0x184D2A5F, a 4-byte size, data.
const ZSTD_SKIPPABLE: u32 = 0x184D_2A50;
/// Block_Maximum_Size (RFC 8878 section 3.1.1.2.4).
const ZSTD_MAX_BLOCK: usize = 128 * 1024;

/// The part of a zstd body being read. Headers and whole blocks are
/// collected in `Zstd::buf` before they go to the decoder (a block holds
/// at most 128 KiB).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ZstdPart {
    /// A frame's magic number (4 bytes).
    Magic,
    /// Magic and Frame_Header_Descriptor (5 bytes).
    Descriptor,
    /// The whole frame header, of this length.
    Header(usize),
    /// Magic and size of a skippable frame (8 bytes).
    SkippableSize,
    /// Skippable frame data left to skip.
    Skip(u64),
    /// Block_Header (3 bytes).
    BlockHeader,
    /// A whole block of this length (header included, with the content
    /// checksum after the last block); `true`: the frame's last block.
    Block(usize, bool),
    /// The last block is decoded: its output is drained, then checked.
    End,
}

/// A zstd body: one or more frames.
struct Zstd {
    dec: Box<FrameDecoder>,
    part: ZstdPart,
    buf: Vec<u8>,
    /// A frame header was decoded (its output may be pending).
    in_frame: bool,
    /// Content_Checksum_Flag of the frame.
    checksum: bool,
    /// Frame_Content_Size, when the header declares it.
    content_size: Option<u64>,
    /// Decoded bytes of the frame handed out.
    produced: u64,
    /// A block was decoded since output was last handed out (or since
    /// [`Self::take_held`]), and the decoder holds its output in the window.
    held: bool,
}

/// (Window_Descriptor, Dictionary_ID, Frame_Content_Size) field lengths
/// given the Frame_Header_Descriptor.
fn zstd_header_fields(fhd: u8) -> (usize, usize, usize) {
    let single_segment = fhd & 0x20 != 0;
    let fcs = match fhd >> 6 {
        0 => usize::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    (
        usize::from(!single_segment),
        [0, 1, 2, 4][usize::from(fhd & 3)],
        fcs,
    )
}

fn zstd_error(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e.to_string())
}

impl Zstd {
    fn new() -> Self {
        let mut dec = Box::new(FrameDecoder::new());
        dec.set_max_window_size(MAX_ZSTD_WINDOW);
        Self {
            dec,
            part: ZstdPart::Magic,
            buf: Vec::new(),
            in_frame: false,
            checksum: false,
            content_size: None,
            produced: 0,
            held: false,
        }
    }

    /// Whether a block was decoded whose output the decoder still holds
    /// (reported once).
    fn take_held(&mut self) -> bool {
        std::mem::take(&mut self.held)
    }

    /// The body ended between frames.
    fn complete(&self) -> bool {
        self.part == ZstdPart::Magic && self.buf.is_empty()
    }

    /// Collects input into `buf` until it holds `want` bytes.
    fn collect(&mut self, input: &[u8], i: &mut usize, want: usize) -> bool {
        let take = want.saturating_sub(self.buf.len()).min(input.len() - *i);
        self.buf.extend_from_slice(&input[*i..*i + take]);
        *i += take;
        self.buf.len() == want
    }

    /// Decodes from `input` until output is produced or the input is used
    /// up: (bytes consumed, bytes written to `out`).
    fn decode(&mut self, input: &[u8], out: &mut [u8]) -> io::Result<(usize, usize)> {
        use std::io::Read as _;
        let mut i = 0;
        loop {
            // Output first: what the decoder can release (beyond the
            // window it keeps, or everything once the frame is decoded).
            if self.in_frame {
                let w = self.dec.read(out).map_err(zstd_error)?;
                if w > 0 {
                    self.produced += w as u64;
                    self.held = false;
                    return Ok((i, w));
                }
            }
            match self.part {
                ZstdPart::Magic => {
                    if !self.collect(input, &mut i, 4) {
                        return Ok((i, 0));
                    }
                    let magic =
                        u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]);
                    self.part = if magic == ZSTD_MAGIC {
                        ZstdPart::Descriptor
                    } else if magic & !0xf == ZSTD_SKIPPABLE {
                        ZstdPart::SkippableSize
                    } else {
                        return Err(invalid("not a zstd frame"));
                    };
                }
                ZstdPart::SkippableSize => {
                    if !self.collect(input, &mut i, 8) {
                        return Ok((i, 0));
                    }
                    let n =
                        u32::from_le_bytes([self.buf[4], self.buf[5], self.buf[6], self.buf[7]]);
                    self.buf.clear();
                    self.part = ZstdPart::Skip(u64::from(n));
                }
                ZstdPart::Skip(left) => {
                    let take = left.min((input.len() - i) as u64);
                    i += take as usize;
                    if take < left {
                        self.part = ZstdPart::Skip(left - take);
                        return Ok((i, 0));
                    }
                    self.part = ZstdPart::Magic;
                }
                ZstdPart::Descriptor => {
                    if !self.collect(input, &mut i, 5) {
                        return Ok((i, 0));
                    }
                    let fhd = self.buf[4];
                    if fhd & 0x08 != 0 {
                        return Err(invalid("reserved zstd frame header bit set"));
                    }
                    let (window, dict, fcs) = zstd_header_fields(fhd);
                    self.part = ZstdPart::Header(5 + window + dict + fcs);
                }
                ZstdPart::Header(len) => {
                    if !self.collect(input, &mut i, len) {
                        return Ok((i, 0));
                    }
                    self.start_frame()?;
                }
                ZstdPart::BlockHeader => {
                    if !self.collect(input, &mut i, 3) {
                        return Ok((i, 0));
                    }
                    let h = u32::from_le_bytes([self.buf[0], self.buf[1], self.buf[2], 0]);
                    let last = h & 1 != 0;
                    let size = (h >> 3) as usize;
                    let content = match (h >> 1) & 3 {
                        0 | 2 => size,
                        1 => 1,
                        _ => return Err(invalid("reserved zstd block type")),
                    };
                    if size > ZSTD_MAX_BLOCK {
                        return Err(invalid("zstd block larger than 128 KiB"));
                    }
                    let check = if last && self.checksum { 4 } else { 0 };
                    self.part = ZstdPart::Block(3 + content + check, last);
                }
                ZstdPart::Block(len, last) => {
                    if !self.collect(input, &mut i, len) {
                        return Ok((i, 0));
                    }
                    let mut src = &self.buf[..];
                    self.dec
                        .decode_blocks(&mut src, BlockDecodingStrategy::UptoBlocks(1))
                        .map_err(zstd_error)?;
                    if !src.is_empty() {
                        return Err(invalid("zstd block not fully decoded"));
                    }
                    self.buf.clear();
                    self.held = true;
                    self.part = if last {
                        ZstdPart::End
                    } else {
                        ZstdPart::BlockHeader
                    };
                }
                ZstdPart::End => {
                    // Everything decoded was handed out above.
                    if self.checksum
                        && self.dec.get_checksum_from_data() != self.dec.get_calculated_checksum()
                    {
                        return Err(invalid("zstd content checksum mismatch"));
                    }
                    if self.content_size.is_some_and(|n| n != self.produced) {
                        return Err(invalid("zstd frame size differs from its header"));
                    }
                    self.in_frame = false;
                    self.part = ZstdPart::Magic;
                }
            }
        }
    }

    /// The frame header is in `buf`: starts decoding the frame.
    fn start_frame(&mut self) -> io::Result<()> {
        let fhd = self.buf[4];
        let (_, dict_len, fcs_len) = zstd_header_fields(fhd);
        let end = self.buf.len();
        let dict = &self.buf[end - fcs_len - dict_len..end - fcs_len];
        if dict.iter().any(|&b| b != 0) {
            return Err(invalid("zstd dictionaries are not supported"));
        }
        let mut fcs = [0u8; 8];
        fcs[..fcs_len].copy_from_slice(&self.buf[end - fcs_len..]);
        let fcs = u64::from_le_bytes(fcs);
        self.content_size = match fcs_len {
            0 => None,
            2 => Some(fcs + 256),
            _ => Some(fcs),
        };
        self.checksum = fhd & 0x04 != 0;
        let mut src = &self.buf[..];
        // Checks the window against MAX_ZSTD_WINDOW before allocating it.
        self.dec.reset(&mut src).map_err(zstd_error)?;
        if !src.is_empty() {
            return Err(invalid("zstd frame header not fully read"));
        }
        self.buf.clear();
        self.in_frame = true;
        self.produced = 0;
        self.part = ZstdPart::BlockHeader;
        Ok(())
    }
}

enum State {
    Gzip(Box<Gzip>),
    /// zlib-wrapped or raw deflate.
    Inflate(Box<InflateState>),
    Brotli(Box<BrotliState>),
    Zstd(Box<Zstd>),
    /// `deflate` until its first two bytes tell zlib from raw deflate.
    Sniff(Vec<u8>),
    Finished,
}

/// Incremental decoder: [`Decoder::push`] compressed chunks, take decoded
/// output with [`Decoder::step`] until it returns `None`, then
/// [`Decoder::finish`] at the end of the body.
pub(crate) struct Decoder {
    coding: Coding,
    state: State,
    /// Compressed bytes not decoded yet.
    pending: Bytes,
    /// Output buffer of one decoder call.
    out: Box<[u8]>,
    encoded: u64,
    decoded: u64,
    /// Decoded bytes allowed before the ratio applies.
    allowance: u64,
}

/// A zlib (RFC 1950) header: deflate method, window <= 32 KiB, check bits.
fn is_zlib_header(cmf: u8, flg: u8) -> bool {
    cmf & 0x0f == 8 && cmf >> 4 <= 7 && (u16::from(cmf) << 8 | u16::from(flg)) % 31 == 0
}

impl Decoder {
    pub(crate) fn new(coding: Coding, allowance: u64) -> Self {
        let state = match coding {
            Coding::Gzip => State::Gzip(Box::new(Gzip::new())),
            Coding::Deflate => State::Sniff(Vec::with_capacity(2)),
            Coding::Brotli => State::Brotli(brotli_state()),
            Coding::Zstd => State::Zstd(Box::new(Zstd::new())),
            Coding::Identity => unreachable!("identity bodies are not decoded"),
        };
        Self {
            coding,
            state,
            pending: Bytes::new(),
            out: vec![0; MAX_STEP_OUTPUT].into_boxed_slice(),
            encoded: 0,
            decoded: 0,
            allowance,
        }
    }

    /// Queues a compressed chunk (after `step` returned `None`).
    pub(crate) fn push(&mut self, chunk: Bytes) {
        debug_assert!(self.pending.is_empty());
        self.encoded = self.encoded.saturating_add(chunk.len() as u64);
        self.pending = chunk;
    }

    fn corrupt(&self, e: io::Error) -> DecodeError {
        DecodeError::Corrupt(self.coding.name(), e)
    }

    /// Accounts the first `n` bytes of the output buffer against the limit.
    fn emit(&mut self, n: usize) -> Result<Option<Bytes>, DecodeError> {
        debug_assert!(n <= MAX_STEP_OUTPUT, "{n}");
        self.decoded = self.decoded.saturating_add(n as u64);
        let allowed = self
            .allowance
            .saturating_add(self.encoded.saturating_mul(MAX_RATIO));
        if self.decoded > allowed {
            self.state = State::Finished;
            self.pending = Bytes::new();
            return Err(DecodeError::TooLarge {
                decoded: self.decoded,
                encoded: self.encoded,
                allowed,
            });
        }
        Ok(Some(Bytes::copy_from_slice(&self.out[..n])))
    }

    /// Decodes queued input until it yields output (at most
    /// [`MAX_STEP_OUTPUT`] bytes) or nothing more can be decoded without
    /// more input (`None`). An empty chunk means progress without output:
    /// zstd blocks were decoded into the window the decoder holds back
    /// (once per call that decoded such blocks), so the stream is alive.
    pub(crate) fn step(&mut self) -> Result<Option<Bytes>, DecodeError> {
        loop {
            let input = &self.pending[..self.pending.len().min(INPUT_STEP)];
            let res = match &mut self.state {
                State::Sniff(head) => {
                    let take = (2 - head.len()).min(self.pending.len());
                    head.extend_from_slice(&self.pending[..take]);
                    if head.len() < 2 {
                        self.pending.advance(take);
                        return Ok(None);
                    }
                    // Decode the sniffed bytes again, followed by the rest.
                    let format = if is_zlib_header(head[0], head[1]) {
                        DataFormat::Zlib
                    } else {
                        DataFormat::Raw
                    };
                    let mut again = std::mem::take(head);
                    again.extend_from_slice(&self.pending[take..]);
                    self.pending = Bytes::from(again);
                    self.state = State::Inflate(InflateState::new_boxed(format));
                    continue;
                }
                State::Finished if input.is_empty() => return Ok(None),
                State::Finished => return Err(DecodeError::Trailing(self.coding.name())),
                // Called with empty input too: output held in the decoder
                // (its output buffer was full) comes out without waiting
                // for the next chunk.
                State::Gzip(d) => d.decode(input, &mut self.out).map(|(n, w)| (n, w, false)),
                State::Inflate(d) => inflate_step(d, input, &mut self.out),
                State::Brotli(d) => brotli_step(d, input, &mut self.out),
                State::Zstd(d) => d.decode(input, &mut self.out).map(|(n, w)| (n, w, false)),
            };
            let (n, w, end) = match res {
                Ok(x) => x,
                Err(e) => {
                    let err = self.corrupt(e);
                    self.state = State::Finished;
                    self.pending = Bytes::new();
                    return Err(err);
                }
            };
            self.pending.advance(n);
            if end {
                // Whatever follows is not part of the stream.
                self.state = State::Finished;
            }
            if w > 0 {
                return self.emit(w);
            }
            if n == 0 && !end {
                if let State::Zstd(d) = &mut self.state {
                    if d.take_held() {
                        return Ok(Some(Bytes::new()));
                    }
                }
                return Ok(None);
            }
        }
    }

    /// End of the body (after `step` returned `None`): checks that the
    /// compressed stream is complete (a truncated body is an error, not a
    /// silently short one). An empty body is accepted as empty.
    pub(crate) fn finish(&mut self) -> Result<(), DecodeError> {
        debug_assert!(self.pending.is_empty());
        let complete = match &self.state {
            State::Finished => true,
            _ if self.encoded == 0 => true,
            State::Gzip(d) => d.complete(),
            State::Zstd(d) => d.complete(),
            State::Sniff(_) | State::Inflate(_) | State::Brotli(_) => false,
        };
        self.state = State::Finished;
        if complete {
            return Ok(());
        }
        Err(self.corrupt(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "the compressed stream is truncated",
        )))
    }
}

type RawBody = Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>;

/// The decoding body stream.
struct Decoded {
    inner: RawBody,
    dec: Decoder,
    inner_done: bool,
    ended: bool,
}

impl Stream for Decoded {
    type Item = Result<Bytes, UpstreamFailure>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(None);
        }
        let mut chunks = 0;
        loop {
            match this.dec.step() {
                Ok(Some(b)) => return Poll::Ready(Some(Ok(b))),
                Ok(None) => {}
                Err(e) => {
                    this.ended = true;
                    return Poll::Ready(Some(Err(UpstreamFailure::Decode(e))));
                }
            }
            if this.inner_done {
                this.ended = true;
                return Poll::Ready(match this.dec.finish() {
                    Ok(()) => None,
                    Err(e) => Some(Err(UpstreamFailure::Decode(e))),
                });
            }
            if chunks == MAX_CHUNKS_PER_POLL {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            chunks += 1;
            match this.inner.as_mut().poll_next(cx) {
                Poll::Ready(Some(Ok(chunk))) => this.dec.push(chunk),
                Poll::Ready(Some(Err(e))) => {
                    this.ended = true;
                    return Poll::Ready(Some(Err(UpstreamFailure::Transport(e))));
                }
                Poll::Ready(None) => this.inner_done = true,
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_codec {
    //! Encoders for the decoding tests (miniz_oxide's compressor).

    use miniz_oxide::deflate::core::{create_comp_flags_from_zip_params, CompressorOxide};
    use miniz_oxide::deflate::stream::deflate;
    use miniz_oxide::{MZFlush, MZStatus};

    /// A gzip member header without optional fields.
    pub(crate) const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];

    pub(crate) fn raw_deflate(data: &[u8]) -> Vec<u8> {
        miniz_oxide::deflate::compress_to_vec(data, 6)
    }

    pub(crate) fn zlib(data: &[u8]) -> Vec<u8> {
        miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
    }

    /// The CRC-32 / ISIZE trailer of a gzip member holding `data`.
    pub(crate) fn gzip_trailer(data: &[u8]) -> [u8; 8] {
        let mut t = [0; 8];
        t[..4].copy_from_slice(&crc32fast::hash(data).to_le_bytes());
        t[4..].copy_from_slice(&(data.len() as u32).to_le_bytes());
        t
    }

    pub(crate) fn gzip(data: &[u8]) -> Vec<u8> {
        let mut out = GZIP_HEADER.to_vec();
        out.extend(raw_deflate(data));
        out.extend(gzip_trailer(data));
        out
    }

    /// A streaming raw deflate compressor whose every [`Self::flush`]
    /// ends with a sync flush (what a compressing hop does per event).
    pub(crate) struct DeflateStream(Box<CompressorOxide>);

    impl DeflateStream {
        pub(crate) fn new() -> Self {
            let flags = create_comp_flags_from_zip_params(6, -15, 0);
            Self(Box::new(CompressorOxide::new(flags)))
        }

        fn run(&mut self, mut data: &[u8], flush: MZFlush) -> Vec<u8> {
            let mut out = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            loop {
                let r = deflate(&mut self.0, data, &mut buf, flush);
                let status = r.status.expect("deflate");
                data = &data[r.bytes_consumed..];
                out.extend_from_slice(&buf[..r.bytes_written]);
                let done = match flush {
                    MZFlush::Finish => status == MZStatus::StreamEnd,
                    _ => data.is_empty() && r.bytes_written < buf.len(),
                };
                if done {
                    return out;
                }
            }
        }

        /// Compresses `data` and sync-flushes it.
        pub(crate) fn flush(&mut self, data: &[u8]) -> Vec<u8> {
            self.run(data, MZFlush::Sync)
        }

        /// Ends the deflate stream.
        pub(crate) fn finish(&mut self) -> Vec<u8> {
            self.run(&[], MZFlush::Finish)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_codec::{gzip, gzip_trailer, raw_deflate, zlib, DeflateStream, GZIP_HEADER};
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue, CONTENT_ENCODING};
    use std::io::Write as _;

    /// Decodes `data` fed in chunks of `size`; every item is checked
    /// against [`MAX_STEP_OUTPUT`].
    fn decode(
        coding: Coding,
        data: &[u8],
        size: usize,
        allowance: u64,
    ) -> Result<Vec<u8>, DecodeError> {
        let mut d = Decoder::new(coding, allowance);
        let mut out = Vec::new();
        for c in data.chunks(size.max(1)) {
            d.push(Bytes::copy_from_slice(c));
            while let Some(b) = d.step()? {
                assert!(b.len() <= MAX_STEP_OUTPUT, "{}", b.len());
                out.extend_from_slice(&b);
            }
        }
        d.finish()?;
        Ok(out)
    }

    fn sample() -> Vec<u8> {
        (0..20_000)
            .map(|i| format!("data: {{\"i\":{i},\"t\":\"tok{}\"}}\n\n", i % 97))
            .collect::<String>()
            .into_bytes()
    }

    const BIG: u64 = 1 << 30;

    #[test]
    fn content_encoding_header_parsing() {
        let parse = |vals: &[&str]| {
            let mut h = HeaderMap::new();
            for v in vals {
                h.append(CONTENT_ENCODING, HeaderValue::from_str(v).unwrap());
            }
            parse_coding(&h)
        };
        assert_eq!(parse(&[]), Ok(Coding::Identity));
        assert_eq!(parse(&["identity"]), Ok(Coding::Identity));
        assert_eq!(parse(&[""]), Ok(Coding::Identity));
        assert_eq!(parse(&["gzip"]), Ok(Coding::Gzip));
        assert_eq!(parse(&["GZip"]), Ok(Coding::Gzip));
        assert_eq!(parse(&["x-gzip"]), Ok(Coding::Gzip));
        assert_eq!(parse(&["deflate"]), Ok(Coding::Deflate));
        assert_eq!(parse(&["identity, gzip"]), Ok(Coding::Gzip));
        assert_eq!(parse(&[" gzip ,identity"]), Ok(Coding::Gzip));
        assert_eq!(parse(&["br"]), Ok(Coding::Brotli));
        assert_eq!(parse(&["BR"]), Ok(Coding::Brotli));
        assert_eq!(parse(&["identity, br"]), Ok(Coding::Brotli));
        assert_eq!(parse(&["zstd"]), Ok(Coding::Zstd));
        assert_eq!(parse(&["identity", "ZSTD"]), Ok(Coding::Zstd));
        for bad in [
            &["gzip, gzip"][..],
            &["gzip", "deflate"],
            &["deflate, gzip"],
            &["gzip, br"],
            &["br, br"],
            &["zstd, gzip"],
            &["br", "zstd"],
            &["compress"],
            &["x-compress"],
            &["dcb"],
            &["gzip;q=1"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let mut h = HeaderMap::new();
        h.insert(
            CONTENT_ENCODING,
            HeaderValue::from_bytes(b"gz\xffip").unwrap(),
        );
        assert!(parse_coding(&h).is_err());
    }

    #[test]
    fn gzip_zlib_and_raw_deflate_in_any_chunking() {
        let data = sample();
        let cases: [(Coding, Vec<u8>); 3] = [
            (Coding::Gzip, gzip(&data)),
            (Coding::Deflate, zlib(&data)),
            (Coding::Deflate, raw_deflate(&data)),
        ];
        for (coding, enc) in &cases {
            for size in [1, 2, 3, 7, 1000, 16 * 1024 + 1, enc.len()] {
                let out = decode(*coding, enc, size, BIG).unwrap();
                assert!(out == data, "{coding:?} in chunks of {size}");
            }
        }
    }

    #[test]
    fn sync_flushed_stream_yields_each_event_with_its_chunk() {
        // A compressing hop flushes per event: each chunk must decode on its
        // own (nothing held back until the next chunk).
        for coding in [Coding::Gzip, Coding::Deflate] {
            let mut e = DeflateStream::new();
            let mut d = Decoder::new(coding, BIG);
            let mut all = Vec::new();
            for i in 0..50 {
                let ev = format!("data: {{\"n\":{i}}}\n\n");
                all.extend_from_slice(ev.as_bytes());
                let mut chunk = e.flush(ev.as_bytes());
                if i == 0 && coding == Coding::Gzip {
                    chunk.splice(0..0, GZIP_HEADER);
                }
                d.push(Bytes::from(chunk));
                let mut got = Vec::new();
                while let Some(b) = d.step().unwrap() {
                    got.extend_from_slice(&b);
                }
                assert_eq!(got, ev.as_bytes(), "{coding:?} event {i}");
            }
            let mut tail = e.finish();
            if coding == Coding::Gzip {
                tail.extend(gzip_trailer(&all));
            }
            d.push(Bytes::from(tail));
            assert!(d.step().unwrap().is_none());
            d.finish().unwrap();
        }
    }

    #[test]
    fn large_output_comes_out_in_bounded_items_without_more_input() {
        // One small chunk that expands to far more than one output buffer:
        // every item is produced from the decoder's held output, without
        // waiting for the next chunk.
        let data = vec![b'x'; 1 << 20];
        let enc = gzip(&data);
        let mut d = Decoder::new(Coding::Gzip, BIG);
        d.push(Bytes::from(enc));
        let mut total = 0;
        let mut items = 0;
        while let Some(b) = d.step().unwrap() {
            assert!(b.len() <= MAX_STEP_OUTPUT, "{}", b.len());
            total += b.len();
            items += 1;
        }
        assert_eq!(total, data.len());
        assert!(items >= data.len() / MAX_STEP_OUTPUT, "{items}");
        d.finish().unwrap();
    }

    #[test]
    fn concatenated_gzip_members_are_decoded() {
        let mut enc = gzip(b"first ");
        enc.extend(gzip(b"second"));
        // An empty member in between.
        enc.extend(gzip(b""));
        enc.extend(gzip(b"!"));
        for size in [1, 5, enc.len()] {
            assert_eq!(
                decode(Coding::Gzip, &enc, size, BIG).unwrap(),
                b"first second!"
            );
        }
    }

    #[test]
    fn gzip_optional_header_fields_in_any_chunking() {
        let data = b"payload after every optional header field";
        let mut hdr = vec![0x1f, 0x8b, 8, FEXTRA | FNAME | FCOMMENT | FHCRC | 0x01];
        hdr.extend([1, 2, 3, 4, 0, 3]);
        hdr.extend(5u16.to_le_bytes());
        hdr.extend(b"extra");
        hdr.extend(b"name.json\0");
        hdr.extend(b"a comment\0");
        let crc = crc32fast::hash(&hdr) as u16;
        let mut enc = hdr.clone();
        enc.extend(crc.to_le_bytes());
        enc.extend(raw_deflate(data));
        enc.extend(gzip_trailer(data));
        for size in [1, 2, 3, 11, enc.len()] {
            assert_eq!(decode(Coding::Gzip, &enc, size, BIG).unwrap(), data);
        }
        // A wrong header CRC.
        let mut bad = hdr.clone();
        bad.extend((crc ^ 1).to_le_bytes());
        bad.extend(raw_deflate(data));
        bad.extend(gzip_trailer(data));
        assert!(matches!(
            decode(Coding::Gzip, &bad, 3, BIG),
            Err(DecodeError::Corrupt("gzip", _))
        ));
        // Reserved flag bits, unknown method.
        for (i, v) in [(3, 0x20), (2, 7)] {
            let mut bad = gzip(data);
            bad[i] = v;
            assert!(decode(Coding::Gzip, &bad, 64, BIG).is_err(), "{i}");
        }
    }

    #[test]
    fn corrupt_truncated_and_trailing_data_are_errors() {
        let data = sample();
        let enc = gzip(&data);
        // Truncated: refused at the end, not a silently short body.
        let cut = &enc[..enc.len() / 2];
        assert!(matches!(
            decode(Coding::Gzip, cut, 100, BIG),
            Err(DecodeError::Corrupt("gzip", _))
        ));
        // Missing trailer (CRC / length), or a part of it.
        for n in [8, 4, 1] {
            assert!(
                decode(Coding::Gzip, &enc[..enc.len() - n], 100, BIG).is_err(),
                "{n}"
            );
        }
        // Wrong CRC, wrong length.
        for back in [8, 1] {
            let mut bad = enc.clone();
            let n = bad.len();
            bad[n - back] ^= 0xff;
            assert!(
                matches!(
                    decode(Coding::Gzip, &bad, 100, BIG),
                    Err(DecodeError::Corrupt("gzip", _))
                ),
                "{back}"
            );
        }
        // Not gzip at all; junk after a member.
        assert!(decode(Coding::Gzip, b"{\"plain\":\"json\"}", 4, BIG).is_err());
        let mut junk = gzip(b"abc");
        junk.extend_from_slice(b"junk after the member");
        assert!(decode(Coding::Gzip, &junk, 3, BIG).is_err());
        // Data after the end of a zlib / raw deflate stream.
        for enc in [zlib(b"abc"), raw_deflate(b"abc")] {
            let mut t = enc.clone();
            t.extend_from_slice(b"junk");
            assert!(
                matches!(
                    decode(Coding::Deflate, &t, 3, BIG),
                    Err(DecodeError::Trailing("deflate"))
                ),
                "{t:?}"
            );
        }
        // A wrong zlib Adler-32.
        let mut z = zlib(&data);
        let n = z.len();
        z[n - 1] ^= 1;
        assert!(matches!(
            decode(Coding::Deflate, &z, 1000, BIG),
            Err(DecodeError::Corrupt("deflate", _))
        ));
        // Invalid deflate data (reserved block type 3).
        assert!(decode(Coding::Deflate, &[0x07, 0, 0, 0], 4, BIG).is_err());
        // Truncated deflate (also a lone sniffed byte).
        let z = zlib(&data);
        assert!(decode(Coding::Deflate, &z[..z.len() / 2], 64, BIG).is_err());
        assert!(decode(Coding::Deflate, &z[..1], 1, BIG).is_err());
        let r = raw_deflate(&data);
        assert!(decode(Coding::Deflate, &r[..r.len() - 1], 64, BIG).is_err());
        // An empty body stays empty.
        assert_eq!(decode(Coding::Gzip, b"", 1, BIG).unwrap(), b"");
        assert_eq!(decode(Coding::Deflate, b"", 1, BIG).unwrap(), b"");
    }

    #[test]
    fn decompression_bomb_is_cut_in_bounded_steps() {
        // 16 MiB of zeros, about 16 KiB compressed (~1000x).
        let zeros = vec![0u8; 16 << 20];
        let enc = gzip(&zeros);
        assert!(enc.len() < 32 * 1024, "{}", enc.len());
        // Allowance 256 KiB: the ratio cap (256x) trips long before 16 MiB.
        let mut d = Decoder::new(Coding::Gzip, 256 << 10);
        let mut total = 0usize;
        let mut fed = 0usize;
        let err = 'outer: {
            for c in enc.chunks(4096) {
                fed += c.len();
                d.push(Bytes::copy_from_slice(c));
                loop {
                    match d.step() {
                        Ok(Some(b)) => {
                            assert!(b.len() <= MAX_STEP_OUTPUT, "{}", b.len());
                            total += b.len();
                        }
                        Ok(None) => break,
                        Err(e) => break 'outer e,
                    }
                }
            }
            panic!("not cut: {total} bytes");
        };
        assert!(matches!(err, DecodeError::TooLarge { .. }), "{err}");
        let allowed = (256 << 10) + fed as u64 * MAX_RATIO;
        assert!(total as u64 <= allowed, "{total} > {allowed}");
        // Nothing more comes out afterwards.
        assert!(matches!(d.step(), Ok(None)));

        // The same body within a generous allowance decodes fully.
        assert_eq!(
            decode(Coding::Gzip, &enc, 4096, 16 << 20).unwrap().len(),
            16 << 20
        );
    }

    #[test]
    fn huge_gzip_header_field_is_refused() {
        // FNAME without a terminator: header fields are capped at 64 KiB.
        let mut enc = vec![0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 3];
        enc.extend(std::iter::repeat_n(b'a', 200_000));
        assert!(matches!(
            decode(Coding::Gzip, &enc, 4096, BIG),
            Err(DecodeError::Corrupt("gzip", _))
        ));
        // A long but bounded FEXTRA is skipped.
        let mut enc = vec![0x1f, 0x8b, 8, FEXTRA, 0, 0, 0, 0, 0, 3];
        enc.extend(u16::MAX.to_le_bytes());
        enc.extend(std::iter::repeat_n(b'e', usize::from(u16::MAX)));
        enc.extend(raw_deflate(b"ok"));
        enc.extend(gzip_trailer(b"ok"));
        assert_eq!(decode(Coding::Gzip, &enc, 1000, BIG).unwrap(), b"ok");
    }

    fn brotli(data: &[u8], quality: i32, lgwin: i32) -> Vec<u8> {
        let params = brotli::enc::BrotliEncoderParams {
            quality,
            lgwin,
            ..Default::default()
        };
        let mut out = Vec::new();
        brotli::BrotliCompress(&mut &data[..], &mut out, &params).unwrap();
        out
    }

    fn zstd(data: &[u8]) -> Vec<u8> {
        ruzstd::encoding::compress_to_vec(data, ruzstd::encoding::CompressionLevel::Fastest)
    }

    /// A hand-made zstd frame: `fhd` (with its window descriptor and
    /// optional fields in `fields`), then `blocks` of (type, size,
    /// content); the last block is marked last.
    fn zstd_frame(fhd: u8, fields: &[u8], blocks: &[(u32, usize, &[u8])]) -> Vec<u8> {
        let mut f = ZSTD_MAGIC.to_le_bytes().to_vec();
        f.push(fhd);
        f.extend_from_slice(fields);
        for (i, (kind, size, content)) in blocks.iter().enumerate() {
            let last = u32::from(i + 1 == blocks.len());
            let h = (*size as u32) << 3 | kind << 1 | last;
            f.extend_from_slice(&h.to_le_bytes()[..3]);
            f.extend_from_slice(content);
        }
        f
    }

    /// Window descriptor of a 2^log byte window.
    fn zstd_window(log: u8) -> u8 {
        (log - 10) << 3
    }

    fn skippable_frame(data: &[u8]) -> Vec<u8> {
        let mut f = (ZSTD_SKIPPABLE | 7).to_le_bytes().to_vec();
        f.extend((data.len() as u32).to_le_bytes());
        f.extend_from_slice(data);
        f
    }

    #[test]
    fn brotli_and_zstd_in_any_chunking() {
        let data = sample();
        // Quality 11 with the largest standard window (slow to encode in
        // a debug build: a shorter input).
        let short = &data[..64 << 10];
        let uncompressed = ruzstd::encoding::compress_to_vec(
            &data[..],
            ruzstd::encoding::CompressionLevel::Uncompressed,
        );
        let cases: [(Coding, &[u8], Vec<u8>); 4] = [
            (Coding::Brotli, &data, brotli(&data, 5, 22)),
            (Coding::Brotli, short, brotli(short, 11, 24)),
            (Coding::Zstd, &data, zstd(&data)),
            (Coding::Zstd, &data, uncompressed),
        ];
        for (coding, plain, enc) in &cases {
            for size in [1, 2, 3, 7, 1000, 16 * 1024 + 1, enc.len()] {
                let out = decode(*coding, enc, size, BIG).unwrap();
                assert!(out == *plain, "{coding:?} in chunks of {size}");
            }
        }
        // Small and empty payloads.
        for data in [&b""[..], b"x", b"{}"] {
            assert_eq!(
                decode(Coding::Brotli, &brotli(data, 5, 22), 1, BIG).unwrap(),
                data
            );
            assert_eq!(decode(Coding::Zstd, &zstd(data), 1, BIG).unwrap(), data);
        }
    }

    #[test]
    fn brotli_flushed_stream_yields_each_event_with_its_chunk() {
        let mut e = brotli::CompressorWriter::new(Vec::new(), 4096, 5, 22);
        let mut d = Decoder::new(Coding::Brotli, BIG);
        for i in 0..50 {
            let ev = format!("data: {{\"n\":{i}}}\n\n");
            e.write_all(ev.as_bytes()).unwrap();
            e.flush().unwrap();
            d.push(Bytes::from(std::mem::take(e.get_mut())));
            let mut got = Vec::new();
            while let Some(b) = d.step().unwrap() {
                got.extend_from_slice(&b);
            }
            assert_eq!(got, ev.as_bytes(), "event {i}");
        }
        d.push(Bytes::from(e.into_inner()));
        assert!(d.step().unwrap().is_none());
        d.finish().unwrap();
    }

    #[test]
    fn zstd_output_is_released_per_frame_and_beyond_the_window() {
        // A frame per event: each comes out with its chunk.
        let mut d = Decoder::new(Coding::Zstd, BIG);
        for i in 0..20 {
            let ev = format!("data: {{\"n\":{i}}}\n\n");
            d.push(Bytes::from(zstd(ev.as_bytes())));
            let mut got = Vec::new();
            while let Some(b) = d.step().unwrap() {
                got.extend_from_slice(&b);
            }
            assert_eq!(got, ev.as_bytes(), "event {i}");
        }
        d.finish().unwrap();

        // One frame (1 KiB window) of raw blocks: decoded bytes beyond
        // the window come out as blocks arrive, the rest at the end.
        let ev = vec![b'e'; 1000];
        let blocks: Vec<(u32, usize, &[u8])> = (0..8).map(|_| (0, ev.len(), &ev[..])).collect();
        let frame = zstd_frame(0, &[zstd_window(10)], &blocks);
        let mut d = Decoder::new(Coding::Zstd, BIG);
        let (head, tail) = frame.split_at(frame.len() - 1003);
        d.push(Bytes::copy_from_slice(head));
        let mut got = 0;
        while let Some(b) = d.step().unwrap() {
            got += b.len();
        }
        assert!((7000 - 1024..7000).contains(&got), "{got}");
        d.push(Bytes::copy_from_slice(tail));
        while let Some(b) = d.step().unwrap() {
            got += b.len();
        }
        assert_eq!(got, 8000);
        d.finish().unwrap();
    }

    #[test]
    fn zstd_blocks_held_in_the_window_report_progress() {
        // One frame with a 1 MiB window: nothing comes out before its end,
        // but every whole block decoded is reported once as an empty chunk.
        let ev = b"data: {}\n\n";
        let blocks: Vec<(u32, usize, &[u8])> = (0..4).map(|_| (0, ev.len(), &ev[..])).collect();
        let frame = zstd_frame(0, &[zstd_window(20)], &blocks);
        let mut d = Decoder::new(Coding::Zstd, BIG);
        // The frame header alone decodes no block.
        d.push(Bytes::copy_from_slice(&frame[..6]));
        assert!(d.step().unwrap().is_none());
        let block = 3 + ev.len();
        let mut at = 6;
        for i in 0..3 {
            // Half a block is not progress; the other half completes it.
            d.push(Bytes::copy_from_slice(&frame[at..at + block / 2]));
            assert!(d.step().unwrap().is_none(), "block {i}, first half");
            d.push(Bytes::copy_from_slice(&frame[at + block / 2..at + block]));
            at += block;
            let b = d.step().unwrap().expect("progress");
            assert!(b.is_empty(), "block {i}: {b:?}");
            assert!(d.step().unwrap().is_none(), "block {i}: reported once");
        }
        d.push(Bytes::copy_from_slice(&frame[at..]));
        let mut got = Vec::new();
        while let Some(b) = d.step().unwrap() {
            got.extend_from_slice(&b);
        }
        assert_eq!(got, ev.repeat(4));
        d.finish().unwrap();
    }

    #[test]
    fn zstd_frame_checks() {
        let data = sample();
        // Concatenated frames and skippable frames.
        let mut enc = skippable_frame(b"skip me");
        enc.extend(zstd(b"first "));
        enc.extend(skippable_frame(b""));
        enc.extend(zstd(b"second"));
        for size in [1, 4, enc.len()] {
            assert_eq!(
                decode(Coding::Zstd, &enc, size, BIG).unwrap(),
                b"first second"
            );
        }
        // A declared frame size, right (2-byte field: +256) and wrong.
        let raw = vec![b'r'; 300];
        let ok = zstd_frame(0x40, &[zstd_window(10), 44, 0], &[(0, 300, &raw)]);
        assert_eq!(decode(Coding::Zstd, &ok, 7, BIG).unwrap(), raw);
        let short = zstd_frame(0x40, &[zstd_window(10), 45, 0], &[(0, 300, &raw)]);
        let single = zstd_frame(0x20, &[5], &[(0, 3, b"abc")]);
        // Content checksum flipped.
        let mut sum = zstd(&data);
        let n = sum.len();
        sum[n - 1] ^= 1;
        // Window over 8 MiB; a dictionary; the reserved header bit; the
        // reserved block type; an oversized block.
        let window = zstd_frame(0, &[zstd_window(24)], &[(0, 3, b"abc")]);
        let dict = zstd_frame(0x01, &[zstd_window(10), 7], &[(0, 3, b"abc")]);
        let reserved = zstd_frame(0x08, &[zstd_window(10)], &[(0, 3, b"abc")]);
        let block_type = zstd_frame(0, &[zstd_window(10)], &[(3, 3, b"abc")]);
        let big_block = zstd_frame(0, &[zstd_window(20)], &[(1, ZSTD_MAX_BLOCK + 1, b"a")]);
        for (what, bad) in [
            ("size", short),
            ("single segment size", single),
            ("checksum", sum),
            ("window", window),
            ("dictionary", dict),
            ("reserved bit", reserved),
            ("block type", block_type),
            ("block size", big_block),
        ] {
            assert!(
                matches!(
                    decode(Coding::Zstd, &bad, 5, BIG),
                    Err(DecodeError::Corrupt("zstd", _))
                ),
                "{what}"
            );
        }
        // The largest RFC 9659 window is accepted.
        let eight = zstd_frame(0, &[zstd_window(23)], &[(0, 3, b"abc")]);
        assert_eq!(decode(Coding::Zstd, &eight, 5, BIG).unwrap(), b"abc");
    }

    #[test]
    fn brotli_and_zstd_corrupt_truncated_and_trailing_data_are_errors() {
        let data = sample();
        let br = brotli(&data, 5, 22);
        let zs = zstd(&data);
        for (coding, enc) in [(Coding::Brotli, &br), (Coding::Zstd, &zs)] {
            let name = coding.name();
            // Truncated anywhere: refused at the end.
            for cut in [1, 2, enc.len() / 2, enc.len() - 1] {
                assert!(
                    matches!(decode(coding, &enc[..cut], 100, BIG), Err(DecodeError::Corrupt(n, _)) if n == name),
                    "{name} cut at {cut}"
                );
            }
            // Not compressed at all.
            assert!(
                decode(coding, b"{\"plain\":\"json\", \"x\": 1}", 4, BIG).is_err(),
                "{name}"
            );
            // An empty body stays empty.
            assert_eq!(decode(coding, b"", 1, BIG).unwrap(), b"", "{name}");
        }
        // Data after the end of a brotli stream; after a zstd frame (not
        // a frame).
        let mut t = brotli(b"abc", 5, 22);
        t.extend_from_slice(b"junk");
        assert!(matches!(
            decode(Coding::Brotli, &t, 3, BIG),
            Err(DecodeError::Trailing("br"))
        ));
        let mut t = zstd(b"abc");
        t.extend_from_slice(b"junk");
        assert!(matches!(
            decode(Coding::Zstd, &t, 3, BIG),
            Err(DecodeError::Corrupt("zstd", _))
        ));
        // Corrupt brotli data.
        let mut bad = br.clone();
        for b in &mut bad[10..40] {
            *b = !*b;
        }
        assert!(decode(Coding::Brotli, &bad, 64, BIG).is_err());
        // A large-window brotli stream (RFC 7932 extension) is refused.
        let params = brotli::enc::BrotliEncoderParams {
            quality: 5,
            lgwin: 25,
            large_window: true,
            ..Default::default()
        };
        let mut large = Vec::new();
        brotli::BrotliCompress(&mut &data[..], &mut large, &params).unwrap();
        assert!(matches!(
            decode(Coding::Brotli, &large, 1000, BIG),
            Err(DecodeError::Corrupt("br", _))
        ));
    }

    /// Feeds `enc` in 4 KiB chunks with a 256 KiB allowance: the ratio cap
    /// cuts it; (bytes handed out, compressed bytes fed, error).
    fn bomb(coding: Coding, enc: &[u8]) -> (u64, u64, DecodeError) {
        let mut d = Decoder::new(coding, 256 << 10);
        let mut total = 0u64;
        let mut fed = 0u64;
        for c in enc.chunks(4096) {
            fed += c.len() as u64;
            d.push(Bytes::copy_from_slice(c));
            loop {
                match d.step() {
                    Ok(Some(b)) => {
                        assert!(b.len() <= MAX_STEP_OUTPUT, "{}", b.len());
                        total += b.len() as u64;
                    }
                    Ok(None) => break,
                    Err(e) => {
                        assert!(matches!(d.step(), Ok(None)));
                        return (total, fed, e);
                    }
                }
            }
        }
        panic!("{coding:?} not cut: {total} bytes");
    }

    #[test]
    fn brotli_and_zstd_decompression_bombs_are_cut() {
        let zeros = vec![0u8; 16 << 20];
        // brotli: 16 MiB of zeros in a few bytes.
        let br = brotli(&zeros, 5, 22);
        assert!(br.len() < 4096, "{}", br.len());
        // zstd: RLE blocks, 4 bytes for 128 KiB each (128 KiB window).
        let blocks: Vec<(u32, usize, &[u8])> =
            (0..128).map(|_| (1, ZSTD_MAX_BLOCK, &b"\0"[..])).collect();
        let zs = zstd_frame(0, &[zstd_window(17)], &blocks);
        for (coding, enc) in [(Coding::Brotli, br), (Coding::Zstd, zs)] {
            let (total, fed, err) = bomb(coding, &enc);
            assert!(
                matches!(err, DecodeError::TooLarge { .. }),
                "{coding:?}: {err}"
            );
            assert!(
                total <= (256 << 10) + fed * MAX_RATIO,
                "{coding:?}: {total}"
            );
            // Within a generous allowance it decodes fully.
            assert_eq!(
                decode(coding, &enc, 4096, 16 << 20).unwrap().len(),
                16 << 20
            );
        }
    }

    #[test]
    fn zlib_header_detection() {
        // Common zlib headers (levels / window sizes).
        for (a, b) in [
            (0x78, 0x01),
            (0x78, 0x5e),
            (0x78, 0x9c),
            (0x78, 0xda),
            (0x48, 0x0d),
        ] {
            assert!(is_zlib_header(a, b), "{a:x} {b:x}");
        }
        // Raw deflate block headers and junk.
        for (a, b) in [
            (0xcb, 0x48),
            (0x4b, 0x4c),
            (0x01, 0x00),
            (0x78, 0x00),
            (0x7f, 0xff),
        ] {
            assert!(!is_zlib_header(a, b), "{a:x} {b:x}");
        }
    }
}
