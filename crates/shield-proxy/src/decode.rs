//! Content decoding of upstream response bodies.
//!
//! Shield asks the model server for `Accept-Encoding: identity`, but a hop
//! in between (a reverse proxy, an API gateway) may compress anyway. One
//! `gzip` (`x-gzip`) or `deflate` layer is decoded here, incrementally,
//! with miniz_oxide's streaming inflate (pure Rust). The gzip framing
//! (RFC 1952) is parsed here: header fields, the CRC-32 and length
//! trailer of every member, concatenated members. `deflate` is accepted
//! with the zlib wrapper (RFC 1950, Adler-32 checked) or as raw deflate
//! (RFC 1951), like browsers do. Any other coding (`br`, `zstd`, ...) or
//! more than one layer (`gzip, gzip`) keeps the 502 `upstream_encoding`.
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
/// task yields (a stream of empty deflate blocks must not hog a worker).
const MAX_CHUNKS_PER_POLL: usize = 64;

/// The content coding of an upstream response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coding {
    Identity,
    Gzip,
    Deflate,
}

impl Coding {
    fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Gzip => "gzip",
            Self::Deflate => "deflate",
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
            } else {
                return Err(text.to_string());
            };
            // One layer only: `gzip, gzip` (or two header lines) is refused.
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
                 (only one gzip or deflate layer is); Shield asks for \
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

enum State {
    Gzip(Box<Gzip>),
    /// zlib-wrapped or raw deflate.
    Inflate(Box<InflateState>),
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
    /// more input (`None`).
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
            State::Sniff(_) | State::Inflate(_) => false,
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
        for bad in [
            &["gzip, gzip"][..],
            &["gzip", "deflate"],
            &["deflate, gzip"],
            &["br"],
            &["zstd"],
            &["compress"],
            &["identity, br"],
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
