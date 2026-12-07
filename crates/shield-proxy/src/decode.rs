//! Content decoding of upstream response bodies.
//!
//! Shield asks the model server for `Accept-Encoding: identity`, but a hop
//! in between (a reverse proxy, an API gateway) may compress anyway. One
//! `gzip` (`x-gzip`) or `deflate` layer is decoded here, incrementally, with
//! flate2's pure-Rust miniz_oxide backend. `deflate` is accepted with the
//! zlib wrapper (RFC 1950) or as raw deflate (RFC 1951), like browsers do.
//! Any other coding (`br`, `zstd`, ...) or more than one layer
//! (`gzip, gzip`) keeps the 502 `upstream_encoding`.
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

use std::io::Write;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::http::StatusCode;
use bytes::{Buf, Bytes};
use flate2::write::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use futures::{Stream, StreamExt};

use crate::error::ApiError;
use crate::sse::UpstreamFailure;
use crate::state::AppState;

/// Decoded bytes allowed per compressed byte received (beyond the
/// `max_response_mb` allowance).
pub(crate) const MAX_RATIO: u64 = 256;
/// Compressed bytes handed to the decoder per write; each write yields at
/// most flate2's 32 KiB output buffer plus the flush of its window.
const INPUT_STEP: usize = 16 * 1024;
/// Upper bound of one decoded item (checked in debug builds and tests).
pub(crate) const MAX_STEP_OUTPUT: usize = 128 * 1024;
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
    Corrupt(&'static str, std::io::Error),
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

enum State {
    Gzip(MultiGzDecoder<Vec<u8>>),
    Zlib(ZlibDecoder<Vec<u8>>),
    Raw(DeflateDecoder<Vec<u8>>),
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
            Coding::Gzip => State::Gzip(MultiGzDecoder::new(Vec::new())),
            Coding::Deflate => State::Sniff(Vec::with_capacity(2)),
            Coding::Identity => unreachable!("identity bodies are not decoded"),
        };
        Self {
            coding,
            state,
            pending: Bytes::new(),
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

    fn corrupt(&self, e: std::io::Error) -> DecodeError {
        DecodeError::Corrupt(self.coding.name(), e)
    }

    /// Accounts `out` against the limit.
    fn emit(&mut self, out: Vec<u8>) -> Result<Option<Bytes>, DecodeError> {
        if out.is_empty() {
            return Ok(None);
        }
        debug_assert!(out.len() <= MAX_STEP_OUTPUT, "{}", out.len());
        self.decoded = self.decoded.saturating_add(out.len() as u64);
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
        Ok(Some(Bytes::from(out)))
    }

    /// Decodes queued input until it yields output (at most
    /// [`MAX_STEP_OUTPUT`] bytes) or the queue is empty (`None`).
    pub(crate) fn step(&mut self) -> Result<Option<Bytes>, DecodeError> {
        loop {
            if self.pending.is_empty() {
                return Ok(None);
            }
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
                    let zlib = is_zlib_header(head[0], head[1]);
                    let mut again = std::mem::take(head);
                    again.extend_from_slice(&self.pending[take..]);
                    self.pending = Bytes::from(again);
                    self.state = if zlib {
                        State::Zlib(ZlibDecoder::new(Vec::new()))
                    } else {
                        State::Raw(DeflateDecoder::new(Vec::new()))
                    };
                    continue;
                }
                State::Finished => return Err(DecodeError::Trailing(self.coding.name())),
                // `write` decodes into flate2's buffer (one 32 KiB run),
                // `flush` moves that and the rest of the window to our Vec.
                State::Gzip(d) => d
                    .write(input)
                    .and_then(|n| d.flush().map(|()| (n, std::mem::take(d.get_mut())))),
                State::Zlib(d) => d
                    .write(input)
                    .and_then(|n| d.flush().map(|()| (n, std::mem::take(d.get_mut())))),
                State::Raw(d) => d
                    .write(input)
                    .and_then(|n| d.flush().map(|()| (n, std::mem::take(d.get_mut())))),
            };
            let (n, out) = match res {
                Ok(x) => x,
                Err(e) => {
                    let err = self.corrupt(e);
                    self.state = State::Finished;
                    self.pending = Bytes::new();
                    return Err(err);
                }
            };
            if n == 0 && out.is_empty() {
                // The stream ended; whatever follows is not part of it.
                self.state = State::Finished;
                return Err(DecodeError::Trailing(self.coding.name()));
            }
            self.pending.advance(n);
            if let Some(b) = self.emit(out)? {
                return Ok(Some(b));
            }
        }
    }

    /// End of the body: checks that the compressed stream is complete
    /// (gzip CRC and length) and returns the last output. An empty body is
    /// accepted as empty.
    pub(crate) fn finish(&mut self) -> Result<Option<Bytes>, DecodeError> {
        debug_assert!(self.pending.is_empty());
        let state = std::mem::replace(&mut self.state, State::Finished);
        let res = match state {
            State::Finished => return Ok(None),
            _ if self.encoded == 0 => return Ok(None),
            State::Sniff(_) => Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "incomplete deflate stream",
            )),
            State::Gzip(mut d) => d.try_finish().map(|()| std::mem::take(d.get_mut())),
            State::Zlib(mut d) => d.try_finish().map(|()| std::mem::take(d.get_mut())),
            State::Raw(mut d) => d.try_finish().map(|()| std::mem::take(d.get_mut())),
        };
        match res {
            Ok(out) => self.emit(out),
            Err(e) => Err(self.corrupt(e)),
        }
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
                    Ok(Some(b)) => Some(Ok(b)),
                    Ok(None) => None,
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
mod tests {
    use super::*;
    use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
    use flate2::Compression;
    use reqwest::header::{HeaderMap, HeaderValue, CONTENT_ENCODING};

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn zlib(data: &[u8]) -> Vec<u8> {
        let mut e = ZlibEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

    fn raw_deflate(data: &[u8]) -> Vec<u8> {
        let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
        e.write_all(data).unwrap();
        e.finish().unwrap()
    }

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
        if let Some(b) = d.finish()? {
            assert!(b.len() <= MAX_STEP_OUTPUT, "{}", b.len());
            out.extend_from_slice(&b);
        }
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
        let mut e = GzEncoder::new(Vec::new(), Compression::default());
        let mut d = Decoder::new(Coding::Gzip, BIG);
        for i in 0..50 {
            let ev = format!("data: {{\"n\":{i}}}\n\n");
            e.write_all(ev.as_bytes()).unwrap();
            e.flush().unwrap();
            let chunk = std::mem::take(e.get_mut());
            d.push(Bytes::from(chunk));
            let mut got = Vec::new();
            while let Some(b) = d.step().unwrap() {
                got.extend_from_slice(&b);
            }
            assert_eq!(got, ev.as_bytes(), "event {i}");
        }
        let tail = e.finish().unwrap();
        d.push(Bytes::from(tail));
        assert!(d.step().unwrap().is_none());
        assert!(d.finish().unwrap().is_none());
    }

    #[test]
    fn concatenated_gzip_members_are_decoded() {
        let mut enc = gzip(b"first ");
        enc.extend(gzip(b"second"));
        for size in [1, 5, enc.len()] {
            assert_eq!(
                decode(Coding::Gzip, &enc, size, BIG).unwrap(),
                b"first second"
            );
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
        // Missing trailer (CRC / length).
        assert!(decode(Coding::Gzip, &enc[..enc.len() - 4], 100, BIG).is_err());
        // Wrong CRC.
        let mut bad = enc.clone();
        let n = bad.len();
        bad[n - 8] ^= 0xff;
        assert!(decode(Coding::Gzip, &bad, 100, BIG).is_err());
        // Not gzip at all.
        assert!(decode(Coding::Gzip, b"{\"plain\":\"json\"}", 4, BIG).is_err());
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
        // Truncated deflate (also a lone sniffed byte).
        let z = zlib(&data);
        assert!(decode(Coding::Deflate, &z[..z.len() / 2], 64, BIG).is_err());
        assert!(decode(Coding::Deflate, &z[..1], 1, BIG).is_err());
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
        // FNAME without a terminator: flate2 caps header fields at 64 KiB.
        let mut enc = vec![0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 3];
        enc.extend(std::iter::repeat_n(b'a', 200_000));
        assert!(matches!(
            decode(Coding::Gzip, &enc, 4096, BIG),
            Err(DecodeError::Corrupt("gzip", _))
        ));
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
