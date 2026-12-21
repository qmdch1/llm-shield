//! Byte relay with per-connection upload/total caps, the per-request upload
//! budget (shared by all connections attributed to one request) and a shared
//! idle timer.

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::budget::Lease;

const BUF: usize = 16 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub upload: u64,
    pub total: Option<u64>,
    pub idle: Duration,
}

/// Byte counters and last-activity clock shared by both directions.
#[derive(Debug)]
pub struct Counters {
    pub up: AtomicU64,
    pub down: AtomicU64,
    start: Instant,
    last_ms: AtomicU64,
    /// The request this connection is attributed to (tunnel slot + upload
    /// budget); released when the counters are dropped.
    lease: Option<Lease>,
}

impl Counters {
    pub fn new(lease: Option<Lease>) -> Self {
        Self {
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            start: Instant::now(),
            last_ms: AtomicU64::new(0),
            lease,
        }
    }

    /// Bytes uploaded by every connection of the attributed request.
    pub fn request_up(&self) -> Option<u64> {
        self.lease.as_ref().map(|l| l.usage.uploaded())
    }

    fn now_ms(&self) -> u64 {
        self.start.elapsed().as_millis() as u64
    }

    fn touch(&self) {
        self.last_ms.store(self.now_ms(), Ordering::Relaxed);
    }

    fn idle_for(&self) -> Duration {
        Duration::from_millis(
            self.now_ms()
                .saturating_sub(self.last_ms.load(Ordering::Relaxed)),
        )
    }

    pub fn up(&self) -> u64 {
        self.up.load(Ordering::Relaxed)
    }

    pub fn down(&self) -> u64 {
        self.down.load(Ordering::Relaxed)
    }

    pub fn elapsed(&self) -> Duration {
        self.start.elapsed()
    }

    /// Accounts `n` bytes in direction `dir`; `Err` if a cap would be exceeded.
    pub fn account(&self, dir: Dir, n: u64, lim: &Limits) -> Result<(), End> {
        let (up, down) = (self.up(), self.down());
        if dir == Dir::Up && up + n > lim.upload {
            return Err(End::UploadCap);
        }
        if lim.total.is_some_and(|t| up + down + n > t) {
            return Err(End::TotalCap);
        }
        if dir == Dir::Up {
            if let Some(l) = &self.lease {
                if !l.usage.try_upload(n, l.upload_cap) {
                    return Err(End::RequestUploadCap);
                }
            }
        }
        match dir {
            Dir::Up => self.up.fetch_add(n, Ordering::Relaxed),
            Dir::Down => self.down.fetch_add(n, Ordering::Relaxed),
        };
        self.touch();
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    /// Client -> remote.
    Up,
    /// Remote -> client.
    Down,
}

/// Why a relay ended.
#[derive(Debug)]
pub enum End {
    Eof,
    Idle,
    UploadCap,
    TotalCap,
    /// The attributed request's upload budget is used up.
    RequestUploadCap,
    /// The request the connection was bound to is no longer in flight.
    ContextEnded,
    /// A halt covers the connection (kill switch).
    Halted,
    Error(io::Error),
}

impl End {
    pub fn describe(&self) -> String {
        match self {
            End::Eof => "eof".into(),
            End::Idle => "idle_timeout".into(),
            End::UploadCap => "upload_cap".into(),
            End::TotalCap => "total_cap".into(),
            End::RequestUploadCap => "request_upload_cap".into(),
            End::ContextEnded => "request_context_ended".into(),
            End::Halted => "halted".into(),
            End::Error(e) => format!("error: {e}"),
        }
    }
}

/// Copies `r` -> `w` until EOF, a cap, idle timeout or an error.
pub async fn pump<R, W>(mut r: R, mut w: W, dir: Dir, c: &Counters, lim: &Limits) -> End
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; BUF];
    loop {
        let n = match tokio::time::timeout(lim.idle, r.read(&mut buf)).await {
            Err(_) => {
                if c.idle_for() >= lim.idle {
                    return End::Idle;
                }
                continue;
            }
            Ok(Err(e)) => return End::Error(e),
            Ok(Ok(0)) => {
                let _ = w.shutdown().await;
                return End::Eof;
            }
            Ok(Ok(n)) => n,
        };
        if let Err(end) = c.account(dir, n as u64, lim) {
            return end;
        }
        match tokio::time::timeout(lim.idle, w.write_all(&buf[..n])).await {
            Err(_) => return End::Idle,
            Ok(Err(e)) => return End::Error(e),
            Ok(Ok(())) => {}
        }
    }
}

/// Bidirectional relay. A half-close in one direction keeps the other open;
/// any other end (cap, idle, error) tears down both.
pub async fn splice(client: TcpStream, upstream: TcpStream, c: &Counters, lim: &Limits) -> End {
    let (cr, cw) = client.into_split();
    let (ur, uw) = upstream.into_split();
    let up = pump(cr, uw, Dir::Up, c, lim);
    let down = pump(ur, cw, Dir::Down, c, lim);
    tokio::pin!(up, down);
    let (mut up_done, mut down_done) = (false, false);
    loop {
        tokio::select! {
            e = &mut up, if !up_done => {
                if !matches!(e, End::Eof) { return e; }
                up_done = true;
            }
            e = &mut down, if !down_done => {
                if !matches!(e, End::Eof) { return e; }
                down_done = true;
            }
        }
        if up_done && down_done {
            return End::Eof;
        }
    }
}
