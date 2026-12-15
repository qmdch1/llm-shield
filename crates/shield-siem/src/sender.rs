//! The background sender of one target: connect, write, reconnect.

use std::future::{poll_fn, Future};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::task::Poll;
use std::time::Duration;

use shield_config::SyslogFraming;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::{sleep, sleep_until, timeout, Instant};

use crate::filter::Filter;
use crate::message::{clip, Formatter};
use crate::queue::Queue;
use crate::tls::TlsClient;
use crate::SiemTargetStats;

/// Connect (resolution and TLS handshake included).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// A new connection must stay open this long before anything is written to
/// it: a collector that rejects the client (TLS 1.3 reports a missing client
/// certificate only after the handshake) does so at once, and what had
/// already been written would be lost.
const SETTLE: Duration = Duration::from_millis(250);
const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(60);
/// A connection that lasted this long resets the backoff.
const STABLE: Duration = Duration::from_secs(5);
/// Pause between attempts while flushing at shutdown.
const SHUTDOWN_RETRY: Duration = Duration::from_millis(100);
/// How often the address of a udp target is resolved again.
const UDP_RESOLVE_EVERY: Duration = Duration::from_secs(60);
/// A datagram that cannot be sent this many times is given up (counted in
/// `dropped`).
const UDP_ATTEMPTS: u32 = 5;
/// Failure warnings per target.
const WARN_EVERY: Duration = Duration::from_secs(60);
/// Time to flush once every handle is gone without a shutdown.
const ORPHAN_BUDGET: Duration = Duration::from_secs(1);
const MAX_ERROR_CHARS: usize = 200;

#[derive(Clone)]
pub(crate) enum Connector {
    Udp,
    Tcp,
    Tls(TlsClient),
}

impl Connector {
    pub(crate) fn transport(&self) -> &'static str {
        match self {
            Connector::Udp => "udp",
            Connector::Tcp => "tcp",
            Connector::Tls(_) => "tls",
        }
    }
}

/// What the sinks, the sender task and `stats` share.
pub(crate) struct Target {
    name: String,
    pub(crate) filter: Filter,
    pub(crate) formatter: Formatter,
    pub(crate) queue: Queue,
    transport: &'static str,
    connected: AtomicBool,
    sent: AtomicU64,
    failed: AtomicU64,
    /// Restarts of the sender task after it ended unexpectedly (a panic).
    restarts: AtomicU64,
    last_error: Mutex<Option<String>>,
    /// Unit tests only: the next this many udp sends fail.
    #[cfg(test)]
    pub(crate) fail_sends: std::sync::atomic::AtomicU32,
    /// Unit tests only: the sender panics before it writes the next message.
    #[cfg(test)]
    pub(crate) panic_next: AtomicBool,
    /// Unit tests only: a restart waits while this is set.
    #[cfg(test)]
    pub(crate) hold_restart: AtomicBool,
    #[cfg(test)]
    pub(crate) restart_released: tokio::sync::Notify,
}

impl Target {
    pub(crate) fn new(
        name: String,
        transport: &'static str,
        filter: Filter,
        formatter: Formatter,
        capacity: usize,
    ) -> Self {
        Self {
            name,
            filter,
            formatter,
            queue: Queue::new(capacity),
            transport,
            connected: AtomicBool::new(false),
            sent: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            restarts: AtomicU64::new(0),
            last_error: Mutex::new(None),
            #[cfg(test)]
            fail_sends: std::sync::atomic::AtomicU32::new(0),
            #[cfg(test)]
            panic_next: AtomicBool::new(false),
            #[cfg(test)]
            hold_restart: AtomicBool::new(false),
            #[cfg(test)]
            restart_released: tokio::sync::Notify::new(),
        }
    }

    pub(crate) fn stats(&self) -> SiemTargetStats {
        SiemTargetStats {
            name: self.name.clone(),
            transport: self.transport,
            connected: self.connected.load(Ordering::Relaxed),
            queued: self.queue.len(),
            sent: self.sent.load(Ordering::Relaxed),
            dropped: self.queue.dropped(),
            failed: self.failed.load(Ordering::Relaxed),
            restarts: self.restarts.load(Ordering::Relaxed),
            last_error: self
                .last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        }
    }

    /// The message in flight was written.
    fn delivered(&self) {
        self.sent.fetch_add(1, Ordering::Relaxed);
        self.queue.done();
    }

    /// Unit tests only: panics when a test asked for it.
    #[cfg(test)]
    fn panic_if_asked(&self) {
        if self.panic_next.swap(false, Ordering::Relaxed) {
            panic!("siem sender panic requested by a test");
        }
    }
}

/// Aborts the task when dropped (the supervisor itself is aborted at the
/// end of a shutdown budget).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Runs the sender of one target ([`run`]) as a task of its own and starts
/// it again when it ends unexpectedly (a panic): the status shows the
/// target as not connected, counts the restart and names the panic in
/// `last_error`; the next start follows after a back-off (1 s doubling up
/// to 60 s, reset after a minute without a panic). Messages stay queued
/// meanwhile. A message that was being written at two panics in a row is
/// given up (counted in `dropped`), so one message cannot stop the
/// target for good. Returns when the sender ends normally (shutdown).
pub(crate) async fn supervise(
    target: std::sync::Arc<Target>,
    connector: Connector,
    host: String,
    port: u16,
    framing: SyslogFraming,
    mut stop: Stop,
) {
    let mut backoff = Backoff::new();
    let mut in_flight_at_last_panic: Option<std::sync::Arc<str>> = None;
    loop {
        let started = Instant::now();
        let mut task = AbortOnDrop(tokio::spawn(run(
            target.clone(),
            connector.clone(),
            host.clone(),
            port,
            framing,
            stop.clone(),
        )));
        let res = (&mut task.0).await;
        drop(task);
        let err = match res {
            Ok(()) => return,
            Err(e) if e.is_cancelled() => return,
            Err(e) => e,
        };
        target.connected.store(false, Ordering::Relaxed);
        let in_flight = target.queue.in_flight();
        let repeat = in_flight
            .as_ref()
            .zip(in_flight_at_last_panic.as_ref())
            .is_some_and(|(a, b)| std::sync::Arc::ptr_eq(a, b));
        if repeat {
            target.queue.give_up();
            in_flight_at_last_panic = None;
        } else {
            in_flight_at_last_panic = in_flight;
        }
        if started.elapsed() >= Duration::from_secs(60) {
            backoff.reset();
        }
        let delay = backoff.next();
        let why = clip(&err.to_string(), MAX_ERROR_CHARS).to_string();
        let restarts = target.restarts.fetch_add(1, Ordering::Relaxed) + 1;
        *target.last_error.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(format!("sender task panicked ({why}); restarting"));
        tracing::error!(
            siem_target = %target.name,
            error = %why,
            restarts,
            gave_up_message = repeat,
            restart_in_s = delay.as_secs(),
            "siem sender task failed; restarting it (messages stay queued)"
        );
        #[cfg(test)]
        while target.hold_restart.load(Ordering::Relaxed) {
            target.restart_released.notified().await;
        }
        pause(delay, &mut stop).await;
    }
}

/// Counts a send / connect error and warns: the first one, then at most once
/// per [`WARN_EVERY`] with the number of failures in between. Never the
/// message.
#[derive(Default)]
struct Failures {
    warned: Option<Instant>,
    unreported: u64,
}

impl Failures {
    fn record(&mut self, target: &Target, what: &str, error: &str) {
        let error = clip(error, MAX_ERROR_CHARS);
        target.failed.fetch_add(1, Ordering::Relaxed);
        *target.last_error.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(format!("{what}: {error}"));
        if self.warned.is_some_and(|at| at.elapsed() < WARN_EVERY) {
            self.unreported += 1;
            return;
        }
        tracing::warn!(
            siem_target = %target.name,
            error = %error,
            failures_since_last_warning = self.unreported,
            queued = target.queue.len(),
            dropped = target.queue.dropped(),
            "siem {what} failed; messages are queued and retried"
        );
        self.warned = Some(Instant::now());
        self.unreported = 0;
    }
}

struct Backoff(Duration);

impl Backoff {
    fn new() -> Self {
        Self(MIN_BACKOFF)
    }

    /// The delay before the next attempt; the one after is twice as long.
    fn next(&mut self) -> Duration {
        let delay = self.0;
        self.0 = (delay * 2).min(MAX_BACKOFF);
        delay
    }

    fn reset(&mut self) {
        self.0 = MIN_BACKOFF;
    }
}

type Stop = watch::Receiver<Option<Instant>>;

/// Shutdown was asked for, or every handle is gone.
fn stopping(stop: &Stop) -> bool {
    stop.borrow().is_some() || stop.has_changed().is_err()
}

/// Resolves when the sender has to give up: the shutdown deadline.
async fn deadline(mut stop: Stop) {
    loop {
        let at = *stop.borrow_and_update();
        match at {
            Some(at) => {
                // A shorter deadline may replace this one.
                tokio::select! {
                    _ = sleep_until(at) => return,
                    changed = stop.changed() => {
                        if changed.is_err() {
                            return sleep_until(at).await;
                        }
                    }
                }
            }
            None => {
                if stop.changed().await.is_err() {
                    return sleep(ORPHAN_BUDGET).await;
                }
            }
        }
    }
}

/// Waits before another attempt; a shutdown cuts the wait short.
async fn pause(delay: Duration, stop: &mut Stop) {
    if stopping(stop) {
        sleep(SHUTDOWN_RETRY).await;
        return;
    }
    tokio::select! {
        _ = sleep(delay) => {}
        _ = stop.changed() => {}
    }
}

pub(crate) async fn run(
    target: std::sync::Arc<Target>,
    connector: Connector,
    host: String,
    port: u16,
    framing: SyslogFraming,
    stop: Stop,
) {
    let work: Pin<Box<dyn Future<Output = ()> + Send + '_>> = match connector {
        Connector::Udp => Box::pin(run_udp(&target, &host, port, stop.clone())),
        Connector::Tcp => Box::pin(run_stream(
            &target,
            None,
            &host,
            port,
            framing,
            stop.clone(),
        )),
        Connector::Tls(tls) => Box::pin(run_stream(
            &target,
            Some(tls),
            &host,
            port,
            framing,
            stop.clone(),
        )),
    };
    tokio::select! {
        _ = work => {}
        _ = deadline(stop) => {}
    }
    target.connected.store(false, Ordering::Relaxed);
    let unsent = target.queue.len();
    if unsent > 0 {
        tracing::warn!(
            siem_target = %target.name,
            unsent,
            "siem stopped with messages still queued; they are lost"
        );
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

async fn connect(tls: Option<&TlsClient>, host: &str, port: u16) -> io::Result<Box<dyn Stream>> {
    let tcp = TcpStream::connect((host, port)).await?;
    // One write per message: do not hold it back for more.
    let _ = tcp.set_nodelay(true);
    let mut stream: Box<dyn Stream> = match tls {
        None => Box::new(tcp),
        Some(tls) => Box::new(tls.connector.connect(tls.server_name.clone(), tcp).await?),
    };
    tokio::select! {
        why = closed(&mut stream) => Err(why),
        _ = sleep(SETTLE) => Ok(stream),
    }
}

fn eof() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "connection closed by the collector",
    )
}

/// Resolves when the collector closes the connection. Collectors send
/// nothing; whatever arrives is discarded. Cancel safe.
async fn closed(stream: &mut Box<dyn Stream>) -> io::Error {
    let mut buf = [0u8; 256];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => return eof(),
            Ok(_) => {}
            Err(e) => return e,
        }
    }
}

/// Whether the collector has closed the connection, without waiting. A write
/// to such a connection usually succeeds and the message is lost.
async fn closed_already(stream: &mut Box<dyn Stream>) -> Option<io::Error> {
    let mut buf = [0u8; 256];
    poll_fn(|cx| {
        for _ in 0..8 {
            let mut read = ReadBuf::new(&mut buf);
            match Pin::new(&mut *stream).poll_read(cx, &mut read) {
                Poll::Pending => break,
                Poll::Ready(Ok(())) if read.filled().is_empty() => return Poll::Ready(Some(eof())),
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Some(e)),
            }
        }
        Poll::Ready(None)
    })
    .await
}

fn frame(message: &str, framing: SyslogFraming) -> Vec<u8> {
    match framing {
        SyslogFraming::Newline => {
            let mut out = Vec::with_capacity(message.len() + 1);
            out.extend_from_slice(message.as_bytes());
            out.push(b'\n');
            out
        }
        SyslogFraming::OctetCounting => format!("{} {message}", message.len()).into_bytes(),
    }
}

async fn write(stream: &mut Box<dyn Stream>, bytes: &[u8]) -> io::Result<()> {
    if let Some(why) = closed_already(stream).await {
        return Err(why);
    }
    let write = async {
        stream.write_all(bytes).await?;
        stream.flush().await
    };
    timeout(WRITE_TIMEOUT, write)
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

/// Ends the connection so that what was written arrives: closing a socket
/// with unread input would reset it.
async fn close(mut stream: Box<dyn Stream>) {
    let end = async {
        if stream.shutdown().await.is_ok() {
            closed(&mut stream).await;
        }
    };
    let _ = timeout(Duration::from_secs(1), end).await;
}

async fn run_stream(
    target: &Target,
    tls: Option<TlsClient>,
    host: &str,
    port: u16,
    framing: SyslogFraming,
    mut stop: Stop,
) {
    let mut failures = Failures::default();
    let mut backoff = Backoff::new();
    loop {
        if stopping(&stop) && target.queue.len() == 0 {
            return;
        }
        let attempt = timeout(CONNECT_TIMEOUT, connect(tls.as_ref(), host, port));
        let mut stream = match attempt
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
        {
            Ok(stream) => stream,
            Err(e) => {
                failures.record(target, "connect", &e.to_string());
                pause(backoff.next(), &mut stop).await;
                continue;
            }
        };
        let since = Instant::now();
        target.connected.store(true, Ordering::Relaxed);
        tracing::info!(siem_target = %target.name, "siem collector connected");

        let broken = loop {
            let Some(message) = target.queue.take() else {
                if stopping(&stop) {
                    target.connected.store(false, Ordering::Relaxed);
                    return close(stream).await;
                }
                tokio::select! {
                    _ = target.queue.ready.notified() => {}
                    _ = stop.changed() => {}
                    why = closed(&mut stream) => break why,
                }
                continue;
            };
            #[cfg(test)]
            target.panic_if_asked();
            match write(&mut stream, &frame(&message, framing)).await {
                Ok(()) => target.delivered(),
                Err(e) => break e,
            }
        };
        target.connected.store(false, Ordering::Relaxed);
        drop(stream);
        failures.record(target, "connection", &broken.to_string());
        if since.elapsed() >= STABLE {
            backoff.reset();
        }
        pause(backoff.next(), &mut stop).await;
    }
}

async fn resolve(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let found = timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, port)))
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))?;
    let found: Vec<SocketAddr> = found.collect();
    if found.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the name has no address",
        ));
    }
    Ok(found)
}

/// A socket connected to `peer`, so that ICMP errors are reported.
async fn udp_socket(peer: SocketAddr) -> io::Result<UdpSocket> {
    let local: SocketAddr = if peer.is_ipv4() {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(peer).await?;
    Ok(socket)
}

async fn run_udp(target: &Target, host: &str, port: u16, mut stop: Stop) {
    let mut failures = Failures::default();
    let mut backoff = Backoff::new();
    let mut socket: Option<(UdpSocket, SocketAddr)> = None;
    // When the address is due again; `None` = now.
    let mut fresh_until: Option<Instant> = None;
    // Moves on after an error: a name may have several addresses.
    let mut choice = 0usize;
    let mut attempts = 0u32;
    loop {
        if socket.is_none() || fresh_until.is_none_or(|at| Instant::now() >= at) {
            let opened = async {
                let found = resolve(host, port).await?;
                let peer = found[choice % found.len()];
                match &socket {
                    Some((_, current)) if *current == peer => Ok(None),
                    _ => Ok::<_, io::Error>(Some((udp_socket(peer).await?, peer))),
                }
            };
            match opened.await {
                Ok(new) => {
                    if let Some(new) = new {
                        tracing::info!(siem_target = %target.name, peer = %new.1, "siem udp socket ready");
                        socket = Some(new);
                        target.connected.store(true, Ordering::Relaxed);
                    }
                }
                Err(e) => failures.record(target, "resolve", &e.to_string()),
            }
            fresh_until = Some(Instant::now() + UDP_RESOLVE_EVERY);
        }
        let Some((sender, _)) = &socket else {
            if stopping(&stop) && target.queue.len() == 0 {
                return;
            }
            fresh_until = None;
            pause(backoff.next(), &mut stop).await;
            continue;
        };
        let Some(message) = target.queue.take() else {
            if stopping(&stop) {
                return;
            }
            tokio::select! {
                _ = target.queue.ready.notified() => {}
                _ = stop.changed() => {}
            }
            continue;
        };
        #[cfg(test)]
        target.panic_if_asked();
        #[cfg(test)]
        let sent = if target.fail_sends.load(Ordering::Relaxed) > 0 {
            target.fail_sends.fetch_sub(1, Ordering::Relaxed);
            Err(io::Error::other("send failure injected by a test"))
        } else {
            sender.send(message.as_bytes()).await
        };
        #[cfg(not(test))]
        let sent = sender.send(message.as_bytes()).await;
        match sent {
            Ok(_) => {
                target.delivered();
                attempts = 0;
                backoff.reset();
            }
            Err(e) => {
                failures.record(target, "send", &e.to_string());
                attempts += 1;
                if attempts >= UDP_ATTEMPTS {
                    // Lost: counted in `dropped` (docs/ko/siem.md 4.3).
                    target.queue.give_up();
                    attempts = 0;
                }
                choice = choice.wrapping_add(1);
                fresh_until = None;
                pause(backoff.next(), &mut stop).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp_target() -> std::sync::Arc<Target> {
        let formatter = crate::message::tests::formatter(serde_json::json!({ "transport": "udp" }));
        std::sync::Arc::new(Target::new(
            "t".into(),
            "udp",
            Filter::new(None, &[]),
            formatter,
            16,
        ))
    }

    /// docs/ko/siem.md 4.3: `failed` counts send / connect errors and
    /// `dropped` the messages Shield discarded (non-zero means loss). A udp
    /// datagram given up after repeated send errors is discarded: it is
    /// counted in `dropped`, each error in `failed`, and the next message
    /// is sent.
    #[tokio::test]
    async fn a_udp_message_given_up_after_send_errors_is_counted_as_dropped() {
        let collector = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = collector.local_addr().unwrap().port();
        let target = udp_target();
        target.fail_sends.store(UDP_ATTEMPTS, Ordering::Relaxed);
        target.queue.push("first".into());
        target.queue.push("second".into());
        let (stop_tx, stop) = watch::channel(None);
        // Stopping shortens the pauses between attempts to 100 ms.
        stop_tx
            .send(Some(Instant::now() + Duration::from_secs(10)))
            .unwrap();
        let run = tokio::spawn({
            let target = target.clone();
            async move { run_udp(&target, "127.0.0.1", port, stop).await }
        });
        let mut buf = [0u8; 64];
        let n = timeout(Duration::from_secs(10), collector.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"second");
        timeout(Duration::from_secs(10), run)
            .await
            .unwrap()
            .unwrap();
        let s = target.stats();
        assert_eq!(
            (s.sent, s.failed, s.dropped, s.queued),
            (1, u64::from(UDP_ATTEMPTS), 1, 0),
            "{s:?}"
        );
        drop(stop_tx);
    }

    /// A sender task that panics is started again: until then the status
    /// says the target is not connected and names the panic, the restart is
    /// counted, and the message it was writing is sent after the restart.
    #[tokio::test]
    async fn a_panicking_sender_is_restarted_and_the_status_says_so() {
        let collector = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = collector.local_addr().unwrap().port();
        let target = udp_target();
        target.hold_restart.store(true, Ordering::Relaxed);
        target.panic_next.store(true, Ordering::Relaxed);
        let (stop_tx, stop) = watch::channel(None);
        let task = tokio::spawn(supervise(
            target.clone(),
            Connector::Udp,
            "127.0.0.1".into(),
            port,
            SyslogFraming::Newline,
            stop,
        ));
        target.queue.push("first".into());
        // Held before the restart: the state right after the panic.
        let mut seen = None;
        for _ in 0..500 {
            let s = target.stats();
            if s.restarts == 1 {
                seen = Some(s);
                break;
            }
            sleep(Duration::from_millis(10)).await;
        }
        let s = seen.expect("the panic was not noticed");
        assert!(!s.connected, "{s:?}");
        assert_eq!((s.sent, s.queued, s.dropped), (0, 1, 0), "{s:?}");
        assert!(
            s.last_error.as_deref().unwrap().contains("panicked"),
            "{s:?}"
        );
        target.hold_restart.store(false, Ordering::Relaxed);
        target.restart_released.notify_one();
        let mut buf = [0u8; 64];
        let n = timeout(Duration::from_secs(10), collector.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"first");
        let s = target.stats();
        assert!(s.connected, "{s:?}");
        assert_eq!((s.sent, s.restarts, s.dropped), (1, 1, 0), "{s:?}");
        drop(stop_tx);
        timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap();
    }

    /// A message that is being written at two panics in a row is given up
    /// (counted in `dropped`) so that it cannot stop the target for good.
    #[tokio::test]
    async fn a_message_at_two_panics_in_a_row_is_given_up() {
        let collector = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = collector.local_addr().unwrap().port();
        let target = udp_target();
        target.queue.push("poison".into());
        target.queue.push("next".into());
        target.panic_next.store(true, Ordering::Relaxed);
        let (stop_tx, stop) = watch::channel(None);
        let task = tokio::spawn(supervise(
            target.clone(),
            Connector::Udp,
            "127.0.0.1".into(),
            port,
            SyslogFraming::Newline,
            stop,
        ));
        // Panic again on the restart, with the same message in flight.
        for _ in 0..500 {
            if target.stats().restarts == 1 {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
        target.panic_next.store(true, Ordering::Relaxed);
        let mut buf = [0u8; 64];
        let n = timeout(Duration::from_secs(20), collector.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"next");
        let s = target.stats();
        assert_eq!((s.sent, s.restarts, s.dropped), (1, 2, 1), "{s:?}");
        drop(stop_tx);
        timeout(Duration::from_secs(10), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn backoff_doubles_from_one_second_to_sixty() {
        let mut b = Backoff::new();
        let delays: Vec<u64> = (0..9).map(|_| b.next().as_secs()).collect();
        assert_eq!(delays, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        b.reset();
        assert_eq!(b.next(), MIN_BACKOFF);
    }

    #[test]
    fn framing() {
        assert_eq!(
            frame("<1>a 한", SyslogFraming::Newline),
            "<1>a 한\n".as_bytes()
        );
        assert_eq!(
            frame("<1>a 한", SyslogFraming::OctetCounting),
            "8 <1>a 한".as_bytes()
        );
    }
}
