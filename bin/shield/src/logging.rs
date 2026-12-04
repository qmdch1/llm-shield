//! Non-blocking, lossy log output.
//!
//! Formatted log lines go through a bounded queue ([`QUEUE_LINES`]) to one
//! writer thread that owns stdout. When the queue is full (the log consumer
//! stalls: a blocked `docker logs` pipe, journald under I/O pressure, a full
//! disk) new lines are dropped and counted instead of blocking the tokio
//! worker that logged them, so a stuck log reader cannot stall the proxy.
//! The writer thread reports the number of dropped lines as a WARN at most
//! every [`REPORT_EVERY`] once output flows again.

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use tracing_subscriber::fmt::MakeWriter;

/// Lines that may wait for the writer thread (~a few MB of JSON lines).
pub const QUEUE_LINES: usize = 16 * 1024;
/// Dropped-line reports are at most this frequent.
pub const REPORT_EVERY: Duration = Duration::from_secs(10);
/// Lines written between two checks for a due report under steady load.
const BATCH: usize = 1024;

enum Msg {
    Line(Vec<u8>),
    /// Write everything queued before this, then acknowledge.
    Flush(SyncSender<()>),
}

struct Shared {
    tx: SyncSender<Msg>,
    dropped: AtomicU64,
}

impl Shared {
    fn enqueue(&self, line: Vec<u8>) {
        match self.tx.try_send(Msg::Line(line)) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// `MakeWriter` for `tracing_subscriber::fmt` that never blocks.
#[derive(Clone)]
pub struct NonBlocking {
    shared: Arc<Shared>,
}

impl NonBlocking {
    /// Starts the writer thread on `out`; `report(n)` is called on that
    /// thread when `n` lines were dropped since the last report.
    pub fn new(
        out: impl Write + Send + 'static,
        capacity: usize,
        report: impl Fn(u64) + Send + 'static,
    ) -> std::io::Result<Self> {
        let (tx, rx) = sync_channel(capacity.max(1));
        let shared = Arc::new(Shared {
            tx,
            dropped: AtomicU64::new(0),
        });
        let thread_shared = shared.clone();
        std::thread::Builder::new()
            .name("shield-log".into())
            .spawn(move || writer_thread(rx, &thread_shared, out, report))?;
        Ok(Self { shared })
    }

    /// Lines dropped since the last report.
    #[cfg(test)]
    fn pending_dropped(&self) -> u64 {
        self.shared.dropped.load(Ordering::Relaxed)
    }

    /// Waits up to `timeout` until every line queued so far is written.
    /// Returns false on timeout (output blocked).
    pub fn flush(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let (ack_tx, ack_rx) = sync_channel(1);
        let mut msg = Msg::Flush(ack_tx);
        loop {
            match self.shared.tx.try_send(msg) {
                Ok(()) => break,
                Err(TrySendError::Disconnected(_)) => return false,
                Err(TrySendError::Full(m)) => {
                    if Instant::now() >= deadline {
                        return false;
                    }
                    msg = m;
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
        ack_rx
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .is_ok()
    }
}

/// One formatted event; queued as one line when dropped.
pub struct LineWriter<'a> {
    shared: &'a Shared,
    buf: Vec<u8>,
}

impl Write for LineWriter<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Drop for LineWriter<'_> {
    fn drop(&mut self) {
        if !self.buf.is_empty() {
            self.shared.enqueue(std::mem::take(&mut self.buf));
        }
    }
}

impl<'a> MakeWriter<'a> for NonBlocking {
    type Writer = LineWriter<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        LineWriter {
            shared: &self.shared,
            buf: Vec::new(),
        }
    }
}

fn writer_thread(rx: Receiver<Msg>, shared: &Shared, out: impl Write, report: impl Fn(u64)) {
    let mut out = std::io::BufWriter::with_capacity(64 * 1024, out);
    let mut last_report = Instant::now();
    let report_due = |last: &mut Instant, force: bool| {
        if force || last.elapsed() >= REPORT_EVERY {
            let n = shared.dropped.swap(0, Ordering::Relaxed);
            if n > 0 {
                report(n);
            }
            *last = Instant::now();
        }
    };
    loop {
        let first = match rx.recv_timeout(REPORT_EVERY) {
            Ok(m) => Some(m),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let mut acks = Vec::new();
        let mut next = first;
        let mut n = 0;
        while let Some(m) = next {
            match m {
                // Write errors (closed stdout) are ignored: nothing else
                // can be done with the line.
                Msg::Line(l) => {
                    let _ = out.write_all(&l);
                }
                Msg::Flush(ack) => {
                    // The drop report goes out before the acknowledgement
                    // (`report` usually logs, i.e. queues a line: written
                    // by the rest of this batch).
                    report_due(&mut last_report, true);
                    acks.push(ack);
                }
            }
            n += 1;
            if n >= BATCH {
                break;
            }
            next = rx.try_recv().ok();
        }
        let _ = out.flush();
        for a in acks {
            let _ = a.try_send(());
        }
        report_due(&mut last_report, false);
    }
    let _ = out.flush();
}

static GLOBAL: OnceLock<NonBlocking> = OnceLock::new();

/// Installs the non-blocking stdout writer for the process and returns it
/// (for `tracing_subscriber::fmt().with_writer`). `None` when the writer
/// thread cannot be started (the caller falls back to plain stdout).
pub fn stdout_writer() -> Option<NonBlocking> {
    if let Some(w) = GLOBAL.get() {
        return Some(w.clone());
    }
    let w = NonBlocking::new(std::io::stdout(), QUEUE_LINES, |n| {
        tracing::warn!(
            target: "shield::log",
            dropped = n,
            "log output is not keeping up: {n} log lines were dropped (Shield never waits for \
             the log consumer); check the log collector / disk"
        );
    })
    .ok()?;
    Some(GLOBAL.get_or_init(|| w).clone())
}

/// Writes out queued log lines, waiting at most `timeout` (call before
/// the process exits).
pub fn flush(timeout: Duration) {
    if let Some(w) = GLOBAL.get() {
        let _ = w.flush(timeout);
    }
}

/// Flushes the log on drop (hold it in `main`).
pub struct LogGuard;

impl Drop for LogGuard {
    fn drop(&mut self) {
        flush(Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Condvar, Mutex};

    /// (open, bytes written) and its wake-up.
    type GateState = (Mutex<(bool, Vec<u8>)>, Condvar);

    /// A writer that blocks until opened, like a stalled pipe.
    #[derive(Clone, Default)]
    struct Gate {
        state: Arc<GateState>,
    }

    impl Gate {
        fn open(&self) {
            let (m, c) = &*self.state;
            m.lock().unwrap().0 = true;
            c.notify_all();
        }
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.state.0.lock().unwrap().1).into_owned()
        }
    }

    impl Write for Gate {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            let (m, c) = &*self.state;
            let mut g = m.lock().unwrap();
            while !g.0 {
                g = c.wait(g).unwrap();
            }
            g.1.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn stalled_output_drops_lines_instead_of_blocking() {
        let gate = Gate::default();
        let reports = Arc::new(Mutex::new(Vec::new()));
        let r = reports.clone();
        let w = NonBlocking::new(gate.clone(), 8, move |n| r.lock().unwrap().push(n)).unwrap();
        writeln!(w.make_writer(), "line 0").unwrap();
        // Let the writer thread block on the stalled output.
        std::thread::sleep(Duration::from_millis(200));
        let start = Instant::now();
        for i in 1..1000 {
            let mut lw = w.make_writer();
            writeln!(lw, "line {i}").unwrap();
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "logging must not wait for a blocked consumer"
        );
        // The queue holds 8 lines; the rest are dropped and counted.
        assert!(w.pending_dropped() >= 990, "{}", w.pending_dropped());
        assert!(!w.flush(Duration::from_millis(100)), "still blocked");
        gate.open();
        assert!(w.flush(Duration::from_secs(5)));
        let text = gate.text();
        assert!(text.starts_with("line 0\n"), "first lines kept: {text}");
        // The drop count was reported once output flowed again.
        let total: u64 = reports.lock().unwrap().iter().sum();
        let written = text.lines().count() as u64;
        assert_eq!(total + written, 1000, "every line written or counted");
    }

    #[test]
    fn lines_arrive_whole_and_in_order() {
        let gate = Gate::default();
        gate.open();
        let w = NonBlocking::new(gate.clone(), 64, |_| {}).unwrap();
        for i in 0..50 {
            let mut lw = w.make_writer();
            write!(lw, "a{i} ").unwrap();
            writeln!(lw, "b{i}").unwrap();
        }
        assert!(w.flush(Duration::from_secs(5)));
        let text = gate.text();
        let expect: String = (0..50).map(|i| format!("a{i} b{i}\n")).collect();
        assert_eq!(text, expect);
    }
}
