//! The audit log (D13, D31, D40): one JSON line per logged transaction, written by one thread behind a bounded channel.
//!
//! A line is built by the evaluation thread that ran the transaction and handed over whole. When the channel is
//! full the line is dropped and counted, so a slow disk costs lines, never memory or request latency.

mod record;
mod redact;

use std::io::{self, Write};
use std::sync::Arc;

pub(crate) use self::record::{Origin, record};
pub(crate) use self::redact::Redaction;
use crate::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use crate::sync::thread::{self, JoinHandle};
use crate::telemetry::{AuditDrop, Counters};

/// The sending end of the audit channel; cheap to clone, one per evaluation thread.
#[derive(Clone, Debug)]
pub(crate) struct AuditQueue {
    sender: SyncSender<Vec<u8>>,
    counters: Arc<Counters>,
}

impl AuditQueue {
    /// Hands `line` to the writer; when the channel is full or the writer is gone, drops it and counts why.
    pub(crate) fn push(&self, line: Vec<u8>) {
        match self.sender.try_send(line) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => self.counters.audit_dropped(AuditDrop::Full),
            Err(TrySendError::Disconnected(_)) => {
                self.counters.audit_dropped(AuditDrop::WriteError);
            }
        }
    }
}

/// The writer thread. Dropping it waits for the thread, which ends once every [`AuditQueue`] is gone and the
/// channel is drained.
#[derive(Debug)]
pub(crate) struct AuditWriter {
    handle: Option<JoinHandle<()>>,
}

impl Drop for AuditWriter {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            // A panic in the writer was already reported by the panic hook; there is nothing left to do with it.
            let _ = handle.join();
        }
    }
}

/// Starts the writer thread on `sink`, with a channel of `capacity` lines.
pub(crate) fn spawn(
    sink: Box<dyn Write + Send>,
    capacity: usize,
    counters: Arc<Counters>,
) -> io::Result<(AuditQueue, AuditWriter)> {
    let (sender, receiver) = mpsc::sync_channel(capacity);
    let writer_counters = Arc::clone(&counters);
    let handle = thread::Builder::new()
        .name("foulwaf-audit".to_owned())
        .spawn(move || write_lines(&receiver, sink, &writer_counters))?;
    Ok((
        AuditQueue { sender, counters },
        AuditWriter {
            handle: Some(handle),
        },
    ))
}

/// Writes every line it receives, flushing whenever the channel runs empty, and counts each line written. A failed
/// write, or a failed flush after it, drops that line and counts it; the first failure and the first success after it are logged, not every line. A failure can leave a
/// cut line in the sink, so the next write starts with a resync newline: the cut line stays alone on its line and
/// every whole line stays parseable.
fn write_lines(receiver: &Receiver<Vec<u8>>, mut sink: Box<dyn Write + Send>, counters: &Counters) {
    let mut failing = false;
    let mut resync = false;
    let mut next = receiver.recv().ok();
    while let Some(line) = next {
        let result = if resync {
            sink.write_all(b"\n").and_then(|()| {
                resync = false;
                sink.write_all(&line)
            })
        } else {
            sink.write_all(&line)
        };
        if result.is_err() {
            resync = true;
        }
        next = receiver.try_recv().ok();
        let result = match (result, next.is_none()) {
            (Ok(()), true) => sink.flush(),
            (result, _) => result,
        };
        match result {
            Ok(()) => {
                counters.audit_line();
                if failing {
                    failing = false;
                    tracing::info!("the audit log is writable again");
                }
            }
            Err(error) => {
                counters.audit_dropped(AuditDrop::WriteError);
                if !failing {
                    failing = true;
                    tracing::error!(%error, "cannot write the audit log: lines are dropped until it recovers");
                }
            }
        }
        if next.is_none() {
            next = receiver.recv().ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::*;

    /// A sink that holds every write until released, then keeps the bytes.
    #[derive(Clone)]
    struct Gate {
        open: Arc<(Mutex<bool>, std::sync::Condvar)>,
        bytes: Arc<Mutex<Vec<u8>>>,
        entered: Arc<AtomicBool>,
    }

    impl Gate {
        fn new() -> Self {
            Self {
                open: Arc::new((Mutex::new(false), std::sync::Condvar::new())),
                bytes: Arc::default(),
                entered: Arc::default(),
            }
        }

        fn release(&self) {
            *self.open.0.lock().unwrap() = true;
            self.open.1.notify_all();
        }
    }

    impl Write for Gate {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.entered.store(true, Ordering::SeqCst);
            let mut open = self.open.0.lock().unwrap();
            while !*open {
                open = self.open.1.wait(open).unwrap();
            }
            self.bytes.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn full_channel_drops_and_counts_and_the_rest_is_written() {
        let gate = Gate::new();
        let counters = Arc::new(Counters::default());
        let (queue, writer) = spawn(Box::new(gate.clone()), 2, Arc::clone(&counters)).unwrap();
        // The writer takes line 0 and blocks in the sink; two more fill the channel; the other seven are dropped.
        queue.push(b"line 0\n".to_vec());
        // Bounded, and the queue dropped before the panic, so that a writer that never gets the line fails the test
        // rather than hangs it: unwinding drops the writer, which waits for its thread, which ends with the queue.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !gate.entered.load(Ordering::SeqCst) {
            if std::time::Instant::now() > deadline {
                drop(queue);
                panic!("the writer took no line");
            }
            thread::yield_now();
        }
        for index in 1..10 {
            queue.push(format!("line {index}\n").into_bytes());
        }
        // Read now, asserted once the writer is released: a failed assertion with the gate shut would hang the test.
        let dropped_while_full = counters.stats().audit_dropped_full;
        gate.release();
        drop(queue);
        drop(writer);
        assert_eq!(dropped_while_full, 7);
        let written = String::from_utf8(gate.bytes.lock().unwrap().clone()).unwrap();
        assert_eq!(written, "line 0\nline 1\nline 2\n");
        let stats = counters.stats();
        assert_eq!(
            (
                stats.audit_lines,
                stats.audit_dropped_full,
                stats.audit_dropped_write_error
            ),
            (3, 7, 0)
        );
    }

    #[test]
    fn failing_sink_counts_each_lost_line() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::other("disk gone"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let counters = Arc::new(Counters::default());
        let (queue, writer) = spawn(Box::new(Broken), 8, Arc::clone(&counters)).unwrap();
        for _ in 0..3 {
            queue.push(b"x\n".to_vec());
        }
        drop(queue);
        drop(writer);
        let stats = counters.stats();
        assert_eq!(
            (
                stats.audit_lines,
                stats.audit_dropped_full,
                stats.audit_dropped_write_error
            ),
            (0, 0, 3)
        );
    }

    /// A line pushed once the writer thread is gone is lost to the writer, not to a full channel.
    #[test]
    fn a_line_for_a_dead_writer_counts_as_a_write_error() {
        struct Panicking;
        impl Write for Panicking {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                panic!("the sink panics")
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let counters = Arc::new(Counters::default());
        let (queue, writer) = spawn(Box::new(Panicking), 8, Arc::clone(&counters)).unwrap();
        queue.push(b"x\n".to_vec());
        // The writer panics on its first line; dropping it waits for that.
        drop(writer);
        queue.push(b"y\n".to_vec());
        let stats = counters.stats();
        assert_eq!(
            (
                stats.audit_lines,
                stats.audit_dropped_full,
                stats.audit_dropped_write_error
            ),
            (0, 0, 1)
        );
    }

    /// What `write_lines` logged, run on this thread over `lines` and a sink whose first `failures` writes fail.
    fn logged(lines: &[&[u8]], failures: usize) -> String {
        struct Flaky(usize);
        impl Write for Flaky {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    Ok(buf.len())
                } else {
                    self.0 -= 1;
                    Err(io::Error::other("disk full"))
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let log = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&log);
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || Captured(Arc::clone(&writer)))
            .with_ansi(false)
            .finish();
        let (sender, receiver) = mpsc::sync_channel(lines.len());
        for line in lines {
            sender.send(line.to_vec()).unwrap();
        }
        drop(sender);
        tracing::subscriber::with_default(subscriber, || {
            write_lines(&receiver, Box::new(Flaky(failures)), &Counters::default());
        });
        String::from_utf8(log.lock().unwrap().clone()).unwrap()
    }

    /// A tracing writer into a shared buffer.
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Write for Captured {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The first failure and the first success after it are logged once each, not every line (D71).
    #[test]
    fn a_failing_sink_is_logged_when_it_fails_and_when_it_recovers() {
        let lines: [&[u8]; 4] = [b"a\n", b"b\n", b"c\n", b"d\n"];
        let text = logged(&lines, 2);
        assert_eq!(
            text.matches("cannot write the audit log").count(),
            1,
            "{text}"
        );
        assert_eq!(text.matches("writable again").count(), 1, "{text}");
        assert_eq!(logged(&lines, 0), "");
    }
}
