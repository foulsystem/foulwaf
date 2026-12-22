//! The audit log (D13, D31, D40): one JSON line per logged transaction, written by one thread behind a bounded channel.
//!
//! A line is built by the evaluation thread that ran the transaction and handed over whole. When the channel is
//! full the line is dropped and counted, so a slow disk costs lines, never memory or request latency.

use std::borrow::Cow;
use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use foulwaf_engine::{Interruption, Severity, Verdict};
use serde::Serialize;

use crate::request::{Evaluation, Failure, Request, Summary};
use crate::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use crate::sync::thread::{self, JoinHandle};
use crate::telemetry::Counters;

/// The sending end of the audit channel; cheap to clone, one per evaluation thread.
#[derive(Clone, Debug)]
pub(crate) struct AuditQueue {
    sender: SyncSender<Vec<u8>>,
    counters: Arc<Counters>,
}

impl AuditQueue {
    /// Hands `line` to the writer; when the channel is full or the writer is gone, drops it and counts it.
    pub(crate) fn push(&self, line: Vec<u8>) {
        match self.sender.try_send(line) {
            Ok(()) => {}
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                self.counters.audit_dropped();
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

/// Writes every line it receives, flushing whenever the channel runs empty. A failed write drops that line and
/// counts it; the first failure and the first success after it are logged, not every line. A failure can leave a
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
            Ok(()) if failing => {
                failing = false;
                tracing::info!("the audit log is writable again");
            }
            Ok(()) => {}
            Err(error) => {
                counters.audit_dropped();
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

/// Whether a transaction is worth a line: it matched a rule that logs, it was, or would have been, interrupted, or
/// its evaluation passed the deadline (D85).
pub(crate) fn is_logged(verdict: &Verdict) -> bool {
    !verdict.matched_rules.is_empty()
        || verdict.interruption.is_some()
        || verdict.would_interrupt.is_some()
        || verdict.deadline_exceeded.is_some()
}

#[derive(Serialize)]
struct Line<'a> {
    ts: String,
    sha256: &'a str,
    application: &'a str,
    id: &'a str,
    client: IpAddr,
    client_port: u16,
    method: Cow<'a, str>,
    uri: Cow<'a, str>,
    proto: Cow<'a, str>,
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    interrupted_by: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    would_deny: Option<WouldDeny>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    timeout: bool,
    blocking_score: u32,
    detection_score: u32,
    rules: Vec<RuleLine<'a>>,
    queue_us: u64,
    eval_us: u64,
}

#[derive(Serialize)]
struct WouldDeny {
    rule_id: u32,
    status: u16,
}

impl From<Interruption> for WouldDeny {
    fn from(interruption: Interruption) -> Self {
        Self {
            rule_id: interruption.rule_id,
            status: interruption.status,
        }
    }
}

#[derive(Serialize)]
struct RuleLine<'a> {
    id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<&'static str>,
    msg: Cow<'a, str>,
    data: Cow<'a, str>,
    tags: &'a [String],
}

/// Builds the audit line of one transaction: the schema of D71, ending in a newline.
pub(crate) fn line(
    now: SystemTime,
    sha256: &str,
    application: &str,
    request: &Request,
    evaluation: &Evaluation,
    answer: &Result<Summary, Failure>,
    waited: Duration,
) -> Vec<u8> {
    let verdict = &evaluation.verdict;
    let denial = answer.as_ref().ok().and_then(|summary| summary.denial);
    let line = Line {
        ts: rfc3339(now),
        sha256,
        application,
        id: &request.id,
        client: request.connection.client_addr,
        client_port: request.connection.client_port,
        method: String::from_utf8_lossy(&request.method),
        uri: String::from_utf8_lossy(&request.uri),
        proto: String::from_utf8_lossy(&request.proto),
        action: match (answer, denial) {
            (Err(_), _) => "error",
            (Ok(_), Some(_)) => "deny",
            (Ok(_), None) => "pass",
        },
        status: denial.map(|denial| denial.status),
        interrupted_by: verdict
            .interruption
            .map(|interruption| interruption.rule_id),
        would_deny: verdict.would_interrupt.map(WouldDeny::from),
        timeout: verdict.deadline_exceeded.is_some(),
        blocking_score: verdict.blocking_anomaly_score,
        detection_score: verdict.detection_anomaly_score,
        rules: verdict
            .matched_rules
            .iter()
            .map(|rule| RuleLine {
                id: rule.id,
                severity: rule.severity.map(severity_name),
                msg: String::from_utf8_lossy(&rule.msg),
                data: String::from_utf8_lossy(&rule.log_data),
                tags: &rule.tags,
            })
            .collect(),
        queue_us: micros(waited),
        eval_us: micros(evaluation.total()),
    };
    let mut bytes = serde_json::to_vec(&line).unwrap_or_else(|error| {
        // Every field is a string, a number or a list of them: serialisation cannot fail. Keep the line parseable
        // if that ever changes.
        format!(r#"{{"error":"audit line not serialised: {error}"}}"#).into_bytes()
    });
    bytes.push(b'\n');
    bytes
}

/// The severity as the audit line spells it: upper case. The metric label is lower case, as coraza-spoa's (D32).
fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Emergency => "EMERGENCY",
        Severity::Alert => "ALERT",
        Severity::Critical => "CRITICAL",
        Severity::Error => "ERROR",
        Severity::Warning => "WARNING",
        Severity::Notice => "NOTICE",
        Severity::Info => "INFO",
        Severity::Debug => "DEBUG",
    }
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

/// `2023-11-14T22:13:20.123Z`: UTC, millisecond precision, from the days-to-civil algorithm of Howard Hinnant
/// (<https://howardhinnant.github.io/date_algorithms.html#civil_from_days>), which the standard library lacks.
fn rfc3339(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs();
    let (hour, minute, second) = (seconds % 86_400 / 3600, seconds % 3600 / 60, seconds % 60);
    let shifted = seconds / 86_400 + 719_468;
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:03}Z",
        since.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use foulwaf_engine::{Connection, MatchedRule, Phase};

    use super::*;
    use crate::request::Denial;

    fn at(seconds: u64, millis: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(seconds, millis * 1_000_000)
    }

    #[test]
    fn timestamps_are_utc_rfc3339() {
        assert_eq!(rfc3339(at(0, 0)), "1970-01-01T00:00:00.000Z");
        assert_eq!(rfc3339(at(951_782_400, 5)), "2000-02-29T00:00:00.005Z");
        assert_eq!(rfc3339(at(1_700_000_000, 123)), "2023-11-14T22:13:20.123Z");
        assert_eq!(rfc3339(at(4_102_444_799, 999)), "2099-12-31T23:59:59.999Z");
    }

    fn request() -> Request {
        Request {
            application: None,
            id: "abc".to_owned(),
            connection: Connection {
                client_addr: Ipv4Addr::new(192, 0, 2, 1).into(),
                client_port: 4242,
                server_addr: Ipv4Addr::new(192, 0, 2, 2).into(),
                server_port: 80,
            },
            method: b"GET".to_vec(),
            uri: b"/?q=\xff\"".to_vec(),
            proto: b"HTTP/1.1".to_vec(),
            headers: Vec::new(),
            body: Vec::new(),
            body_truncated: None,
        }
    }

    #[test]
    fn line_is_one_parseable_json_object() {
        let evaluation = Evaluation {
            verdict: Verdict {
                interruption: Some(Interruption {
                    rule_id: 949_110,
                    status: 403,
                    phase: Phase::RequestBody,
                }),
                matched_rules: vec![MatchedRule {
                    id: 942_100,
                    severity: Some(Severity::Critical),
                    tags: vec!["attack-sqli".to_owned()],
                    msg: b"SQL \"injection\"".to_vec(),
                    log_data: b"Matched Data: 1' or '1'='1".to_vec(),
                }],
                blocking_anomaly_score: 5,
                detection_anomaly_score: 5,
                ..Verdict::default()
            },
            request_headers: Duration::from_micros(10),
            request_body: Duration::from_micros(20),
            logging: Duration::from_micros(30),
        };
        let bytes = line(
            at(1_700_000_000, 1),
            "deadbeef",
            "app",
            &request(),
            &evaluation,
            &Ok(Summary::of(&evaluation.verdict)),
            Duration::from_micros(7),
        );
        assert_eq!(bytes.split(|byte| *byte == b'\n').count(), 2);
        assert_eq!(bytes.last(), Some(&b'\n'));
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["ts"], "2023-11-14T22:13:20.001Z");
        assert_eq!(json["sha256"], "deadbeef");
        assert_eq!(json["application"], "app");
        assert_eq!(json["id"], "abc");
        assert_eq!(json["client"], "192.0.2.1");
        assert_eq!(json["client_port"], 4242);
        assert_eq!(json["method"], "GET");
        assert_eq!(json["uri"], "/?q=\u{fffd}\"");
        assert_eq!(json["action"], "deny");
        assert_eq!(json["status"], 403);
        assert_eq!(json["interrupted_by"], 949_110);
        assert_eq!(json.get("would_deny"), None);
        assert_eq!(json.get("timeout"), None);
        assert_eq!(json["blocking_score"], 5);
        assert_eq!(json["queue_us"], 7);
        assert_eq!(json["eval_us"], 60);
        assert_eq!(json["rules"][0]["id"], 942_100);
        assert_eq!(json["rules"][0]["severity"], "CRITICAL");
        assert_eq!(json["rules"][0]["msg"], "SQL \"injection\"");
        assert_eq!(json["rules"][0]["tags"][0], "attack-sqli");
    }

    #[test]
    fn detection_only_line_says_what_would_have_happened() {
        let evaluation = Evaluation {
            verdict: Verdict {
                would_interrupt: Some(Interruption {
                    rule_id: 949_110,
                    status: 403,
                    phase: Phase::RequestBody,
                }),
                ..Verdict::default()
            },
            ..Evaluation::default()
        };
        assert!(is_logged(&evaluation.verdict));
        let bytes = line(
            at(0, 0),
            "h",
            "app",
            &request(),
            &evaluation,
            &Ok(Summary::of(&evaluation.verdict)),
            Duration::ZERO,
        );
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["action"], "pass");
        assert_eq!(json["would_deny"]["rule_id"], 949_110);
        assert_eq!(json.get("status"), None);
        assert!(!is_logged(&Verdict::default()));
    }

    /// D92: in a transaction `ctl:ruleEngine` moved to `DetectionOnly` (D135) a body refused for its size is only
    /// recorded: the line passes and says the 413 of no rule would have denied.
    #[test]
    fn detection_only_line_records_a_body_refused_for_its_size() {
        let evaluation = Evaluation {
            verdict: Verdict {
                would_interrupt: Some(Interruption {
                    rule_id: 0,
                    status: 413,
                    phase: Phase::RequestBody,
                }),
                ..Verdict::default()
            },
            ..Evaluation::default()
        };
        assert!(is_logged(&evaluation.verdict));
        let bytes = line(
            at(0, 0),
            "h",
            "app",
            &request(),
            &evaluation,
            &Ok(Summary::of(&evaluation.verdict)),
            Duration::ZERO,
        );
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["action"], "pass");
        assert_eq!(json["would_deny"]["rule_id"], 0);
        assert_eq!(json["would_deny"]["status"], 413);
        assert_eq!(json.get("status"), None);
        assert_eq!(json.get("interrupted_by"), None);
    }

    /// D92: a body refused for its size is a transaction no rule matched, and it is logged: `interrupted_by` is 0, the
    /// rule list is empty. The size the client sent is in the record of D89 only.
    #[test]
    fn a_body_refused_for_its_size_is_logged_as_a_413_of_no_rule() {
        let evaluation = Evaluation {
            verdict: Verdict {
                interruption: Some(Interruption {
                    rule_id: 0,
                    status: 413,
                    phase: Phase::RequestBody,
                }),
                ..Verdict::default()
            },
            ..Evaluation::default()
        };
        assert!(is_logged(&evaluation.verdict));
        let bytes = line(
            at(0, 0),
            "h",
            "app",
            &request(),
            &evaluation,
            &Ok(Summary::of(&evaluation.verdict)),
            Duration::ZERO,
        );
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["action"], "deny");
        assert_eq!(json["status"], 413);
        assert_eq!(json["interrupted_by"], 0);
        assert_eq!(json["rules"], serde_json::json!([]));
    }

    /// A timeout is always logged, with the answer `on_timeout` gave as its action (D85).
    #[test]
    fn a_timeout_line_says_timeout_and_the_answer() {
        let evaluation = Evaluation {
            verdict: Verdict {
                deadline_exceeded: Some(Phase::RequestBody),
                ..Verdict::default()
            },
            ..Evaluation::default()
        };
        assert!(is_logged(&evaluation.verdict));
        let json = |answer: &Result<Summary, Failure>| -> serde_json::Value {
            let bytes = line(
                at(0, 0),
                "h",
                "app",
                &request(),
                &evaluation,
                answer,
                Duration::ZERO,
            );
            serde_json::from_slice(&bytes).unwrap()
        };
        let error = json(&Err(Failure::Timeout));
        assert_eq!(
            (&error["action"], &error["timeout"]),
            (&"error".into(), &true.into())
        );
        assert_eq!(error.get("status"), None);
        let denied = Summary {
            denial: Some(Denial {
                status: 403,
                rule_id: 0,
            }),
            ..Summary::default()
        };
        let deny = json(&Ok(denied));
        assert_eq!(
            (&deny["action"], &deny["status"]),
            (&"deny".into(), &403.into())
        );
        assert_eq!(deny.get("interrupted_by"), None);
    }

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
        while !gate.entered.load(Ordering::SeqCst) {
            thread::yield_now();
        }
        for index in 1..10 {
            queue.push(format!("line {index}\n").into_bytes());
        }
        assert_eq!(counters.stats().audit_dropped, 7);
        gate.release();
        drop(queue);
        drop(writer);
        let written = String::from_utf8(gate.bytes.lock().unwrap().clone()).unwrap();
        assert_eq!(written, "line 0\nline 1\nline 2\n");
        assert_eq!(counters.stats().audit_dropped, 7);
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
        assert_eq!(counters.stats().audit_dropped, 3);
    }
}
