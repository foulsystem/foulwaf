//! What crosses the runtime's boundary: the request an integration submits, the summary it gets back, and the
//! failures that answer a request with `error` set (D29, D40).

use std::time::{Duration, Instant};

use foulwaf_engine::{Connection, Program, Verdict};

/// One request to evaluate, in the engine's terms (D29): the integration has already decoded its wire contract.
#[derive(Clone, Debug)]
pub struct Request {
    /// The application to evaluate under. A name that is absent or unknown takes the config's
    /// `default_application` (D30).
    pub application: Option<String>,
    /// The integration's request id (HAProxy's `unique-id` over SPOE), written to the audit line.
    pub id: String,
    /// The two ends of the client's connection.
    pub connection: Connection,
    /// The method, as sent.
    pub method: Vec<u8>,
    /// The request target, as sent.
    pub uri: Vec<u8>,
    /// The protocol (`HTTP/1.1`); empty if absent.
    pub proto: Vec<u8>,
    /// The headers, in the order received.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The body the integration has; empty for none.
    pub body: Vec<u8>,
    /// Whether the integration knows the body was cut (D35).
    pub body_truncated: bool,
}

/// The enforced interruption, for the integration to answer with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denial {
    /// The HTTP status to answer with (D38).
    pub status: u16,
    /// The rule that interrupted; 0 when no rule did (a body over the limit, 413).
    pub rule_id: u32,
}

/// The verdict as every contract encodes it (D29): action, status, rule ids and score.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// `Some` when the request is to be denied. Under `DetectionOnly` the engine enforces nothing, so it is `None`
    /// and the audit line holds the interruption it would have made.
    pub denial: Option<Denial>,
    /// The ids of the attack rules that matched, as coraza-spoa exports them: rules with a message, with an id in
    /// 910000..960000 or 190000..200000 (`coraza-spoa v0.9.1+15:internal/application.go:672-726`).
    pub rule_ids: Vec<u32>,
    /// The blocking inbound anomaly score; 0 when no rule set it.
    pub anomaly_score: u32,
}

impl Summary {
    pub(crate) fn of(verdict: &Verdict) -> Self {
        Self {
            denial: verdict.interruption.map(|interruption| Denial {
                status: interruption.status,
                rule_id: interruption.rule_id,
            }),
            rule_ids: verdict
                .matched_rules
                .iter()
                .filter(|rule| !rule.msg.is_empty() && is_attack_rule(rule.id))
                .map(|rule| rule.id)
                .collect(),
            anomaly_score: verdict.blocking_anomaly_score,
        }
    }
}

fn is_attack_rule(id: u32) -> bool {
    (910_000..960_000).contains(&id) || (190_000..200_000).contains(&id)
}

/// Why a request got no verdict. The integration answers with `error` set (D37, D40); the agent keeps running.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Failure {
    /// The evaluation queue was full: the request is rejected at once.
    #[error("the evaluation queue is full")]
    QueueFull,
    /// The job waited in the queue longer than `queue_timeout` and was dropped unevaluated.
    #[error("the request waited longer than queue_timeout")]
    Expired,
    /// The evaluation panicked; the thread went on.
    #[error("the evaluation panicked")]
    Panicked,
    /// The request names no known application and the config has no default.
    #[error("unknown application {0:?} and no default_application")]
    UnknownApplication(String),
    /// The engine refused the transaction.
    #[error("the engine failed: {0}")]
    Engine(#[from] foulwaf_engine::Error),
    /// The runtime is shutting down.
    #[error("the runtime is stopped")]
    Stopped,
}

impl Failure {
    /// The `kind` label of `errors_total` (D32).
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::QueueFull => "queue_full",
            Self::Expired => "expired",
            Self::Panicked => "panic",
            Self::UnknownApplication(_) => "unknown_application",
            Self::Engine(_) => "engine",
            Self::Stopped => "stopped",
        }
    }
}

/// What the engine returned and the time it took, per phase.
#[derive(Clone, Debug, Default)]
pub(crate) struct Evaluation {
    pub(crate) verdict: Verdict,
    pub(crate) request_headers: Duration,
    pub(crate) request_body: Duration,
    pub(crate) logging: Duration,
}

impl Evaluation {
    pub(crate) fn total(&self) -> Duration {
        self.request_headers + self.request_body + self.logging
    }
}

/// Runs `request` through one transaction of `program`: headers, then the body unless the headers already
/// interrupted, then logging.
pub(crate) fn evaluate(program: &Program, request: &Request) -> Result<Evaluation, Failure> {
    let mut transaction = program.transaction(request.connection);
    transaction.request_line(&request.method, &request.uri, &request.proto);
    for (name, value) in &request.headers {
        transaction.request_header(name, value);
    }
    let started = Instant::now();
    let interrupted = transaction.process_request_headers()?.is_some();
    let request_headers = started.elapsed();

    let started = Instant::now();
    if !interrupted {
        // A body over `SecRequestBodyLimit` under `Reject` interrupts the transaction itself (D59): the phase
        // below returns that interruption, so the error carries nothing more.
        let _ = transaction.request_body_chunk(&request.body);
        if request.body_truncated {
            transaction.request_body_truncated();
        }
        transaction.process_request_body()?;
    }
    let request_body = started.elapsed();

    let started = Instant::now();
    let verdict = transaction.process_logging()?;
    Ok(Evaluation {
        verdict,
        request_headers,
        request_body,
        logging: started.elapsed(),
    })
}

#[cfg(test)]
mod tests {
    use foulwaf_engine::{Interruption, MatchedRule, Phase};

    use super::*;

    fn rule(id: u32, msg: &str) -> MatchedRule {
        MatchedRule {
            id,
            severity: None,
            tags: Vec::new(),
            msg: msg.as_bytes().to_vec(),
            log_data: Vec::new(),
        }
    }

    #[test]
    fn summary_keeps_attack_rules_with_a_message() {
        let verdict = Verdict {
            interruption: Some(Interruption {
                rule_id: 949_110,
                status: 403,
                phase: Phase::RequestBody,
            }),
            matched_rules: vec![
                rule(942_100, "SQLi"),
                rule(949_110, "Inbound Anomaly Score Exceeded"),
                rule(920_350, ""),
                rule(195_000, "outlier"),
                rule(200_002, "body error"),
                rule(910_100, "reputation"),
            ],
            blocking_anomaly_score: 5,
            ..Verdict::default()
        };
        let summary = Summary::of(&verdict);
        assert_eq!(
            summary.denial,
            Some(Denial {
                status: 403,
                rule_id: 949_110
            })
        );
        assert_eq!(summary.rule_ids, [942_100, 949_110, 195_000, 910_100]);
        assert_eq!(summary.anomaly_score, 5);
    }

    #[test]
    fn detection_only_verdict_has_no_denial() {
        let verdict = Verdict {
            would_interrupt: Some(Interruption {
                rule_id: 949_110,
                status: 403,
                phase: Phase::RequestBody,
            }),
            ..Verdict::default()
        };
        assert_eq!(Summary::of(&verdict).denial, None);
    }
}
