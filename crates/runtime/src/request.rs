// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What crosses the runtime's boundary: the request an integration submits, the summary it gets back, and the
//! failures that answer a request with `error` set (D29, D40).

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use foulwaf_engine::{
    Connection, DEFAULT_DENY_STATUS, Error, Outcome, Phase, Program, RuleEngine, RuleProfile,
    UniqueId, Verdict,
};

use crate::config::OnTimeout;

/// One request to evaluate, in the engine's terms (D29): the integration has already decoded its wire contract.
#[derive(Clone, Debug)]
pub struct Request {
    /// The application to evaluate under. A name that is absent or unknown takes the config's
    /// `default_application` (D30).
    pub application: Option<String>,
    /// The integration's request id (HAProxy's `unique-id` over SPOE), written to the audit line and held by
    /// `UNIQUE_ID` (D228). The CRS samples on it: requests that share one, or have an empty one, are sampled alike.
    pub id: String,
    /// The client's address.
    pub connection: Connection,
    /// The client's port: the engine does not read it (D142); the audit record holds it.
    pub client_port: u16,
    /// The server's end the client reached: the engine does not read it (D142); the audit record holds it (D89).
    pub server: SocketAddr,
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
    /// `Some(sent)` when the body is truncated (D35, D92): the size the client sent, at least. Exact from a
    /// `Content-Length`, a lower bound for a chunked body. `None` for a whole body.
    pub body_truncated: Option<u64>,
}

impl Request {
    /// The bytes it takes to evaluate, about: a body is not the only part that can be long (D266).
    pub(crate) fn bytes(&self) -> usize {
        let headers = self.headers.iter();
        let headers: usize = headers.map(|(name, value)| name.len() + value.len()).sum();
        self.uri.len() + headers + self.body.len()
    }
}

/// The enforced interruption, for the integration to answer with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denial {
    /// The HTTP status to answer with (D38).
    pub status: u16,
    /// The rule that interrupted; 0 when no rule did (a body over the limit, 413, or `on_timeout: deny`, D85).
    pub rule_id: u32,
}

/// The verdict as every contract encodes it (D29): action, status, rule ids and score.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// `Some` when the request is to be denied. Under `DetectionOnly` the engine enforces nothing, so it is `None`
    /// and the audit line holds the interruption it would have made; `on_timeout: deny` denies only while
    /// `SecRuleEngine` is `On` (D85).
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
pub enum Failure {
    /// The lane of the evaluation queue for requests of its size was full (D266): the request is rejected at once.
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
    /// The evaluation passed `evaluation_timeout` before any interruption, and the application's `on_timeout` is
    /// `error` (D85).
    #[error("the evaluation took longer than evaluation_timeout")]
    Timeout,
    /// The engine refused the transaction.
    #[error("the engine failed: {0}")]
    Engine(#[from] Error),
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
            Self::Timeout => "timeout",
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

/// What a request is answered with: the verdict's, unless the deadline stopped phase 1 or 2 before any
/// interruption, when `on_timeout` decides (D85). A deadline that passed only in phase 5 leaves the verdict as it is.
/// `deny` enforces only while `SecRuleEngine` is `On`; `error` answers whatever it is.
pub(crate) fn answer(verdict: &Verdict, on_timeout: OnTimeout) -> Result<Summary, Failure> {
    let summary = Summary::of(verdict);
    let decided = matches!(
        verdict.deadline_exceeded,
        Some(Phase::RequestHeaders | Phase::RequestBody)
    );
    if !decided || verdict.interruption.is_some() {
        return Ok(summary);
    }
    match on_timeout {
        OnTimeout::Error => Err(Failure::Timeout),
        OnTimeout::Deny if verdict.rule_engine == RuleEngine::On => Ok(Summary {
            denial: Some(Denial {
                status: DEFAULT_DENY_STATUS,
                rule_id: 0,
            }),
            ..summary
        }),
        OnTimeout::Pass | OnTimeout::Deny => Ok(summary),
    }
}

/// Runs `request` through one transaction of `program`, which stops at `deadline` (D85): headers, then the body
/// unless the headers already interrupted or passed the deadline, then logging, which yields the verdict so far.
/// Each phase that runs is a trace span of its own, in the span current on the thread, and says its time at its end
/// (D170). The cost of each rule is added to `profile`, when there is one (D190).
pub(crate) fn evaluate(
    program: &Program,
    request: &Request,
    deadline: Option<Instant>,
    profile: Option<&mut RuleProfile>,
) -> Result<Evaluation, Failure> {
    // Parsing the request line and the headers is engine time of this phase (D32).
    let started = Instant::now();
    let phase = tracing::trace_span!("request_headers").entered();
    // `UNIQUE_ID` is the id the audit record is written under (D228).
    let id = UniqueId::Of(request.id.as_bytes());
    let mut transaction = match profile {
        Some(profile) => program.profiled_transaction(request.connection, id, deadline, profile),
        None => program.transaction(request.connection, id, deadline),
    };
    transaction.request_line(&request.method, &request.uri, &request.proto);
    for (name, value) in &request.headers {
        transaction.request_header(name, value);
    }
    let stopped = transaction.process_request_headers()? != Outcome::Continue;
    let request_headers = started.elapsed();
    tracing::trace!(elapsed = ?request_headers, "phase done");
    drop(phase);

    let started = Instant::now();
    if !stopped {
        let _phase = tracing::trace_span!("request_body").entered();
        // A body over `SecRequestBodyLimit` under `Reject` interrupts the transaction itself, or records the 413 in a
        // transaction `ctl:ruleEngine` moved to `DetectionOnly` (D59, D92, D135): the verdict holds it, so the error
        // carries nothing more.
        let _ = transaction.request_body_chunk(&request.body);
        if let Some(sent) = request.body_truncated {
            // The same refusal as above.
            let _ = transaction.request_body_truncated(sent);
        }
        let _ = transaction.process_request_body()?; // in the Verdict
        tracing::trace!(elapsed = ?started.elapsed(), "phase done");
    }
    let request_body = started.elapsed();

    let started = Instant::now();
    let _phase = tracing::trace_span!("logging").entered();
    let verdict = transaction.process_logging()?;
    let logging = started.elapsed();
    tracing::trace!(elapsed = ?logging, "phase done");
    Ok(Evaluation {
        verdict,
        request_headers,
        request_body,
        logging,
    })
}

#[cfg(test)]
mod tests {
    use foulwaf_engine::{Interruption, MatchedRule};

    use super::*;

    fn rule(id: u32, msg: &str) -> MatchedRule {
        MatchedRule {
            id,
            severity: None,
            tags: [].into(),
            msg: msg.as_bytes().to_vec(),
            msg_is_literal: false,
            log_data: Vec::new(),
            matches: Vec::new(),
        }
    }

    /// The `kind` label of `errors_total` is what a dashboard filters on (D32): each failure keeps its own.
    #[test]
    fn each_failure_has_its_own_errors_total_kind() {
        let kinds = [
            (Failure::QueueFull, "queue_full"),
            (Failure::Expired, "expired"),
            (Failure::Panicked, "panic"),
            (
                Failure::UnknownApplication("x".to_owned()),
                "unknown_application",
            ),
            (Failure::Timeout, "timeout"),
            (Failure::Engine(Error::Inconsistent("x")), "engine"),
            (Failure::Stopped, "stopped"),
        ];
        for (failure, kind) in kinds {
            assert_eq!(failure.kind(), kind, "{failure:?}");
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

    /// `on_timeout` answers a timed-out evaluation, and only one that no interruption came before (D85).
    #[test]
    fn on_timeout_answers_a_timeout_without_interruption() {
        let timed_out = Verdict {
            matched_rules: vec![rule(942_100, "SQLi")],
            deadline_exceeded: Some(Phase::RequestBody),
            ..Verdict::default()
        };
        assert!(matches!(
            answer(&timed_out, OnTimeout::Error),
            Err(Failure::Timeout)
        ));
        let passed = answer(&timed_out, OnTimeout::Pass).ok();
        assert_eq!(passed.as_ref().map(|summary| summary.denial), Some(None));
        assert_eq!(passed.map(|summary| summary.rule_ids), Some(vec![942_100]));
        let denied = answer(&timed_out, OnTimeout::Deny)
            .ok()
            .and_then(|summary| summary.denial);
        assert_eq!(
            denied,
            Some(Denial {
                status: DEFAULT_DENY_STATUS,
                rule_id: 0
            })
        );

        let interrupted = Verdict {
            interruption: Some(Interruption {
                rule_id: 949_110,
                status: 403,
                phase: Phase::RequestHeaders,
            }),
            ..timed_out
        };
        let denied = answer(&interrupted, OnTimeout::Error)
            .ok()
            .and_then(|summary| summary.denial);
        assert_eq!(
            denied,
            Some(Denial {
                status: 403,
                rule_id: 949_110
            })
        );
        assert!(
            answer(&Verdict::default(), OnTimeout::Deny)
                .is_ok_and(|summary| summary.denial.is_none())
        );
    }

    /// `on_timeout: deny` enforces only under `SecRuleEngine On`; `error` answers whatever the engine is (D85).
    #[test]
    fn on_timeout_deny_is_enforced_only_while_the_engine_is_on() {
        for rule_engine in [RuleEngine::DetectionOnly, RuleEngine::Off] {
            let timed_out = Verdict {
                deadline_exceeded: Some(Phase::RequestHeaders),
                rule_engine,
                ..Verdict::default()
            };
            assert!(
                answer(&timed_out, OnTimeout::Deny).is_ok_and(|summary| summary.denial.is_none())
            );
            assert!(matches!(
                answer(&timed_out, OnTimeout::Error),
                Err(Failure::Timeout)
            ));
        }
    }

    /// A deadline that passed only in phase 5 changes no answer: the request was inspected (D85).
    #[test]
    fn a_deadline_passed_only_in_phase_5_does_not_decide_the_answer() {
        let late = Verdict {
            deadline_exceeded: Some(Phase::Logging),
            ..Verdict::default()
        };
        for on_timeout in [OnTimeout::Error, OnTimeout::Pass, OnTimeout::Deny] {
            assert!(answer(&late, on_timeout).is_ok_and(|summary| summary.denial.is_none()));
        }
    }

    /// A deadline already passed stops the evaluation before any rule, and still yields a verdict.
    #[test]
    fn a_passed_deadline_yields_the_verdict_so_far() {
        struct NoFiles;
        impl foulwaf_engine::Resolver for NoFiles {
            fn resolve(&self, _: &str) -> Option<Vec<u8>> {
                None
            }
        }
        let rules = foulwaf_engine::Source {
            name: "rules.conf",
            text: b"SecRuleEngine On\nSecRule REQUEST_METHOD \"@streq GET\" \"id:1,phase:1,deny,status:403,log\"\n",
        };
        let program = Program::compile(&[rules], &NoFiles).expect("the rules compile");
        let request = Request {
            application: None,
            id: "t".to_owned(),
            connection: Connection {
                client_addr: std::net::Ipv4Addr::LOCALHOST.into(),
            },
            client_port: 1,
            server: ([127, 0, 0, 1], 80).into(),
            method: b"GET".to_vec(),
            uri: b"/".to_vec(),
            proto: b"HTTP/1.1".to_vec(),
            headers: Vec::new(),
            body: Vec::new(),
            body_truncated: None,
        };
        let late = evaluate(&program, &request, Some(Instant::now()), None).expect("a verdict");
        assert_eq!(late.verdict.deadline_exceeded, Some(Phase::RequestHeaders));
        assert_eq!(late.verdict.interruption, None);
        let in_time = evaluate(&program, &request, None, None).expect("a verdict");
        assert_eq!(in_time.verdict.deadline_exceeded, None);
        assert!(in_time.verdict.interruption.is_some());
        // A profile lent to the evaluation counts the rule it ran (D190).
        let mut profile = program.rule_profile();
        let profiled = evaluate(&program, &request, None, Some(&mut profile)).expect("a verdict");
        assert!(profiled.verdict.interruption.is_some());
        let evaluations: Vec<(u32, u64)> = profile
            .costs()
            .map(|cost| (cost.rule_id, cost.evaluations))
            .collect();
        assert_eq!(evaluations, [(1, 1)]);
    }
}
