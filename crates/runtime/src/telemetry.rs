//! Metrics (D32): coraza-spoa's names and labels under the `foulwaf_` prefix, recorded through the `metrics` facade.
//! Only an app installs an exporter. The counters of [`Stats`] are bumped beside them, so that a test or an
//! in-process embedding reads them without one.
//!
//! Counters and histograms are recorded as things happen; gauges only by [`publish`], which an app calls before each
//! scrape (D161).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use foulwaf_engine::{MatchedRule, RuleEngine, Severity};
use metrics::{
    Unit, counter, describe_counter, describe_gauge, describe_histogram, gauge, histogram,
};

use crate::loader::{Loaded, Warning};
use crate::request::{Evaluation, Failure, Summary};

/// The buckets of `foulwaf_inbound_anomaly_score`, coraza-spoa's (`internal/metrics.go:44`). The exporter is the
/// app's, so it sets them.
pub const ANOMALY_SCORE_BUCKETS: [f64; 9] = [0.0, 3.0, 5.0, 7.0, 10.0, 15.0, 25.0, 50.0, 100.0];

/// The counters the runtime keeps for itself, read through [`Runtime::stats`](crate::Runtime::stats).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Stats {
    /// Requests submitted.
    pub requests: u64,
    /// Requests rejected because the queue was full.
    pub queue_rejected: u64,
    /// Jobs dropped unevaluated after `queue_timeout`.
    pub expired: u64,
    /// Evaluations that panicked.
    pub panics: u64,
    /// Evaluations the engine refused.
    pub engine_errors: u64,
    /// Evaluations that passed their deadline, whatever `on_timeout` answered (D85).
    pub timeouts: u64,
    /// Requests answered with an error because their evaluation passed its deadline under `on_timeout: error`.
    pub timeout_errors: u64,
    /// Requests that named no known application and found no default.
    pub unknown_application: u64,
    /// Audit lines written.
    pub audit_lines: u64,
    /// Audit lines dropped because the channel was full.
    pub audit_dropped_full: u64,
    /// Audit lines dropped because the sink failed.
    pub audit_dropped_write_error: u64,
    /// Reloads that swapped in new programs.
    pub reloaded: u64,
    /// Reloads that found the hash unchanged.
    pub reload_unchanged: u64,
    /// Reloads that failed and kept the old programs.
    pub reload_failed: u64,
}

/// The atomics behind [`Stats`], shared by the submit path, the workers, the audit writer and the reloads.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    requests: AtomicU64,
    queue_rejected: AtomicU64,
    expired: AtomicU64,
    panics: AtomicU64,
    engine_errors: AtomicU64,
    timeouts: AtomicU64,
    timeout_errors: AtomicU64,
    unknown_application: AtomicU64,
    audit_lines: AtomicU64,
    audit_dropped_full: AtomicU64,
    audit_dropped_write_error: AtomicU64,
    reloaded: AtomicU64,
    reload_unchanged: AtomicU64,
    reload_failed: AtomicU64,
    queue_depth: AtomicUsize,
    busy: AtomicUsize,
}

fn bump(atomic: &AtomicU64) {
    atomic.fetch_add(1, Ordering::Relaxed);
}

impl Counters {
    pub(crate) fn stats(&self) -> Stats {
        let get = |atomic: &AtomicU64| atomic.load(Ordering::Relaxed);
        Stats {
            requests: get(&self.requests),
            queue_rejected: get(&self.queue_rejected),
            expired: get(&self.expired),
            panics: get(&self.panics),
            engine_errors: get(&self.engine_errors),
            timeouts: get(&self.timeouts),
            timeout_errors: get(&self.timeout_errors),
            unknown_application: get(&self.unknown_application),
            audit_lines: get(&self.audit_lines),
            audit_dropped_full: get(&self.audit_dropped_full),
            audit_dropped_write_error: get(&self.audit_dropped_write_error),
            reloaded: get(&self.reloaded),
            reload_unchanged: get(&self.reload_unchanged),
            reload_failed: get(&self.reload_failed),
        }
    }

    pub(crate) fn request(&self, application: &Arc<str>) {
        bump(&self.requests);
        counter!("foulwaf_requests_total", "application" => Arc::clone(application)).increment(1);
    }

    /// A failure that answers a request with `error` set (D40), counted in `errors_total` and its own counter. A
    /// request whose transaction is not counted yet goes through [`Self::failed_transaction`].
    pub(crate) fn failure(&self, failure: &Failure) {
        match failure {
            Failure::QueueFull => {
                bump(&self.queue_rejected);
                counter!("foulwaf_queue_rejected_total").increment(1);
            }
            Failure::Expired => bump(&self.expired),
            Failure::Panicked => bump(&self.panics),
            Failure::Engine(_) => bump(&self.engine_errors),
            Failure::Timeout => bump(&self.timeout_errors),
            Failure::UnknownApplication(_) => bump(&self.unknown_application),
            Failure::Stopped => {}
        }
        counter!("foulwaf_errors_total", "kind" => failure.kind()).increment(1);
    }

    /// A request of `application` that a failure ended before any finished transaction counted it, `took` since it
    /// arrived: the failure, the transaction with the `error` or `expired` outcome, and `handle_spoe_duration_seconds`
    /// with `result="error"`, which coraza-spoa records for every message (`internal/agent.go:68-71`).
    pub(crate) fn failed_transaction(
        &self,
        failure: &Failure,
        application: &Arc<str>,
        took: Duration,
    ) {
        self.failure(failure);
        let outcome = match failure {
            Failure::Expired => "expired",
            _ => "error",
        };
        counter!(
            "foulwaf_transactions_total",
            "application" => Arc::clone(application),
            "mode" => "enforce",
            "outcome" => outcome,
            "suspicious" => "false",
        )
        .increment(1);
        histogram!(
            "foulwaf_handle_spoe_duration_seconds",
            "application" => Arc::clone(application),
            "phase" => "request",
            "result" => "error",
        )
        .record(took.as_secs_f64());
    }

    /// An evaluation of `application` that passed its deadline (D85).
    pub(crate) fn timeout(&self, application: &Arc<str>) {
        bump(&self.timeouts);
        counter!("foulwaf_evaluation_timeout_total", "application" => Arc::clone(application))
            .increment(1);
    }

    /// An audit line the writer wrote (D152).
    pub(crate) fn audit_line(&self) {
        bump(&self.audit_lines);
        counter!("foulwaf_audit_lines_total").increment(1);
    }

    /// An audit line lost, and why (D40, D152).
    pub(crate) fn audit_dropped(&self, reason: AuditDrop) {
        bump(match reason {
            AuditDrop::Full => &self.audit_dropped_full,
            AuditDrop::WriteError => &self.audit_dropped_write_error,
        });
        counter!("foulwaf_audit_dropped_total", "reason" => reason.label()).increment(1);
    }

    pub(crate) fn reload(&self, result: ReloadResult) {
        match result {
            ReloadResult::Reloaded => bump(&self.reloaded),
            ReloadResult::Unchanged => bump(&self.reload_unchanged),
            ReloadResult::Error => bump(&self.reload_failed),
        }
        counter!("foulwaf_reload_total", "result" => result.label()).increment(1);
    }

    pub(crate) fn queued(&self) {
        self.queue_depth.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn dequeued(&self) {
        self.queue_depth.fetch_sub(1, Ordering::Relaxed);
    }

    /// Counts a worker busy until the guard drops, a panic included.
    pub(crate) fn busy(&self) -> Busy<'_> {
        self.busy.fetch_add(1, Ordering::Relaxed);
        Busy(&self.busy)
    }
}

/// A worker counted in `foulwaf_workers_busy`, until it drops.
pub(crate) struct Busy<'a>(&'a AtomicUsize);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The time a job of `application` waited in the queue, whatever became of it.
pub(crate) fn queue_wait(application: &Arc<str>, waited: Duration) {
    histogram!("foulwaf_queue_wait_seconds", "application" => Arc::clone(application))
        .record(waited.as_secs_f64());
}

/// The time a load that compiled every application took, from the read of the config.
pub(crate) fn ruleset_load(took: Duration) {
    histogram!("foulwaf_ruleset_load_seconds").record(took.as_secs_f64());
}

/// The sizes the pool started with: they need a restart to change.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sizes {
    pub(crate) workers: usize,
    pub(crate) queue_capacity: usize,
}

/// Sets every gauge (D161): the build, the pool and the programs of `loaded`, the active ones. A gauge this does not
/// set again, as the `ruleset_info` of a replaced program, is one the exporter prunes at its next scrape.
#[expect(
    clippy::cast_precision_loss,
    reason = "gauges; a count of threads, slots or rules is far below 2^52"
)]
pub(crate) fn publish(sizes: Sizes, counters: &Counters, loaded: &Loaded) {
    gauge!("foulwaf_build_info", "version" => env!("CARGO_PKG_VERSION")).set(1.0);
    gauge!("foulwaf_workers").set(sizes.workers as f64);
    gauge!("foulwaf_queue_capacity").set(sizes.queue_capacity as f64);
    gauge!("foulwaf_queue_depth").set(counters.queue_depth.load(Ordering::Relaxed) as f64);
    gauge!("foulwaf_workers_busy").set(counters.busy.load(Ordering::Relaxed) as f64);
    for application in &loaded.applications {
        let name = &application.name;
        gauge!(
            "foulwaf_ruleset_info",
            "application" => Arc::clone(name),
            "sha256" => Arc::clone(&loaded.hex),
        )
        .set(1.0);
        gauge!("foulwaf_rules", "application" => Arc::clone(name))
            .set(application.program.request_ops() as f64);
        let deferred: usize = loaded
            .warnings
            .iter()
            .filter_map(|warning| match warning {
                Warning::PhasesNotEvaluated {
                    application: of,
                    rules,
                } if **of == **name => Some(rules.len()),
                _ => None,
            })
            .sum();
        gauge!("foulwaf_ruleset_warnings", "application" => Arc::clone(name)).set(deferred as f64);
    }
}

/// The `result` label of `reload_total`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ReloadResult {
    Reloaded,
    Unchanged,
    Error,
}

impl ReloadResult {
    fn label(self) -> &'static str {
        match self {
            Self::Reloaded => "reloaded",
            Self::Unchanged => "unchanged",
            Self::Error => "error",
        }
    }
}

/// The `reason` label of `audit_dropped_total` (D152).
#[derive(Clone, Copy, Debug)]
pub(crate) enum AuditDrop {
    /// The channel to the writer was full.
    Full,
    /// The sink refused the line, or the writer thread is gone.
    WriteError,
}

impl AuditDrop {
    fn label(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::WriteError => "write_error",
        }
    }
}

/// What a finished transaction records (coraza-spoa's `recordTransactionMetrics`,
/// `internal/metrics.go:78-124`), and the engine time per phase.
///
/// `outcome` is the `answer`: `deny` when it denies, `error` when it is an error (a timeout under `on_timeout:
/// error`, D85) and `allow` otherwise. The engine's interruption carries no action, so `drop` and `redirect` do not
/// exist here. `handle_spoe_duration_seconds` labels the same answer `interrupted`, `error` or `success`, as
/// coraza-spoa does (`internal/agent.go:68`, `:125`, `:131`). `mode` is `detect_only` when the engine ended the transaction under `DetectionOnly`. `suspicious` is
/// an allowed request with a positive score the engine would not have denied: the engine does not expose CRS's
/// threshold.
pub(crate) fn transaction(
    application: &Arc<str>,
    evaluation: &Evaluation,
    answer: &Result<Summary, Failure>,
    waited: Duration,
) {
    let verdict = &evaluation.verdict;
    let (outcome, result, suspicious) = match answer {
        Ok(Summary {
            denial: Some(_), ..
        }) => ("deny", "interrupted", false),
        Ok(_) => (
            "allow",
            "success",
            verdict.blocking_anomaly_score > 0 && verdict.would_interrupt.is_none(),
        ),
        Err(_) => ("error", "error", false),
    };
    let mode = if verdict.rule_engine == RuleEngine::DetectionOnly {
        "detect_only"
    } else {
        "enforce"
    };
    counter!(
        "foulwaf_transactions_total",
        "application" => Arc::clone(application),
        "mode" => mode,
        "outcome" => outcome,
        "suspicious" => if suspicious { "true" } else { "false" },
    )
    .increment(1);
    for rule in &verdict.matched_rules {
        counter!(
            "foulwaf_rule_matches_total",
            "application" => Arc::clone(application),
            "rule_id" => rule.id.to_string(),
            "severity" => severity(rule),
        )
        .increment(1);
    }
    // Recorded for every transaction, score 0 included. coraza-spoa records it only when `TX` holds a parseable
    // `blocking_inbound_anomaly_score` (`internal/metrics.go:103-107`); the engine's verdict always carries one,
    // so skipping would only hide the zeros.
    histogram!("foulwaf_inbound_anomaly_score", "application" => Arc::clone(application))
        .record(f64::from(verdict.blocking_anomaly_score));
    for (phase, took) in [
        ("request_headers", evaluation.request_headers),
        ("request_body", evaluation.request_body),
        ("logging", evaluation.logging),
    ] {
        histogram!(
            "foulwaf_evaluation_duration_seconds",
            "application" => Arc::clone(application),
            "phase" => phase,
        )
        .record(took.as_secs_f64());
    }
    histogram!(
        "foulwaf_handle_spoe_duration_seconds",
        "application" => Arc::clone(application),
        "phase" => "request",
        "result" => result,
    )
    .record((waited + evaluation.total()).as_secs_f64());
}

/// The severity as coraza-spoa labels it: Go's `RuleSeverity.String()` (coraza v3.8.1, `types/severity.go:52-72`),
/// lower case, and `unknown` for a rule with none.
fn severity(rule: &MatchedRule) -> &'static str {
    match rule.severity {
        Some(Severity::Emergency) => "emergency",
        Some(Severity::Alert) => "alert",
        Some(Severity::Critical) => "critical",
        Some(Severity::Error) => "error",
        Some(Severity::Warning) => "warning",
        Some(Severity::Notice) => "notice",
        Some(Severity::Info) => "info",
        Some(Severity::Debug) => "debug",
        None => "unknown",
    }
}

/// Describes every metric, once, for an exporter that prints help text. Calling it twice is harmless.
pub(crate) fn describe() {
    describe_counter!(
        "foulwaf_requests_total",
        "Requests received for evaluation."
    );
    describe_counter!(
        "foulwaf_transactions_total",
        "Finished transactions by evaluation outcome, mode and application; an outcome does not imply the proxy enforced it."
    );
    describe_counter!(
        "foulwaf_rule_matches_total",
        "Matched rules in finished transactions."
    );
    describe_histogram!(
        "foulwaf_inbound_anomaly_score",
        "CRS blocking inbound anomaly scores at transaction completion."
    );
    describe_histogram!(
        "foulwaf_handle_spoe_duration_seconds",
        Unit::Seconds,
        "Time from submission to verdict: queue wait and evaluation."
    );
    describe_histogram!(
        "foulwaf_evaluation_duration_seconds",
        Unit::Seconds,
        "Engine time per phase."
    );
    describe_histogram!(
        "foulwaf_queue_wait_seconds",
        Unit::Seconds,
        "Time a job waited in the queue for an evaluation thread."
    );
    describe_histogram!(
        "foulwaf_ruleset_load_seconds",
        Unit::Seconds,
        "Time a load that compiled every application took, at the start and at each reload that changed them."
    );
    describe_gauge!(
        "foulwaf_ruleset_info",
        "The program active for an application, by content hash: always 1, and gone once replaced."
    );
    describe_gauge!(
        "foulwaf_rules",
        "Rules of the active program that inspect a request: phases 1 and 2, a chain counting once."
    );
    describe_gauge!(
        "foulwaf_ruleset_warnings",
        "Rules of the active program that are compiled and never run: phases 3 and 4."
    );
    describe_gauge!("foulwaf_build_info", "The version of foulwaf: always 1.");
    describe_gauge!("foulwaf_workers", "Evaluation threads.");
    describe_gauge!("foulwaf_workers_busy", "Evaluation threads handling a job.");
    describe_gauge!(
        "foulwaf_queue_capacity",
        "Jobs the queue holds before it rejects a request."
    );
    describe_gauge!(
        "foulwaf_queue_depth",
        "Jobs waiting for an evaluation thread."
    );
    describe_counter!(
        "foulwaf_queue_rejected_total",
        "Requests rejected because the queue was full."
    );
    describe_counter!(
        "foulwaf_reload_total",
        "Reloads by result: reloaded, unchanged or error."
    );
    describe_counter!("foulwaf_audit_lines_total", "Audit lines written.");
    describe_counter!(
        "foulwaf_audit_dropped_total",
        "Audit lines dropped, by reason: full (the channel) or write_error (the sink)."
    );
    describe_counter!(
        "foulwaf_evaluation_timeout_total",
        "Evaluations that passed evaluation_timeout, whatever on_timeout answered."
    );
    describe_counter!(
        "foulwaf_errors_total",
        "Requests answered with an error, or left unanswered (kind=\"task_failed\"), by kind."
    );
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use foulwaf_engine::{Interruption, Phase, Verdict};
    use metrics::{
        Counter, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString,
        with_local_recorder,
    };

    use super::*;

    /// The counters a closure registers, as `name{label="value",…}` with the labels sorted. The recorder is local to
    /// the thread, so tests in one process do not see each other's.
    #[derive(Default)]
    struct Spy(RefCell<Vec<String>>);

    impl Recorder for Spy {
        fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
            let mut labels: Vec<String> = key
                .labels()
                .map(|label| format!("{}=\"{}\"", label.key(), label.value()))
                .collect();
            labels.sort();
            self.0
                .borrow_mut()
                .push(format!("{}{{{}}}", key.name(), labels.join(",")));
            Counter::noop()
        }

        fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
            Gauge::noop()
        }

        fn register_histogram(&self, key: &Key, _: &Metadata<'_>) -> Histogram {
            let mut labels: Vec<String> = key
                .labels()
                .map(|label| format!("{}=\"{}\"", label.key(), label.value()))
                .collect();
            labels.sort();
            self.0
                .borrow_mut()
                .push(format!("{}{{{}}}", key.name(), labels.join(",")));
            Histogram::noop()
        }
    }

    /// What `record` registers whose name starts with `prefix`.
    fn registered(prefix: &str, record: impl FnOnce()) -> Vec<String> {
        let spy = Spy::default();
        with_local_recorder(&spy, record);
        spy.0
            .into_inner()
            .into_iter()
            .filter(|name| name.starts_with(prefix))
            .collect()
    }

    /// The `foulwaf_transactions_total` counters `record` registers.
    fn transactions(record: impl FnOnce()) -> Vec<String> {
        registered("foulwaf_transactions_total", record)
    }

    /// A job dropped after `queue_timeout` is a transaction of its own outcome, not an `error`.
    #[test]
    fn an_expired_job_is_counted_as_a_transaction_with_the_expired_outcome() {
        let counters = Counters::default();
        let main: Arc<str> = Arc::from("main");
        assert_eq!(
            transactions(|| counters.failed_transaction(&Failure::Expired, &main, Duration::ZERO)),
            [
                "foulwaf_transactions_total{application=\"main\",mode=\"enforce\",outcome=\"expired\",suspicious=\"false\"}"
            ]
        );
        assert_eq!(
            transactions(|| counters.failed_transaction(
                &Failure::QueueFull,
                &main,
                Duration::ZERO
            )),
            [
                "foulwaf_transactions_total{application=\"main\",mode=\"enforce\",outcome=\"error\",suspicious=\"false\"}"
            ]
        );
    }

    /// coraza-spoa times every message, the failed ones as `result="error"` (`internal/agent.go:68-71`).
    #[test]
    fn a_failed_request_is_timed_as_an_error() {
        let counters = Counters::default();
        let main: Arc<str> = Arc::from("main");
        assert_eq!(
            registered("foulwaf_handle_spoe_duration_seconds", || counters
                .failed_transaction(
                    &Failure::Expired,
                    &main,
                    Duration::from_millis(5)
                )),
            [
                "foulwaf_handle_spoe_duration_seconds{application=\"main\",phase=\"request\",result=\"error\"}"
            ]
        );
    }

    /// `foulwaf_queue_depth` and `foulwaf_workers_busy` read what the pool counts (D161).
    #[test]
    fn the_depth_and_the_busy_workers_follow_the_pool() {
        let counters = Counters::default();
        let depth = || counters.queue_depth.load(Ordering::Relaxed);
        let busy = || counters.busy.load(Ordering::Relaxed);
        counters.queued();
        counters.queued();
        counters.dequeued();
        assert_eq!(depth(), 1);
        let guard = counters.busy();
        assert_eq!(busy(), 1);
        drop(guard);
        assert_eq!(busy(), 0);
    }

    /// Suspicious is an allowed request with a score above 0 that the engine would not have denied.
    #[test]
    fn a_request_is_suspicious_when_allowed_with_a_score_and_no_denial() {
        let main: Arc<str> = Arc::from("main");
        let suspicious = |score: u32, would_interrupt: Option<Interruption>| {
            let verdict = Verdict {
                blocking_anomaly_score: score,
                would_interrupt,
                ..Verdict::default()
            };
            let answer = Ok(Summary::of(&verdict));
            let evaluation = Evaluation {
                verdict,
                ..Evaluation::default()
            };
            transactions(|| transaction(&main, &evaluation, &answer, Duration::ZERO))
                .iter()
                .map(|name| name.contains("suspicious=\"true\""))
                .collect::<Vec<_>>()
        };
        let would = Interruption {
            rule_id: 949_110,
            status: 403,
            phase: Phase::RequestHeaders,
        };
        assert_eq!(suspicious(3, None), [true]);
        assert_eq!(suspicious(0, None), [false]);
        assert_eq!(suspicious(3, Some(would)), [false]);
    }

    /// D152: an audit line is written or dropped, and a drop says why.
    #[test]
    fn audit_lines_and_drops_are_counted_by_reason() {
        let counters = Counters::default();
        assert_eq!(
            registered("foulwaf_audit", || {
                counters.audit_line();
                counters.audit_dropped(AuditDrop::Full);
                counters.audit_dropped(AuditDrop::WriteError);
            }),
            [
                "foulwaf_audit_lines_total{}",
                "foulwaf_audit_dropped_total{reason=\"full\"}",
                "foulwaf_audit_dropped_total{reason=\"write_error\"}",
            ]
        );
        let stats = counters.stats();
        assert_eq!(
            (
                stats.audit_lines,
                stats.audit_dropped_full,
                stats.audit_dropped_write_error
            ),
            (1, 1, 1)
        );
    }
}
