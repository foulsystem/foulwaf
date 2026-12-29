// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Metrics (D32): coraza-spoa's names and labels under the `foulwaf_` prefix, recorded through the `metrics` facade.
//! Only an app installs an exporter. The counters of [`Stats`] are bumped beside them, so that a test or an
//! in-process embedding reads them without one.
//!
//! Counters and histograms are recorded as things happen; gauges only by [`publish`], which an app calls before each
//! scrape (D161).

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

#[cfg(feature = "crowdsec")]
use foulwaf_crowdsec::Changes;
use foulwaf_engine::{MatchedRule, RuleEngine, Severity};
use metrics::{
    Counter, Histogram, SharedString, Unit, counter, describe_counter, describe_gauge,
    describe_histogram, gauge, histogram,
};

use crate::access::{By, Match};
#[cfg(feature = "crowdsec")]
use crate::bans::Lapi;
use crate::geo::{Databases, Value};
use crate::lanes::Lane;
use crate::list::{AddressSet, Filled};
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
    /// Requests rejected because their lane of the queue was full.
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

/// How a finished transaction answered, which `outcome` and `result` label.
#[derive(Clone, Copy, Debug)]
enum Answer {
    Deny,
    Allow,
    /// Allowed with a positive score the engine would not have denied (`suspicious`).
    Suspicious,
    Error,
    /// Allowed because `DetectionOnly` does not enforce the denial: the audit record's `verdict.would_deny` (D264).
    WouldDeny,
}

impl Answer {
    /// The place of the answer in a table of handles.
    const fn index(self) -> usize {
        match self {
            Self::Deny => 0,
            Self::Allow => 1,
            Self::Suspicious => 2,
            Self::Error => 3,
            Self::WouldDeny => 4,
        }
    }

    /// The `suspicious` label of `transactions_total`.
    const fn suspicious(self) -> bool {
        matches!(self, Self::Suspicious)
    }

    /// The `outcome` of `transactions_total`.
    const fn outcome(self) -> &'static str {
        match self {
            Self::Deny => "deny",
            Self::Allow | Self::Suspicious => "allow",
            Self::Error => "error",
            Self::WouldDeny => "would_deny",
        }
    }

    /// The `result` of `handle_spoe_duration_seconds`, as coraza-spoa labels it.
    const fn result(self) -> &'static str {
        match self {
            Self::Deny => "interrupted",
            Self::Allow | Self::Suspicious | Self::WouldDeny => "success",
            Self::Error => "error",
        }
    }
}

/// The handles of the metrics every request of one application records, so that a request builds no key, hashes none
/// and looks none up in the recorder (D205). A loaded application owns its `Meters`: a reload that changes the
/// programs builds new ones, and the old ones drop with the last request that holds them, so an application added,
/// removed or renamed has handles under its own name and no other.
///
/// A handle is registered when it is first recorded, as the macros would, so a series appears no sooner than it
/// did and none appears that no request recorded. It is registered with the recorder installed at that moment: an app
/// installs its exporter before it starts the runtime. Only the series of a fixed label set live here;
/// `rule_matches_total`, with a label per rule, and the failures stay lookups.
#[derive(Debug)]
pub(crate) struct Meters {
    application: Arc<str>,
    /// The route that chose the application, which labels `transactions_total` (D239); none when no route did.
    route: Option<Arc<str>>,
    requests: OnceLock<Counter>,
    queue_wait: OnceLock<Histogram>,
    anomaly_score: OnceLock<Histogram>,
    /// By phase: request headers, request body, logging.
    phases: [OnceLock<Histogram>; 3],
    /// By [`Answer::index`].
    handled: [OnceLock<Histogram>; 5],
    /// By mode (`DetectionOnly` or not), then by [`Answer::index`].
    transactions: [[OnceLock<Counter>; 5]; 2],
}

impl Meters {
    /// The handles of `application`, none registered yet.
    pub(crate) fn new(application: Arc<str>) -> Self {
        Self::chosen_by(application, None)
    }

    /// The handles of `application` for the requests `route` chose, none registered yet.
    pub(crate) fn chosen_by(application: Arc<str>, route: Option<Arc<str>>) -> Self {
        Self {
            application,
            route,
            requests: OnceLock::new(),
            queue_wait: OnceLock::new(),
            anomaly_score: OnceLock::new(),
            phases: Default::default(),
            handled: Default::default(),
            transactions: Default::default(),
        }
    }

    /// A request answered with `answer`, `took` since its submission, under `rule_engine`.
    fn answered(&self, rule_engine: RuleEngine, answer: Answer, took: Duration) {
        let detecting = rule_engine == RuleEngine::DetectionOnly;
        self.transactions[usize::from(detecting)][answer.index()]
            .get_or_init(|| {
                counter!(
                    "foulwaf_transactions_total",
                    "application" => Arc::clone(&self.application),
                    "route" => self.route_label(),
                    "mode" => if detecting { "detect_only" } else { "enforce" },
                    "outcome" => answer.outcome(),
                    "suspicious" => if answer.suspicious() { "true" } else { "false" },
                )
            })
            .increment(1);
        self.handled[answer.index()]
            .get_or_init(|| {
                histogram!(
                    "foulwaf_handle_spoe_duration_seconds",
                    "application" => Arc::clone(&self.application),
                    "phase" => "request",
                    "result" => answer.result(),
                )
            })
            .record(took.as_secs_f64());
    }

    /// The application the handles belong to.
    pub(crate) fn application(&self) -> &Arc<str> {
        &self.application
    }

    /// The route that chose the application, if one did.
    pub(crate) fn route(&self) -> Option<&Arc<str>> {
        self.route.as_ref()
    }

    /// The `route` label of `transactions_total`: the route, or nothing.
    fn route_label(&self) -> SharedString {
        self.route
            .as_ref()
            .map_or(SharedString::const_str(""), |route| {
                SharedString::from(Arc::clone(route))
            })
    }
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

    pub(crate) fn request(&self, meters: &Meters) {
        bump(&self.requests);
        meters
            .requests
            .get_or_init(|| {
                counter!("foulwaf_requests_total", "application" => Arc::clone(&meters.application))
            })
            .increment(1);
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

    /// A request of `meters.application()` that a failure ended before any finished transaction counted it, `took`
    /// since it arrived: the failure, the transaction with the `error` or `expired` outcome, and
    /// `handle_spoe_duration_seconds` with `result="error"`, which coraza-spoa records for every message
    /// (`internal/agent.go:68-71`).
    pub(crate) fn failed_transaction(&self, failure: &Failure, meters: &Meters, took: Duration) {
        let application = &meters.application;
        self.failure(failure);
        let outcome = match failure {
            Failure::Expired => "expired",
            _ => "error",
        };
        counter!(
            "foulwaf_transactions_total",
            "application" => Arc::clone(application),
            "route" => meters.route_label(),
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
pub(crate) struct Busy<'count>(&'count AtomicUsize);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The time a job of the application waited in the queue, whatever became of it.
pub(crate) fn queue_wait(meters: &Meters, waited: Duration) {
    meters
        .queue_wait
        .get_or_init(|| {
            histogram!("foulwaf_queue_wait_seconds", "application" => Arc::clone(&meters.application))
        })
        .record(waited.as_secs_f64());
}

/// The time a load that compiled every application took, from the read of the config.
pub(crate) fn ruleset_load(took: Duration) {
    histogram!("foulwaf_ruleset_load_seconds").record(took.as_secs_f64());
}

/// What the files of the lists of a load that becomes active left out, and the time each list took to build (D235,
/// D242).
pub(crate) fn lists(lists: &[AddressSet]) {
    for list in lists {
        list_built(&list.name, list.took, &list.sources);
    }
}

/// What `sources`, now part of `list`, left out, and the time they took to build.
pub(crate) fn list_built(list: &Arc<str>, took: Duration, sources: &[Filled]) {
    histogram!("foulwaf_list_build_seconds", "list" => Arc::clone(list)).record(took.as_secs_f64());
    for source in sources {
        for (reason, count) in [("invalid", source.invalid), ("too_broad", source.too_broad)] {
            counter!(
                "foulwaf_list_rejected_total",
                "list" => Arc::clone(list),
                "source" => Arc::clone(&source.source),
                "reason" => reason,
            )
            .increment(u64::from(count));
        }
    }
}

/// A download that ended, by its `result` (D235).
#[cfg(any(feature = "lists-http", feature = "crowdsec"))]
pub(crate) fn list_fetched(
    list: &Arc<str>,
    source: &Arc<str>,
    result: &'static str,
    took: Duration,
) {
    counter!(
        "foulwaf_list_fetch_total",
        "list" => Arc::clone(list),
        "source" => Arc::clone(source),
        "result" => result,
    )
    .increment(1);
    histogram!(
        "foulwaf_list_fetch_seconds",
        "list" => Arc::clone(list),
        "source" => Arc::clone(source),
    )
    .record(took.as_secs_f64());
}

/// The bytes of a body, taken or not (D235).
#[cfg(any(feature = "lists-http", feature = "crowdsec"))]
pub(crate) fn list_downloaded(list: &Arc<str>, source: &Arc<str>, bytes: u64) {
    counter!(
        "foulwaf_list_fetch_bytes_total",
        "list" => Arc::clone(list),
        "source" => Arc::clone(source),
    )
    .increment(bytes);
}

/// The bans that came and went (D235).
#[cfg(feature = "crowdsec")]
pub(crate) fn crowdsec_changed(list: &Arc<str>, changes: Changes) {
    for (change, count) in [
        ("new", changes.new),
        ("deleted", changes.deleted),
        ("expired", changes.expired),
    ] {
        counter!("foulwaf_crowdsec_changes_total", "list" => Arc::clone(list), "change" => change)
            .increment(u64::try_from(count).unwrap_or(u64::MAX));
    }
}

/// The decisions of one type and scope that a pull skipped (D235).
#[cfg(feature = "crowdsec")]
pub(crate) fn crowdsec_ignored(
    list: &Arc<str>,
    kind: SharedString,
    scope: SharedString,
    count: u64,
) {
    counter!(
        "foulwaf_crowdsec_ignored_total",
        "list" => Arc::clone(list),
        "type" => kind,
        "scope" => scope,
    )
    .increment(count);
}

/// A pull of every ban that ended, whatever its result (D235).
#[cfg(feature = "crowdsec")]
pub(crate) fn crowdsec_startup_pull(list: &Arc<str>) {
    counter!("foulwaf_crowdsec_startup_pulls_total", "list" => Arc::clone(list)).increment(1);
}

/// The handles of `foulwaf_geo_lookups_total` for one database, registered when first recorded (D205).
#[derive(Debug, Default)]
pub(crate) struct Lookups {
    found: OnceLock<Counter>,
    not_found: OnceLock<Counter>,
    error: OnceLock<Counter>,
}

impl Lookups {
    /// A lookup in the database of the key `database` that ended with `result`.
    pub(crate) fn count<T, E>(&self, database: &'static str, result: &Result<Option<T>, E>) {
        let (counter, result) = match result {
            Ok(Some(_)) => (&self.found, "found"),
            Ok(None) => (&self.not_found, "not_found"),
            Err(_) => (&self.error, "error"),
        };
        counter
            .get_or_init(|| {
                counter!("foulwaf_geo_lookups_total", "database" => database, "result" => result)
            })
            .increment(1);
    }
}

/// A load of the database of the key `database`, whose file changed.
pub(crate) fn geo_reloaded(database: &'static str, loaded: bool) {
    let result = if loaded { "success" } else { "error" };
    counter!("foulwaf_geo_reload_total", "database" => database, "result" => result).increment(1);
}

/// A request of `lane` that the queue refused or dropped, as `failure` says: [`Failure::QueueFull`] or
/// [`Failure::Expired`] (D266).
pub(crate) fn queue_error(lane: Lane, failure: &Failure) {
    counter!("foulwaf_queue_errors_total", "lane" => lane.label(), "kind" => failure.kind())
        .increment(1);
}

/// The sizes the pool started with: they need a restart to change.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sizes {
    pub(crate) workers: usize,
    pub(crate) queue_capacity: usize,
}

/// Sets every gauge (D161): the build, the pool, the programs of `loaded` and the databases `geo`, the active ones. A
/// gauge this does not set again, as the `ruleset_info` of a replaced program, is one the exporter prunes at its next
/// scrape.
#[expect(
    clippy::cast_precision_loss,
    reason = "gauges; a count of threads, slots, rules or bytes is far below 2^52"
)]
pub(crate) fn publish(sizes: Sizes, counters: &Counters, loaded: &Loaded, geo: &Databases) {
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
        // What the program of the application warns of: each rule of phases 3 and 4 (D4), and the body guard that
        // cannot work (D227).
        let warned: usize = loaded
            .warnings
            .iter()
            .map(|warning| match warning {
                Warning::PhasesNotEvaluated {
                    application: of,
                    rules,
                } if **of == **name => rules.len(),
                Warning::BodyGuard {
                    application: of, ..
                } if **of == **name => 1,
                // Named one by one: a new kind must say here whether the gauge counts it.
                Warning::PhasesNotEvaluated { .. }
                | Warning::BodyGuard { .. }
                | Warning::IgnoredKey(_)
                | Warning::AllowsUnknown { .. }
                | Warning::ListSource { .. }
                | Warning::NoApplication => 0,
            })
            .sum();
        gauge!("foulwaf_ruleset_warnings", "application" => Arc::clone(name)).set(warned as f64);
    }
    for held in geo.iter() {
        gauge!(
            "foulwaf_geo_database_build_timestamp_seconds",
            "database" => held.key,
            "type" => held.database.database_type().to_owned(),
        )
        .set(Duration::from_secs(held.database.build_epoch()).as_secs_f64());
        gauge!("foulwaf_geo_database_bytes", "database" => held.key).set(held.bytes as f64);
    }
    loaded.lists.iter().for_each(publish_list);
}

/// Sets the gauges of a list and its sources.
fn publish_list(list: &AddressSet) {
    let entries = |source: &Arc<str>, entries: u32| {
        gauge!(
            "foulwaf_list_entries",
            "list" => Arc::clone(&list.name),
            "source" => Arc::clone(source),
        )
        .set(f64::from(entries));
    };
    // 0 before the first success, so that its age tells a source that never had one too.
    let last_success = |source: &Arc<str>, unix: &AtomicU64| {
        gauge!(
            "foulwaf_list_last_success_timestamp_seconds",
            "list" => Arc::clone(&list.name),
            "source" => Arc::clone(source),
        )
        .set(Duration::from_secs(unix.load(Ordering::Relaxed)).as_secs_f64());
    };
    for file in &list.sources {
        entries(&file.source, file.entries);
    }
    for feed in &list.feeds {
        entries(
            &feed.download.http.url.label,
            feed.held.load().filled.entries,
        );
        last_success(&feed.download.http.url.label, &feed.last_success);
    }
    #[cfg(feature = "crowdsec")]
    if let Some(Lapi { source, bans, .. }) = &list.lapi {
        let origins = bans.origins();
        entries(&source.url, origins.values().sum());
        last_success(&source.url, &bans.last_success);
        for (origin, count) in origins {
            gauge!(
                "foulwaf_crowdsec_decisions",
                "list" => Arc::clone(&list.name),
                "type" => "ban",
                "origin" => origin,
            )
            .set(f64::from(count));
        }
        let synced = bans.synced.load(Ordering::Relaxed);
        gauge!("foulwaf_crowdsec_synced", "list" => Arc::clone(&list.name))
            .set(f64::from(u8::from(synced)));
        gauge!("foulwaf_crowdsec_consecutive_failures", "list" => Arc::clone(&list.name))
            .set(f64::from(bans.failures.load(Ordering::Relaxed)));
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

/// A request whose client an entry of the application's `allow` or `deny` holds (D240). The client's country and AS
/// number are no labels: a client would choose the series.
pub(crate) fn access(application: &Arc<str>, found: &Match) {
    let (by, list) = match &found.by {
        By::List(list) => ("list", SharedString::from(Arc::clone(list))),
        By::Geo(Value::Country(_)) => ("country", SharedString::const_str("")),
        By::Geo(Value::Asn(_)) => ("asn", SharedString::const_str("")),
    };
    counter!(
        "foulwaf_access_total",
        "application" => Arc::clone(application),
        "action" => found.action.label(),
        "by" => by,
        "list" => list,
    )
    .increment(1);
}

/// What a request answered without an evaluation records (D242): a transaction, and `handle_spoe_duration_seconds`,
/// which count every request answered. It has no score, no wait and no engine time, whose histograms describe the
/// requests evaluated.
pub(crate) fn unevaluated(meters: &Meters, summary: &Summary) {
    let answer = if summary.denial.is_some() {
        Answer::Deny
    } else {
        Answer::Allow
    };
    // `SecRuleEngine` did not decide it, `DetectionOnly` included (D240).
    meters.answered(RuleEngine::On, answer, Duration::ZERO);
}

/// What a finished transaction records (coraza-spoa's `recordTransactionMetrics`,
/// `internal/metrics.go:78-124`), and the engine time per phase.
///
/// `outcome` is the `answer`: `deny` when it denies, `error` when it is an error (a timeout under `on_timeout:
/// error`, D85), `would_deny` when `DetectionOnly` let pass what the rules deny (D264) and `allow` otherwise. The
/// engine's interruption carries no action, so `drop` and `redirect` do not exist here. `handle_spoe_duration_seconds`
/// labels the same answer `interrupted`, `error` or `success`, as coraza-spoa does (`internal/agent.go:68`, `:125`,
/// `:131`). `mode` is `detect_only` when the engine ended the transaction under `DetectionOnly`. `suspicious` is an
/// allowed request with a positive score the engine would not have denied: the engine does not expose CRS's threshold.
pub(crate) fn transaction(
    meters: &Meters,
    evaluation: &Evaluation,
    answer: &Result<Summary, Failure>,
    waited: Duration,
) {
    let application = &meters.application;
    let verdict = &evaluation.verdict;
    let answer = match answer {
        Ok(Summary {
            denial: Some(_), ..
        }) => Answer::Deny,
        Ok(_) if verdict.would_interrupt.is_some() => Answer::WouldDeny,
        Ok(_) if verdict.blocking_anomaly_score > 0 => Answer::Suspicious,
        Ok(_) => Answer::Allow,
        Err(_) => Answer::Error,
    };
    meters.answered(verdict.rule_engine, answer, waited + evaluation.total());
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
    meters
        .anomaly_score
        .get_or_init(|| {
            histogram!("foulwaf_inbound_anomaly_score", "application" => Arc::clone(application))
        })
        .record(f64::from(verdict.blocking_anomaly_score));
    let phases = [
        ("request_headers", evaluation.request_headers),
        ("request_body", evaluation.request_body),
        ("logging", evaluation.logging),
    ];
    for (handle, (phase, took)) in meters.phases.iter().zip(phases) {
        handle
            .get_or_init(|| {
                histogram!(
                    "foulwaf_evaluation_duration_seconds",
                    "application" => Arc::clone(application),
                    "phase" => phase,
                )
            })
            .record(took.as_secs_f64());
    }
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
        "Finished transactions by evaluation outcome, mode, route and application; would_deny is a denial that DetectionOnly did not enforce, and an outcome does not imply the proxy enforced it."
    );
    describe_counter!(
        "foulwaf_access_total",
        "Requests whose client their application allows or denies, by action (allow, deny or would_deny, log_only) and by what holds the client: a list, its country or its asn."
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
        "What the active program warns of: each rule of phases 3 and 4, compiled and never run, and a body guard that cannot work."
    );
    describe_lists();
    describe_geo();
    describe_gauge!("foulwaf_build_info", "The version of foulwaf: always 1.");
    describe_gauge!("foulwaf_workers", "Evaluation threads.");
    describe_gauge!("foulwaf_workers_busy", "Evaluation threads handling a job.");
    describe_gauge!(
        "foulwaf_queue_capacity",
        "Jobs the queue holds, all its lanes together: each holds a quarter."
    );
    describe_gauge!(
        "foulwaf_queue_depth",
        "Jobs waiting for an evaluation thread."
    );
    describe_counter!(
        "foulwaf_queue_rejected_total",
        "Requests rejected because their lane of the queue was full."
    );
    describe_counter!(
        "foulwaf_queue_errors_total",
        "Requests the queue did not hand to an evaluation thread, by lane (2k, 8k, 32k or larger: the bytes of the URI, headers and body) and kind (queue_full or expired)."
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

/// Describes the metrics of the databases of `geo` (D234).
fn describe_geo() {
    describe_gauge!(
        "foulwaf_geo_database_build_timestamp_seconds",
        "When the active database was built, in Unix seconds, by its key in geo and its type."
    );
    describe_gauge!(
        "foulwaf_geo_database_bytes",
        "Bytes of the active database, held in memory."
    );
    describe_counter!(
        "foulwaf_geo_lookups_total",
        "Lookups of a client in a database of geo, by result: found, not_found (no record of the address) or error (a corrupt record)."
    );
    describe_counter!(
        "foulwaf_geo_reload_total",
        "Loads of a database of geo whose file changed, by result: success, or error, which keeps the one in use."
    );
}

/// Describes the metrics of the lists (D235).
fn describe_lists() {
    describe_gauge!(
        "foulwaf_list_entries",
        "Addresses and ranges a source gives its list, before the list merges them."
    );
    describe_counter!(
        "foulwaf_list_rejected_total",
        "Entries of a source left out of its list at each load or download, by reason: invalid (no address or range) or too_broad (min_prefix)."
    );
    describe_counter!(
        "foulwaf_list_fetch_total",
        "Downloads of a source of a list, by result: ok, not_modified, status, transport, parse (no address in the body, or no answer of a LAPI), too_large or panic."
    );
    describe_histogram!(
        "foulwaf_list_fetch_seconds",
        Unit::Seconds,
        "Time a download of a source of a list took, whatever its result."
    );
    describe_counter!(
        "foulwaf_list_fetch_bytes_total",
        "Bytes read of the bodies of a source of a list."
    );
    describe_gauge!(
        "foulwaf_list_last_success_timestamp_seconds",
        "When a download of a source of a list last succeeded, in Unix seconds: 0 before the first."
    );
    describe_histogram!(
        "foulwaf_list_build_seconds",
        Unit::Seconds,
        "Time to read, parse and merge the files of a list at each load, or the body of a source at each download that changes it, or to merge the bans of a LAPI at each change."
    );
    describe_gauge!(
        "foulwaf_crowdsec_synced",
        "Whether the last pull of a LAPI succeeded: 0 before the first of a source, and of one that a reload changed."
    );
    describe_gauge!(
        "foulwaf_crowdsec_consecutive_failures",
        "Pulls of a LAPI that failed since the last that succeeded."
    );
    describe_gauge!(
        "foulwaf_crowdsec_decisions",
        "Bans a LAPI gives its list, by type (ban) and origin; past 32 origins, the others are other."
    );
    describe_counter!(
        "foulwaf_crowdsec_ignored_total",
        "Decisions of a LAPI left out of its list at each pull, by type and scope: of ban on Ip or Range, those that cannot be read or are too broad (min_prefix)."
    );
    describe_counter!(
        "foulwaf_crowdsec_startup_pulls_total",
        "Pulls of every ban of a LAPI, whatever their result: at the start, every `full_interval`, after a failure and after a reload that changed the source."
    );
    describe_counter!(
        "foulwaf_crowdsec_changes_total",
        "Bans of a LAPI that came and went, by change: new, deleted (by the LAPI) or expired (by their own time)."
    );
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::sync::Mutex;

    use foulwaf_engine::{Interruption, Phase, Verdict};
    use metrics::{Gauge, HistogramFn, Key, KeyName, Metadata, Recorder, with_local_recorder};

    use super::*;

    /// The counters a closure registers, as `name{label="value",…}` with the labels sorted. The recorder is local to
    /// the thread, so tests in one process do not see each other's.
    #[derive(Default)]
    struct Spy(RefCell<Vec<String>>, Arc<Mutex<Vec<(String, f64)>>>);

    /// A histogram that tells its spy the series it belongs to and what it records.
    struct Sample(String, Arc<Mutex<Vec<(String, f64)>>>);

    impl HistogramFn for Sample {
        fn record(&self, value: f64) {
            self.1
                .lock()
                .expect("the lock is not poisoned")
                .push((self.0.clone(), value));
        }
    }

    /// `name{label="value",…}`, the labels sorted.
    fn series(key: &Key) -> String {
        let mut labels: Vec<String> = key
            .labels()
            .map(|label| format!("{}=\"{}\"", label.key(), label.value()))
            .collect();
        labels.sort();
        format!("{}{{{}}}", key.name(), labels.join(","))
    }

    impl Recorder for Spy {
        fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
            self.0.borrow_mut().push(series(key));
            Counter::noop()
        }

        fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
            Gauge::noop()
        }

        fn register_histogram(&self, key: &Key, _: &Metadata<'_>) -> Histogram {
            let series = series(key);
            self.0.borrow_mut().push(series.clone());
            Histogram::from_arc(Arc::new(Sample(series, Arc::clone(&self.1))))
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

    /// What `record` records in the histograms whose name starts with `prefix`, in order, by series.
    fn samples(prefix: &str, record: impl FnOnce()) -> Vec<(String, f64)> {
        let spy = Spy::default();
        with_local_recorder(&spy, record);
        let samples = spy.1.lock().expect("the lock is not poisoned").clone();
        samples
            .into_iter()
            .filter(|(name, _)| name.starts_with(prefix))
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
        let main = Meters::new(Arc::from("main"));
        assert_eq!(
            transactions(|| counters.failed_transaction(&Failure::Expired, &main, Duration::ZERO)),
            [
                "foulwaf_transactions_total{application=\"main\",mode=\"enforce\",outcome=\"expired\",route=\"\",suspicious=\"false\"}"
            ]
        );
        assert_eq!(
            transactions(|| counters.failed_transaction(
                &Failure::QueueFull,
                &main,
                Duration::ZERO
            )),
            [
                "foulwaf_transactions_total{application=\"main\",mode=\"enforce\",outcome=\"error\",route=\"\",suspicious=\"false\"}"
            ]
        );
    }

    /// D239: a transaction that a route chose says so; one that no route chose has an empty `route`, and the failures
    /// that end a request before it finished say the same.
    #[test]
    fn a_transaction_carries_the_route_that_chose_its_application() {
        let counters = Counters::default();
        let routed = Meters::chosen_by(Arc::from("main"), Some(Arc::from("api")));
        assert_eq!(
            transactions(|| counters.failed_transaction(
                &Failure::Expired,
                &routed,
                Duration::ZERO
            )),
            [
                "foulwaf_transactions_total{application=\"main\",mode=\"enforce\",outcome=\"expired\",route=\"api\",suspicious=\"false\"}"
            ]
        );
        let evaluation = Evaluation::default();
        assert_eq!(
            transactions(|| transaction(
                &routed,
                &evaluation,
                &Ok(Summary::default()),
                Duration::ZERO
            )),
            [
                "foulwaf_transactions_total{application=\"main\",mode=\"enforce\",outcome=\"allow\",route=\"api\",suspicious=\"false\"}"
            ]
        );
        let unrouted = Meters::new(Arc::from("main"));
        assert_eq!(
            transactions(|| transaction(
                &unrouted,
                &evaluation,
                &Ok(Summary::default()),
                Duration::ZERO
            )),
            [
                "foulwaf_transactions_total{application=\"main\",mode=\"enforce\",outcome=\"allow\",route=\"\",suspicious=\"false\"}"
            ]
        );
    }

    /// coraza-spoa times every message, the failed ones as `result="error"` (`internal/agent.go:68-71`).
    #[test]
    fn a_failed_request_is_timed_as_an_error() {
        let counters = Counters::default();
        let main = Meters::new(Arc::from("main"));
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

    /// Suspicious is an allowed request with a score above 0 that the engine would not have denied. D264: one that it
    /// would have denied is a `would_deny` whatever its score, unless the answer is an error or a denial.
    #[test]
    fn a_would_be_denial_is_an_outcome_of_its_own_and_not_suspicious() {
        let labels = |score: u32, would_interrupt, interruption, error: bool| {
            let verdict = Verdict {
                blocking_anomaly_score: score,
                would_interrupt,
                interruption,
                ..Verdict::default()
            };
            let answer = if error {
                Err(Failure::Timeout)
            } else {
                Ok(Summary::of(&verdict))
            };
            let evaluation = Evaluation {
                verdict,
                ..Evaluation::default()
            };
            let meters = Meters::new(Arc::from("main"));
            transactions(|| transaction(&meters, &evaluation, &answer, Duration::ZERO))
        };
        let denial = Some(Interruption {
            rule_id: 949_110,
            status: 403,
            phase: Phase::RequestHeaders,
        });
        for (score, would, denied, error, outcome, suspicious) in [
            (3, None, None, false, "allow", true),
            (0, None, None, false, "allow", false),
            (3, denial, None, false, "would_deny", false),
            (0, denial, None, false, "would_deny", false),
            (3, denial, denial, false, "deny", false),
            (3, denial, None, true, "error", false),
        ] {
            assert_eq!(
                labels(score, would, denied, error),
                [format!(
                    "foulwaf_transactions_total{{application=\"main\",mode=\"enforce\",outcome=\"{outcome}\",route=\"\",suspicious=\"{suspicious}\"}}"
                )]
            );
        }
    }

    /// The handles of an application carry the labels the macros gave each request: its name, the mode, the answer
    /// as `outcome` and as `result`, and the phase.
    #[test]
    fn the_handles_carry_the_labels_of_the_transaction() {
        let denial = Interruption {
            rule_id: 949_110,
            status: 403,
            phase: Phase::RequestHeaders,
        };
        let verdict = |rule_engine, interruption| Verdict {
            rule_engine,
            interruption,
            ..Verdict::default()
        };
        let handled = |engine, interruption, error: bool| {
            let verdict = verdict(engine, interruption);
            let answer = if error {
                Err(Failure::Timeout)
            } else {
                Ok(Summary::of(&verdict))
            };
            let evaluation = Evaluation {
                verdict,
                ..Evaluation::default()
            };
            let meters = Meters::new(Arc::from("shop"));
            registered("foulwaf_", || {
                transaction(&meters, &evaluation, &answer, Duration::ZERO);
            })
            .into_iter()
            .filter(|name| {
                name.starts_with("foulwaf_transactions_total")
                    || name.starts_with("foulwaf_handle_spoe_duration_seconds")
            })
            .collect::<Vec<_>>()
        };
        assert_eq!(
            handled(RuleEngine::On, None, false),
            [
                "foulwaf_transactions_total{application=\"shop\",mode=\"enforce\",outcome=\"allow\",route=\"\",suspicious=\"false\"}",
                "foulwaf_handle_spoe_duration_seconds{application=\"shop\",phase=\"request\",result=\"success\"}",
            ]
        );
        assert_eq!(
            handled(RuleEngine::On, Some(denial), false),
            [
                "foulwaf_transactions_total{application=\"shop\",mode=\"enforce\",outcome=\"deny\",route=\"\",suspicious=\"false\"}",
                "foulwaf_handle_spoe_duration_seconds{application=\"shop\",phase=\"request\",result=\"interrupted\"}",
            ]
        );
        assert_eq!(
            handled(RuleEngine::DetectionOnly, None, true),
            [
                "foulwaf_transactions_total{application=\"shop\",mode=\"detect_only\",outcome=\"error\",route=\"\",suspicious=\"false\"}",
                "foulwaf_handle_spoe_duration_seconds{application=\"shop\",phase=\"request\",result=\"error\"}",
            ]
        );
    }

    /// One application's handles serve every request it gets: each mode, answer and `suspicious` has a series of its
    /// own, whichever came first, as `ctl:ruleEngine=DetectionOnly` and the scores mix them in one program.
    #[test]
    fn one_application_keeps_the_labels_of_its_answers_apart() {
        let denial = Interruption {
            rule_id: 949_110,
            status: 403,
            phase: Phase::RequestHeaders,
        };
        let meters = Meters::new(Arc::from("shop"));
        let mut cases = Vec::new();
        for rule_engine in [RuleEngine::On, RuleEngine::DetectionOnly] {
            for (score, interruption, would_interrupt, error) in [
                (0, None, None, false),
                (3, None, None, false),
                (0, Some(denial), None, false),
                (0, None, Some(denial), false),
                (0, None, None, true),
            ] {
                cases.push((rule_engine, score, interruption, would_interrupt, error));
            }
        }
        let recorded = registered("foulwaf_", || {
            for (rule_engine, score, interruption, would_interrupt, error) in cases {
                let verdict = Verdict {
                    rule_engine,
                    blocking_anomaly_score: score,
                    interruption,
                    would_interrupt,
                    ..Verdict::default()
                };
                let answer = if error {
                    Err(Failure::Timeout)
                } else {
                    Ok(Summary::of(&verdict))
                };
                let evaluation = Evaluation {
                    verdict,
                    ..Evaluation::default()
                };
                transaction(&meters, &evaluation, &answer, Duration::ZERO);
            }
        });
        let series = |prefix: &str| {
            let mut series: Vec<String> = recorded
                .iter()
                .filter(|name| name.starts_with(prefix))
                .cloned()
                .collect();
            series.sort();
            // `Allow` and `Suspicious` hold two handles to one series, which the recorder keeps once.
            series.dedup();
            series
        };
        let mut transactions = Vec::new();
        for mode in ["detect_only", "enforce"] {
            for (outcome, suspicious) in [
                ("allow", "false"),
                ("allow", "true"),
                ("deny", "false"),
                ("error", "false"),
                ("would_deny", "false"),
            ] {
                transactions.push(format!(
                    "foulwaf_transactions_total{{application=\"shop\",mode=\"{mode}\",outcome=\"{outcome}\",route=\"\",suspicious=\"{suspicious}\"}}"
                ));
            }
        }
        transactions.sort();
        assert_eq!(series("foulwaf_transactions_total"), transactions);
        assert_eq!(
            series("foulwaf_handle_spoe_duration_seconds"),
            ["error", "interrupted", "success"].map(|result| format!(
                "foulwaf_handle_spoe_duration_seconds{{application=\"shop\",phase=\"request\",result=\"{result}\"}}"
            ))
        );
    }

    /// Each phase's time goes to the series of its own phase.
    #[test]
    fn each_phase_records_its_own_time() {
        let meters = Meters::new(Arc::from("shop"));
        let evaluation = Evaluation {
            request_headers: Duration::from_secs(1),
            request_body: Duration::from_secs(2),
            logging: Duration::from_secs(4),
            ..Evaluation::default()
        };
        let answer = Ok(Summary::of(&evaluation.verdict));
        let recorded = samples("foulwaf_evaluation_duration_seconds", || {
            transaction(&meters, &evaluation, &answer, Duration::ZERO);
        });
        let phase = |phase: &str, seconds: f64| {
            (
                format!(
                    "foulwaf_evaluation_duration_seconds{{application=\"shop\",phase=\"{phase}\"}}"
                ),
                seconds,
            )
        };
        assert_eq!(
            recorded,
            [
                phase("request_headers", 1.0),
                phase("request_body", 2.0),
                phase("logging", 4.0)
            ]
        );
    }

    /// A request records through its application's handles, registered once: the second request of an application
    /// registers nothing, and one that is new, as after a reload that adds or renames it, registers its own series.
    #[test]
    fn the_handles_are_registered_once_per_application() {
        let counters = Counters::default();
        let evaluation = Evaluation::default();
        let answer = Ok(Summary::of(&evaluation.verdict));
        let request = |meters: &Meters| {
            counters.request(meters);
            queue_wait(meters, Duration::ZERO);
            transaction(meters, &evaluation, &answer, Duration::ZERO);
        };
        let named = |name: &str| Meters::new(Arc::from(name));
        let (old, new) = (named("old"), named("new"));
        let first = registered("foulwaf_", || request(&old));
        assert_eq!(first.len(), 8, "{first:?}");
        assert!(
            first
                .iter()
                .all(|series| series.contains("application=\"old\"")),
            "{first:?}"
        );
        assert_eq!(
            registered("foulwaf_", || request(&old)),
            Vec::<String>::new()
        );
        let renamed = registered("foulwaf_", || request(&new));
        assert_eq!(renamed.len(), first.len());
        assert!(
            renamed
                .iter()
                .all(|series| series.contains("application=\"new\"")),
            "{renamed:?}"
        );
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
