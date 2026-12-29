// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The metric names and labels D32 promises, seen through a recorder this test installs globally (hence one test in
//! this binary).

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use common::{config_text, crs_directives, request, write_config};
use foulwaf_engine::BodyGuardFault;
use foulwaf_runtime::{ConfigFile, Gauges, Request, Runtime, Warning};
use metrics::{
    Counter, CounterFn, Gauge, GaugeFn, Histogram, HistogramFn, Key, KeyName, Metadata, Recorder,
    SharedString, Unit,
};

/// Counts increments and histogram samples per `name{label="value",…}`, and keeps the last value of each gauge.
#[derive(Default)]
struct Tally {
    cells: Mutex<BTreeMap<String, Arc<AtomicU64>>>,
    levels: Mutex<BTreeMap<String, Arc<AtomicU64>>>,
    described: Mutex<BTreeSet<String>>,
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

impl Tally {
    fn cell(&self, key: &Key) -> Arc<AtomicU64> {
        let mut cells = self.cells.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(cells.entry(series(key)).or_default())
    }

    fn level(&self, key: &Key) -> Arc<AtomicU64> {
        let mut levels = self.levels.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(levels.entry(series(key)).or_default())
    }

    fn snapshot(&self) -> BTreeMap<String, u64> {
        let cells = self.cells.lock().unwrap_or_else(PoisonError::into_inner);
        cells
            .iter()
            .map(|(name, cell)| (name.clone(), cell.load(Ordering::Relaxed)))
            .collect()
    }

    /// The gauges set since the last call, with their values.
    fn take_levels(&self) -> BTreeMap<String, f64> {
        let mut levels = self.levels.lock().unwrap_or_else(PoisonError::into_inner);
        std::mem::take(&mut *levels)
            .into_iter()
            .map(|(name, level)| (name, f64::from_bits(level.load(Ordering::Relaxed))))
            .collect()
    }

    fn describe(&self, name: &KeyName) {
        let mut described = self
            .described
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        described.insert(name.as_str().to_owned());
    }

    fn described(&self) -> BTreeSet<String> {
        let described = self
            .described
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        described.clone()
    }
}

struct Cell(Arc<AtomicU64>);

impl CounterFn for Cell {
    fn increment(&self, value: u64) {
        self.0.fetch_add(value, Ordering::Relaxed);
    }

    fn absolute(&self, value: u64) {
        self.0.store(value, Ordering::Relaxed);
    }
}

impl HistogramFn for Cell {
    fn record(&self, _value: f64) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// The last value a gauge was set to. The runtime only sets its gauges.
struct Level(Arc<AtomicU64>);

impl GaugeFn for Level {
    fn increment(&self, _value: f64) {}

    fn decrement(&self, _value: f64) {}

    fn set(&self, value: f64) {
        self.0.store(value.to_bits(), Ordering::Relaxed);
    }
}

struct Forward(Arc<Tally>);

impl Recorder for Forward {
    fn describe_counter(&self, name: KeyName, _: Option<Unit>, _: SharedString) {
        self.0.describe(&name);
    }

    fn describe_gauge(&self, name: KeyName, _: Option<Unit>, _: SharedString) {
        self.0.describe(&name);
    }

    fn describe_histogram(&self, name: KeyName, _: Option<Unit>, _: SharedString) {
        self.0.describe(&name);
    }

    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        Counter::from_arc(Arc::new(Cell(self.0.cell(key))))
    }

    fn register_gauge(&self, key: &Key, _: &Metadata<'_>) -> Gauge {
        Gauge::from_arc(Arc::new(Level(self.0.level(key))))
    }

    fn register_histogram(&self, key: &Key, _: &Metadata<'_>) -> Histogram {
        Histogram::from_arc(Arc::new(Cell(self.0.cell(key))))
    }
}

#[test]
fn the_runtime_records_the_metrics_of_d32() {
    let tally = Arc::new(Tally::default());
    metrics::set_global_recorder(Forward(Arc::clone(&tally))).expect("no other recorder");

    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("foulwaf.yaml");
    // A second application, `bare`, has no rule of phases 3 and 4; the changing reload below removes it.
    write_with_bare(&path);
    let file = ConfigFile::read(&path).expect("the config is valid");
    let deferred = deferred_rules(&file);
    assert!(
        lacks_the_body_guard(&file),
        "the stock CRS reads bodies and has no rule on INBOUND_DATA_ERROR"
    );
    let runtime = Runtime::start(file).expect("the CRS compiles");
    let gauges = runtime.gauges();
    let sha256 = runtime.sha256().to_string();

    for target in ["/index.html", "/search?q=1%27%20OR%20%271%27%3D%271"] {
        evaluate(&runtime, request("m", target));
    }
    let named_bare = Request {
        application: Some("bare".to_owned()),
        ..request("b", "/index.html")
    };
    evaluate(&runtime, named_bare);
    evaluate_routed_and_listed(&runtime);
    let _ = runtime.reload().expect("nothing changed");
    let levels = published(&gauges, &tally);

    // D161: a reload that changes the programs replaces the `ruleset_info` the next publish sets.
    write_changed(&path);
    let reloaded = runtime.reload().expect("the CRS compiles");
    assert!(reloaded.changed);
    // D205: the handles of `main` follow the reload. A request that names `bare`, now removed, goes to the default
    // application, `main`, and records nothing under `bare`.
    evaluate(&runtime, request("m", "/index.html"));
    let mut to_removed = request("r", "/index.html");
    to_removed.application = Some("bare".to_owned());
    evaluate(&runtime, to_removed);
    gauges.publish();
    let replaced = tally.take_levels();
    drop(runtime);

    let seen = tally.snapshot();
    let count = |name: &str| seen.get(name).copied();
    let main = "application=\"main\"";
    assert_eq!(count(&format!("foulwaf_requests_total{{{main}}}")), Some(4));
    assert_eq!(
        count("foulwaf_requests_total{application=\"bare\"}"),
        Some(2),
        "the removed application records nothing more"
    );
    assert_bare_transactions_name_their_route(&seen);
    assert_eq!(
        count(&format!(
            "foulwaf_transactions_total{{{main},mode=\"enforce\",outcome=\"allow\",route=\"\",suspicious=\"false\"}}"
        )),
        Some(3)
    );
    assert_eq!(
        count(&format!(
            "foulwaf_transactions_total{{{main},mode=\"enforce\",outcome=\"deny\",route=\"\",suspicious=\"false\"}}"
        )),
        Some(1)
    );
    assert_eq!(
        count(&format!(
            "foulwaf_rule_matches_total{{{main},rule_id=\"942100\",severity=\"critical\"}}"
        )),
        Some(1)
    );
    assert_eq!(
        count(&format!("foulwaf_inbound_anomaly_score{{{main}}}")),
        Some(4)
    );
    assert_eq!(
        count(&format!(
            "foulwaf_evaluation_duration_seconds{{{main},phase=\"request_headers\"}}"
        )),
        Some(4)
    );
    assert_eq!(
        count(&format!(
            "foulwaf_handle_spoe_duration_seconds{{{main},phase=\"request\",result=\"interrupted\"}}"
        )),
        Some(1)
    );
    assert_eq!(
        count(&format!("foulwaf_queue_wait_seconds{{{main}}}")),
        Some(4)
    );
    assert_reloads(&seen);
    // The start and the reload that changed the programs; not the one that found nothing to do.
    assert_eq!(count("foulwaf_ruleset_load_seconds{}"), Some(2));

    assert_list(&seen, &levels, &replaced);
    assert_gauges(&levels, &sha256, deferred);
    assert_replaced(&replaced, &reloaded.sha256.to_string());

    // An exporter prints help text only for what `describe` told it of.
    let described = tally.described();
    for name in seen
        .keys()
        .chain(levels.keys())
        .filter_map(|key| key.split('{').next())
    {
        assert!(
            described.contains(name),
            "{name} is recorded, not described"
        );
    }

    assert_would_deny(&tally);
}

/// D264: a denial that `DetectionOnly` did not enforce is `outcome="would_deny"`, once for each audit record that passes
/// with a `verdict.would_deny`, and a `success` of the latency. `trial` detects what `live` enforces, and `late` passes
/// its deadline.
fn assert_would_deny(tally: &Tally) {
    let rules = r#"
        SecRule ARGS:q "@streq odd" "id:1,phase:1,pass,setvar:tx.blocking_inbound_anomaly_score=3"
        SecRule ARGS:q "@streq attack" "id:2,phase:1,deny,status:403,setvar:tx.blocking_inbound_anomaly_score=5"
    "#;
    let detecting = format!("SecRuleEngine DetectionOnly\n{rules}");
    let enforcing = format!("SecRuleEngine On\n{rules}");
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("foulwaf.yaml");
    let audit = dir.path().join("audit.jsonl");
    let text = format!(
        "bind: 127.0.0.1:9000\nqueue_timeout: 10m\nevaluation_timeout: 10m\naudit: all\naudit_log: {}\napplications:\n  - name: trial\n    directives: {detecting:?}\n  - name: live\n    directives: {enforcing:?}\n  - name: late\n    evaluation_timeout: 1ms\n    directives: {detecting:?}\n",
        audit.display()
    );
    std::fs::write(&path, text).expect("the config is written");
    let file = ConfigFile::read(&path).expect("the config is valid");
    let runtime = Runtime::start(file).expect("the rules compile");
    // To decode the million escapes takes longer than a millisecond.
    let long = format!("/?pad={}", "%41".repeat(1 << 20));
    for (application, target) in [
        ("trial", "/?q=attack"),
        ("trial", "/?q=attack"),
        ("trial", "/?q=odd"),
        ("trial", "/"),
        ("live", "/?q=attack"),
        ("late", &long),
    ] {
        let mut sent = request("w", target);
        sent.application = Some(application.to_owned());
        let answer = runtime
            .submit(sent)
            .reply
            .recv_timeout(Duration::from_secs(60))
            .expect("a reply comes");
        assert_eq!(answer.is_err(), application == "late", "{answer:?}");
    }
    // Dropping the runtime drains and flushes the audit channel.
    drop(runtime);

    let seen = tally.snapshot();
    let of = |metric: &str| -> Vec<(&str, u64)> {
        seen.iter()
            .filter(|(name, _)| {
                ["trial", "live", "late"].iter().any(|application| {
                    name.starts_with(&format!("{metric}{{application=\"{application}\","))
                })
            })
            .map(|(name, count)| (name.as_str(), *count))
            .collect()
    };
    assert_eq!(
        of("foulwaf_transactions_total"),
        [
            (
                r#"foulwaf_transactions_total{application="late",mode="detect_only",outcome="error",route="",suspicious="false"}"#,
                1
            ),
            (
                r#"foulwaf_transactions_total{application="live",mode="enforce",outcome="deny",route="",suspicious="false"}"#,
                1
            ),
            (
                r#"foulwaf_transactions_total{application="trial",mode="detect_only",outcome="allow",route="",suspicious="false"}"#,
                1
            ),
            (
                r#"foulwaf_transactions_total{application="trial",mode="detect_only",outcome="allow",route="",suspicious="true"}"#,
                1
            ),
            (
                r#"foulwaf_transactions_total{application="trial",mode="detect_only",outcome="would_deny",route="",suspicious="false"}"#,
                2
            ),
        ]
    );
    assert_eq!(
        of("foulwaf_handle_spoe_duration_seconds"),
        [
            (
                r#"foulwaf_handle_spoe_duration_seconds{application="late",phase="request",result="error"}"#,
                1
            ),
            (
                r#"foulwaf_handle_spoe_duration_seconds{application="live",phase="request",result="interrupted"}"#,
                1
            ),
            (
                r#"foulwaf_handle_spoe_duration_seconds{application="trial",phase="request",result="success"}"#,
                4
            ),
        ]
    );

    let text = std::fs::read_to_string(&audit).expect("the audit log is written");
    let records: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
        .collect();
    assert_eq!(records.len(), 6, "{text}");
    let passed_as_would_deny = records.iter().filter(|record| {
        let verdict = &record["verdict"];
        verdict["action"] == "pass" && verdict.get("would_deny").is_some()
    });
    assert_eq!(passed_as_would_deny.count(), 2, "{text}");
}

/// The changing reload also finds another database under `country` (D252).
fn assert_reloads(seen: &BTreeMap<String, u64>) {
    for series in [
        "foulwaf_reload_total{result=\"unchanged\"}",
        "foulwaf_reload_total{result=\"reloaded\"}",
        "foulwaf_geo_reload_total{database=\"country\",result=\"success\"}",
    ] {
        assert_eq!(seen.get(series), Some(&1), "{series}");
    }
}

/// D239: the transaction that a route chose to `bare` carries the route's name, the one that named `bare` an empty
/// `route`.
fn assert_bare_transactions_name_their_route(seen: &BTreeMap<String, u64>) {
    let bare = "application=\"bare\",mode=\"enforce\",outcome=\"allow\"";
    for route in ["", "health"] {
        let series =
            format!("foulwaf_transactions_total{{{bare},route=\"{route}\",suspicious=\"false\"}}");
        assert_eq!(seen.get(&series), Some(&1), "{series}");
    }
}

/// D239: a request that a route sends to `bare`, whose name is a label of the transaction. D240: clients of the lists
/// `office` and `guests` to `gate`, which denies the first and allows the second, and to `watch`, whose deny is
/// `log_only`.
fn evaluate_routed_and_listed(runtime: &Runtime) {
    evaluate(runtime, request("h", "/health"));
    for (application, client) in [
        ("gate", [192, 0, 2, 1]),
        ("gate", [192, 0, 2, 1]),
        ("gate", [198, 51, 100, 1]),
        ("watch", [192, 0, 2, 1]),
        ("watch", [203, 0, 113, 1]),
    ] {
        let mut listed = request("l", "/index.html");
        listed.application = Some(application.to_owned());
        listed.connection.client_addr = client.into();
        evaluate(runtime, listed);
    }
}

/// D240, D242: each match is counted, and a request that a list answered is a request, a transaction and a latency, but
/// no score, wait or engine time. `gate` runs under `DetectionOnly`, which does not reach its lists.
fn assert_access(seen: &BTreeMap<String, u64>) {
    let of = |application: &str| -> Vec<(&str, u64)> {
        let label = format!("application=\"{application}\"");
        seen.iter()
            .filter(|(name, _)| name.contains(&label))
            .map(|(name, count)| (name.as_str(), *count))
            .collect()
    };
    let gate = r#"application="gate""#;
    assert_eq!(
        of("gate"),
        [
            (
                r#"foulwaf_access_total{action="allow",application="gate",by="list",list="guests"}"#,
                1
            ),
            (
                r#"foulwaf_access_total{action="deny",application="gate",by="list",list="office"}"#,
                2
            ),
            (
                &*format!(
                    "foulwaf_handle_spoe_duration_seconds{{{gate},phase=\"request\",result=\"interrupted\"}}"
                ),
                2
            ),
            (
                &*format!(
                    "foulwaf_handle_spoe_duration_seconds{{{gate},phase=\"request\",result=\"success\"}}"
                ),
                1
            ),
            (&*format!("foulwaf_requests_total{{{gate}}}"), 3),
            (
                &*format!(
                    "foulwaf_transactions_total{{{gate},mode=\"enforce\",outcome=\"allow\",route=\"\",suspicious=\"false\"}}"
                ),
                1
            ),
            (
                &*format!(
                    "foulwaf_transactions_total{{{gate},mode=\"enforce\",outcome=\"deny\",route=\"\",suspicious=\"false\"}}"
                ),
                2
            ),
        ]
    );
    let watch = of("watch");
    let access =
        r#"foulwaf_access_total{action="would_deny",application="watch",by="list",list="office"}"#;
    assert!(watch.contains(&(access, 1)), "{watch:?}");
    assert!(
        watch.contains(&(r#"foulwaf_queue_wait_seconds{application="watch"}"#, 2)),
        "{watch:?}"
    );
}

/// D242: the metrics of the list `office`, which the changing reload replaced by `other`: built once, and gone from the
/// gauges.
fn assert_list(
    seen: &BTreeMap<String, u64>,
    levels: &BTreeMap<String, f64>,
    replaced: &BTreeMap<String, f64>,
) {
    assert_access(seen);
    assert_databases(levels, replaced);
    let list = "list=\"office\"";
    let source = "source=\"office.txt\"";
    let entries = format!("foulwaf_list_entries{{{list},{source}}}");
    assert_eq!(levels.get(&entries), Some(&2.0));
    assert_eq!(replaced.get(&entries), None);
    for (reason, count) in [("invalid", 1), ("too_broad", 2)] {
        let series = format!("foulwaf_list_rejected_total{{{list},reason=\"{reason}\",{source}}}");
        assert_eq!(seen.get(&series), Some(&count), "{series}");
    }
    for list in ["office", "other"] {
        let builds = format!("foulwaf_list_build_seconds{{list=\"{list}\"}}");
        assert_eq!(seen.get(&builds), Some(&1), "{builds}");
    }
    assert!(replaced.contains_key(&entries.replace("office\"", "other\"")));
}

/// D248: the gauges of the databases of `geo`: those of the active ones only, after the changing reload too.
fn assert_databases(levels: &BTreeMap<String, f64>, replaced: &BTreeMap<String, f64>) {
    let of = |levels: &BTreeMap<String, f64>| -> Vec<(String, f64)> {
        levels
            .iter()
            .filter(|(name, _)| name.starts_with("foulwaf_geo_"))
            .map(|(name, value)| (name.clone(), *value))
            .collect()
    };
    let built = |database: &str, kind: &str, epoch: f64| {
        let labels = format!("database=\"{database}\",type=\"{kind}\"");
        let name = format!("foulwaf_geo_database_build_timestamp_seconds{{{labels}}}");
        (name, epoch)
    };
    let bytes = |database: &str, size: f64| {
        let name = format!("foulwaf_geo_database_bytes{{database=\"{database}\"}}");
        (name, size)
    };
    // The `build_epoch` of both files, and their sizes.
    let (epoch, asn, country) = (1_792_695_177.0, 11_958.0, 13_353.0);
    assert_eq!(
        of(levels),
        [
            built("asn", "GeoLite2-ASN", epoch),
            built("country", "GeoLite2-Country", epoch),
            bytes("asn", asn),
            bytes("country", country),
        ]
    );
    assert_eq!(
        of(replaced),
        [
            built("country", "DBIPLite-Country", epoch),
            bytes("country", country),
        ]
    );
}

/// The gauges one publish sets. A worker sends its reply and then drops its `Busy` mark, so the reply can come before
/// the mark goes: publish until it has, for as long as a loaded machine needs.
fn published(gauges: &Gauges, tally: &Tally) -> BTreeMap<String, f64> {
    let waited = Instant::now();
    loop {
        gauges.publish();
        let levels = tally.take_levels();
        if levels.get("foulwaf_workers_busy{}") == Some(&0.0)
            || waited.elapsed() > Duration::from_secs(30)
        {
            return levels;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The reply to `request`, which must come and say the evaluation went well.
fn evaluate(runtime: &Runtime, request: Request) {
    runtime
        .submit(request)
        .reply
        .recv_timeout(Duration::from_secs(60))
        .expect("a reply comes")
        .expect("evaluated");
}

/// The CRS application `main`, and `bare`, `gate` and `watch`, one rule of phase 1 each.
fn write_with_bare(path: &Path) {
    let rule = r#"SecRule REQUEST_URI "@streq /never" "id:1,phase:1,pass,nolog""#;
    let detecting = format!("SecRuleEngine DetectionOnly\n{rule}");
    let bare = format!(
        "  - name: bare\n    directives: {rule:?}\n  - name: gate\n    directives: {detecting:?}\n    allow: {{lists: guests}}\n    deny: {{lists: office}}\n  - name: watch\n    directives: {rule:?}\n    deny: {{lists: office, log_only: true}}\nroutes:\n  - name: health\n    application: bare\n    match: {{path: {{exact: /health}}}}\n"
    );
    // D242: two entries, one that is no address, two too broad.
    let listed = "192.0.2.1\n2001:db8::/32\nnope\n0.0.0.0/0\n::/0\n";
    std::fs::write(path.with_file_name("office.txt"), listed).expect("the list is written");
    std::fs::write(path.with_file_name("guests.txt"), "198.51.100.1\n")
        .expect("the list is written");
    let lists = "lists:\n  - {name: office, sources: [{file: office.txt}]}\n  - {name: guests, sources: [{file: guests.txt}]}\n";
    let geo = "geo: {country: country.mmdb, asn: asn.mmdb}\n";
    for (name, database) in [
        ("country.mmdb", database("GeoLite2-Country-Test.mmdb")),
        ("asn.mmdb", database("GeoLite2-ASN-Test.mmdb")),
    ] {
        std::fs::write(path.with_file_name(name), database).expect("the database is written");
    }
    let text =
        config_text("workers: 1\nqueue_size: 8\n", &crs_directives("")) + &bare + lists + geo;
    std::fs::write(path, text).expect("the config is written");
}

/// A test database of `crates/geoip`.
fn database(name: &str) -> Vec<u8> {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../geoip/tests/fixtures/test-data");
    std::fs::read(data.join(name)).expect("the test database is there")
}

/// The CRS application `main` alone, changed, and the list `other` on the file of `office` (D242). `geo` has no `asn` any
/// more, and the file of its `country` is a database of another type (D248).
fn write_changed(path: &Path) {
    let mut country = database("GeoLite2-Country-Test.mmdb");
    let (old, new) = (b"GeoLite2-Country", b"DBIPLite-Country");
    let at = country
        .windows(old.len())
        .position(|bytes| bytes == old)
        .expect("the type is in the file");
    country[at..at + new.len()].copy_from_slice(new);
    std::fs::write(path.with_file_name("country.mmdb"), country).expect("the database is written");
    let extra = "workers: 1\nqueue_size: 8\nlists: [{name: other, sources: [{file: office.txt}]}]\ngeo: {country: country.mmdb}\n";
    write_config(path, extra, &crs_directives("# changed"));
}

/// The gauges a publish set after a reload to `main` alone, of `sha256`: its `ruleset_info` only, and nothing of `bare`.
fn assert_replaced(replaced: &BTreeMap<String, f64>, sha256: &str) {
    let infos = replaced
        .keys()
        .filter(|name| name.starts_with("foulwaf_ruleset_info"));
    assert_eq!(
        infos.collect::<Vec<_>>(),
        [&format!(
            "foulwaf_ruleset_info{{application=\"main\",sha256=\"{sha256}\"}}"
        )]
    );
    assert!(
        replaced
            .keys()
            .all(|name| !name.contains("application=\"bare\"")),
        "{replaced:?}"
    );
}

/// The rules of phases 3 and 4 that `file` compiles and never runs (D4).
fn deferred_rules(file: &ConfigFile) -> usize {
    Runtime::check(file)
        .expect("the CRS compiles")
        .iter()
        .map(|warning| match warning {
            Warning::PhasesNotEvaluated { rules, .. } => rules.len(),
            _ => 0,
        })
        .sum()
}

/// Whether `file` warns that the body guard of `main` is missing (D227).
fn lacks_the_body_guard(file: &ConfigFile) -> bool {
    Runtime::check(file)
        .expect("the CRS compiles")
        .iter()
        .any(|warning| {
            matches!(warning, Warning::BodyGuard { application, fault: BodyGuardFault::Missing }
                if application == "main")
        })
}

/// The gauges a publish set, D161's, for the CRS application `main` of `sha256` with `deferred` rules of phases 3 and
/// 4 and no body guard.
fn assert_gauges(levels: &BTreeMap<String, f64>, sha256: &str, deferred: usize) {
    let level = |name: &str| levels.get(name).copied();
    let version = env!("CARGO_PKG_VERSION");
    assert_eq!(
        level(&format!("foulwaf_build_info{{version=\"{version}\"}}")),
        Some(1.0)
    );
    assert_eq!(level("foulwaf_workers{}"), Some(1.0));
    assert_eq!(level("foulwaf_queue_capacity{}"), Some(32.0));
    assert_eq!(level("foulwaf_queue_depth{}"), Some(0.0));
    assert_eq!(level("foulwaf_workers_busy{}"), Some(0.0));
    let main = "application=\"main\"";
    let info = format!("foulwaf_ruleset_info{{{main},sha256=\"{sha256}\"}}");
    assert_eq!(level(&info), Some(1.0));
    assert!(
        level(&format!("foulwaf_rules{{{main}}}")).is_some_and(|rules| rules > 0.0),
        "{levels:?}"
    );
    assert!(deferred > 0, "the CRS has rules in phases 3 and 4");
    let bare = "application=\"bare\"";
    assert_eq!(
        level(&format!("foulwaf_ruleset_warnings{{{bare}}}")),
        Some(0.0)
    );
    assert_eq!(level(&format!("foulwaf_rules{{{bare}}}")), Some(1.0));
    assert_eq!(
        level(&format!("foulwaf_ruleset_warnings{{{main}}}")),
        Some(f64::from(
            u32::try_from(deferred).expect("a few hundred rules") + 1
        )),
        "each rule of phases 3 and 4, and the missing body guard"
    );
}
