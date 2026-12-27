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
    // D239: a route chose `bare` for this one, and its name is a label of the transaction.
    evaluate(&runtime, request("h", "/health"));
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
    assert_eq!(count("foulwaf_reload_total{result=\"unchanged\"}"), Some(1));
    assert_eq!(count("foulwaf_reload_total{result=\"reloaded\"}"), Some(1));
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

/// D242: the metrics of the list `office`, which the changing reload replaced by `other`: built once, and gone from the
/// gauges.
fn assert_list(
    seen: &BTreeMap<String, u64>,
    levels: &BTreeMap<String, f64>,
    replaced: &BTreeMap<String, f64>,
) {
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
        .recv_timeout(Duration::from_secs(60))
        .expect("a reply comes")
        .expect("evaluated");
}

/// The CRS application `main`, and `bare`, one rule of phase 1.
fn write_with_bare(path: &Path) {
    let rule = r#"SecRule REQUEST_URI "@streq /never" "id:1,phase:1,pass,nolog""#;
    let bare = format!(
        "  - name: bare\n    directives: {rule:?}\nroutes:\n  - name: health\n    application: bare\n    match: {{path: {{exact: /health}}}}\n"
    );
    // D242: two entries, one that is no address, two too broad.
    let listed = "192.0.2.1\n2001:db8::/32\nnope\n0.0.0.0/0\n::/0\n";
    std::fs::write(path.with_file_name("office.txt"), listed).expect("the list is written");
    let lists = "lists:\n  - {name: office, sources: [{file: office.txt}]}\n";
    let text = config_text("workers: 1\nqueue_size: 8\n", &crs_directives("")) + &bare + lists;
    std::fs::write(path, text).expect("the config is written");
}

/// The CRS application `main` alone, changed, and the list `other` on the file of `office` (D242).
fn write_changed(path: &Path) {
    let extra =
        "workers: 1\nqueue_size: 8\nlists: [{name: other, sources: [{file: office.txt}]}]\n";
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
    assert_eq!(level("foulwaf_queue_capacity{}"), Some(8.0));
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
