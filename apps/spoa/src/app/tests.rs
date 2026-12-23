//! `--check` and the bind refusal, in process. The serving is the end-to-end test's (`tests/e2e.rs`).

use std::path::PathBuf;

use super::*;
use crate::exposition;

const RULE: &str = r#"SecRuleEngine On
SecRule ARGS:x "@streq bad" "id:1,phase:2,deny,status:403""#;

/// A config file in `dir`, with `extra` lines of top-level keys.
fn write_config(dir: &tempfile::TempDir, extra: &str, applications: &str) -> PathBuf {
    let path = dir.path().join("foulwaf.yaml");
    std::fs::write(
        &path,
        format!("bind: 127.0.0.1:9000\n{extra}{applications}"),
    )
    .expect("writes");
    path
}

fn one_application() -> String {
    format!("default_application: main\napplications:\n  - name: main\n    directives: {RULE:?}\n")
}

fn run_check(path: &Path) -> (anyhow::Result<()>, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = check(path, &mut out, &mut err);
    (
        result,
        String::from_utf8(out).expect("UTF-8"),
        String::from_utf8(err).expect("UTF-8"),
    )
}

#[test]
fn check_of_a_valid_config_says_ok_and_warns_of_nothing() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = write_config(&dir, "", &one_application());
    let (result, out, err) = run_check(&path);
    result.expect("a valid config");
    assert_eq!(out, format!("{}: ok\n", path.display()));
    assert_eq!(err, "");
}

#[test]
fn check_prints_each_warning_and_still_succeeds() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = write_config(&dir, "log_file: /tmp/x\n", &one_application());
    let (result, out, err) = run_check(&path);
    result.expect("warnings do not fail a check");
    assert!(out.ends_with(": ok\n"), "{out}");
    assert!(err.starts_with("warning: "), "{err}");
    assert!(err.contains("log_file"), "{err}");
    assert_eq!(err.lines().count(), 1, "{err}");
}

#[test]
fn check_of_a_config_that_does_not_compile_fails_with_the_cause_and_says_no_ok() {
    let dir = tempfile::tempdir().expect("a directory");
    let broken = "default_application: main\napplications:\n  - name: main\n    directives: \"SecRule ARGS @bogus x\"\n";
    let path = write_config(&dir, "", broken);
    let (result, out, _) = run_check(&path);
    let error = result.expect_err("an invalid config");
    assert!(format!("{error:#}").contains("main"), "{error:#}");
    assert_eq!(out, "");
}

#[test]
fn check_of_a_config_that_does_not_parse_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("foulwaf.yaml");
    std::fs::write(&path, "bind: 127.0.0.1:9000\nbogus_key: 1\n").expect("writes");
    let (result, out, _) = run_check(&path);
    let error = result.expect_err("an unknown key");
    assert!(format!("{error:#}").contains("bogus_key"), "{error:#}");
    assert_eq!(out, "");
}

#[test]
fn check_of_a_file_that_is_not_there_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let (result, out, _) = run_check(&dir.path().join("absent.yaml"));
    assert!(result.is_err());
    assert_eq!(out, "");
}

#[test]
fn a_tcp_bind_is_its_address() {
    let addr: SocketAddr = "127.0.0.1:9000".parse().expect("an address");
    assert_eq!(tcp_addr(&Bind::Tcp(addr)).expect("TCP"), addr);
}

#[test]
fn a_unix_bind_is_refused_with_the_path_and_the_way_out() {
    let error = tcp_addr(&Bind::Unix(PathBuf::from("/run/foulwaf.sock"))).expect_err("unix");
    let message = error.to_string();
    assert!(message.contains("/run/foulwaf.sock"), "{message}");
    assert!(message.contains("TCP"), "{message}");
}

#[test]
fn check_of_a_unix_bind_fails_as_a_start_does() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("foulwaf.yaml");
    let config = format!("bind: unix:///run/foulwaf.sock\n{}", one_application());
    std::fs::write(&path, config).expect("writes");
    let (result, out, _) = run_check(&path);
    let error = result.expect_err("unix");
    assert!(
        format!("{error:#}").contains("/run/foulwaf.sock"),
        "{error:#}"
    );
    assert_eq!(out, "");
}

#[tokio::test]
async fn a_reload_requested_while_one_runs_is_owed_once_whatever_the_number_of_requests() {
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let job = |runs: &Arc<std::sync::atomic::AtomicUsize>| {
        let runs = Arc::clone(runs);
        move || {
            runs.fetch_add(1, Ordering::SeqCst);
        }
    };
    let mut reloads = Reloads::new();
    let counted = Arc::clone(&runs);
    assert!(reloads.request(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        wait.recv().expect("released");
    }));
    assert!(!reloads.request(job(&runs)));
    assert!(!reloads.request(job(&runs)));
    assert!(!reloads.request(job(&runs)));
    release.send(()).expect("sent");
    reloads
        .running
        .join_next()
        .await
        .expect("one ran")
        .expect("no panic");

    assert!(reloads.take_owed(), "one reload is owed");
    assert!(!reloads.take_owed(), "once");
    assert!(reloads.request(job(&runs)));
    reloads
        .running
        .join_next()
        .await
        .expect("one ran")
        .expect("no panic");
    assert_eq!(
        runs.load(Ordering::SeqCst),
        2,
        "the burst made one more run, not three"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_reload_that_panics_is_logged_and_the_next_can_start() {
    let (log, _guard) = crate::testlog::capture();
    let mut reloads = Reloads::new();
    assert!(reloads.request(|| panic!("the reload panicked")));
    assert_eq!(reloads.next_done().await, Some(()));
    assert!(
        log.text().contains("a reload task failed"),
        "{}",
        log.text()
    );
    assert!(reloads.request(|| {}), "the panic left no reload running");
}

// ------------------------------------------------------------------------------------------------------ metrics

/// What `record` makes `exporter`'s recorder expose, in protobuf (D160) and in text.
fn exposed(record: impl FnOnce()) -> (Vec<exposition::Family>, String) {
    let recorder = exporter().expect("a valid exporter").build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, record);
    let protobuf = handle.render_protobuf();
    (exposition::decode(&protobuf), handle.render())
}

#[test]
fn the_latency_histograms_are_native_in_the_protobuf_exposition() {
    let latencies = [
        "foulwaf_handle_spoe_duration_seconds",
        "foulwaf_evaluation_duration_seconds",
    ];
    let (families, text) = exposed(|| {
        for name in latencies {
            for seconds in [0.000_1, 0.002] {
                metrics::histogram!(name, "application" => "main").record(seconds);
            }
        }
    });
    for name in latencies {
        let family = exposition::family(&families, name).expect("the family is exposed");
        assert_eq!(family.kind, Some(exposition::HISTOGRAM), "{name}");
        let [metric] = family.metric.as_slice() else {
            panic!("{name}: one series, not {}", family.metric.len());
        };
        assert_eq!(metric.label("application"), Some("main"));
        let histogram = metric.histogram.as_ref().expect("a histogram");
        assert!(histogram.is_native(), "{name}: {histogram:?}");
        assert_eq!(histogram.schema, Some(3), "{name}: factor 1.1");
        assert_eq!(histogram.zero_threshold, Some(ZERO_THRESHOLD));
        assert_eq!(histogram.sample_count, Some(2));
        assert_eq!(histogram.positive_count(), 2);
        // The text format cannot carry a native histogram: a text scrape has none of it (D160).
        assert!(!text.contains(name), "{text}");
    }
}

#[test]
fn the_anomaly_score_keeps_coraza_spoa_s_classic_buckets() {
    let (families, text) = exposed(|| {
        metrics::histogram!("foulwaf_inbound_anomaly_score", "application" => "main").record(5.0);
    });
    let family = exposition::family(&families, "foulwaf_inbound_anomaly_score").expect("exposed");
    let histogram = family.metric[0].histogram.as_ref().expect("a histogram");
    assert!(!histogram.is_native(), "{histogram:?}");
    assert_eq!(
        histogram.bucket.len(),
        ANOMALY_SCORE_BUCKETS.len() + 1,
        "and +Inf"
    );
    assert!(
        text.contains("foulwaf_inbound_anomaly_score_bucket{application=\"main\",le=\"5\"} 1"),
        "{text}"
    );
}

#[test]
fn metrics_answers_each_exposition_in_its_own_format() {
    let recorder = exporter().expect("a valid exporter").build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        metrics::counter!("foulwaf_requests_total").increment(1);
    });
    let scrape = Scrape::new(handle.clone(), Arc::default(), None);
    assert_eq!(
        scrape.render(Exposition::Text),
        handle.render().into_bytes()
    );
    assert_eq!(
        scrape.render(Exposition::Protobuf),
        handle.render_protobuf()
    );
}

/// The text scrapes of a runtime's gauges through `exporter`'s recorder, the first before and the second after `change`.
fn scraped_around(change: impl FnOnce(&Path, &Runtime)) -> (String, String) {
    let dir = tempfile::tempdir().expect("a directory");
    let path = write_config(&dir, "", &one_application());
    let runtime = Runtime::start(ConfigFile::read(&path).expect("valid")).expect("compiles");
    let recorder = exporter().expect("a valid exporter").build_recorder();
    let scrape = Scrape::new(recorder.handle(), Arc::default(), None);
    scrape.attach(runtime.gauges());
    let text = |scrape: &Scrape| {
        let body = metrics::with_local_recorder(&recorder, || scrape.render(Exposition::Text));
        String::from_utf8(body).expect("UTF-8")
    };
    let before = text(&scrape);
    change(&path, &runtime);
    // The exporter prunes a gauge left as it was for longer than its idle timeout: any time at all.
    std::thread::sleep(Duration::from_millis(5));
    (before, text(&scrape))
}

/// The `foulwaf_ruleset_info` series of `text`.
fn ruleset_info(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| line.starts_with("foulwaf_ruleset_info{"))
        .collect()
}

/// D161: the `ruleset_info` of a replaced program is gone from the next scrape, not left at 0.
#[test]
fn a_scrape_after_a_reload_shows_only_the_new_program() {
    let mut hashes = Vec::new();
    let (before, after) = scraped_around(|path, runtime| {
        hashes.push(runtime.sha256().to_string());
        let changed = format!(
            "{}\n# changed",
            std::fs::read_to_string(path).expect("reads")
        );
        std::fs::write(path, changed).expect("writes");
        let outcome = runtime.reload().expect("compiles");
        assert!(outcome.changed);
        hashes.push(outcome.sha256.to_string());
    });
    let [old, new] = hashes.as_slice() else {
        panic!("two hashes, not {hashes:?}");
    };
    let series = |sha256: &str| {
        format!("foulwaf_ruleset_info{{application=\"main\",sha256=\"{sha256}\"}} 1")
    };
    assert_eq!(ruleset_info(&before), [series(old)]);
    assert_eq!(ruleset_info(&after), [series(new)]);
}

/// The gauges a scrape sets again stay, whatever the time since the last one.
#[test]
fn a_scrape_keeps_every_gauge_still_published() {
    let (before, after) = scraped_around(|_, _| {});
    let gauges = |text: &str| {
        text.lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .map(|line| line.split(' ').next().unwrap_or(line).to_owned())
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(gauges(&before), gauges(&after));
    let version = env!("CARGO_PKG_VERSION");
    for series in [
        format!("foulwaf_build_info{{version=\"{version}\"}} 1"),
        "foulwaf_workers ".to_owned(),
        "foulwaf_workers_busy 0".to_owned(),
        "foulwaf_queue_capacity 1024".to_owned(),
        "foulwaf_queue_depth 0".to_owned(),
        "foulwaf_rules{application=\"main\"} 1".to_owned(),
        "foulwaf_ruleset_warnings{application=\"main\"} 0".to_owned(),
    ] {
        assert!(after.contains(&series), "{series} in {after}");
    }
}
