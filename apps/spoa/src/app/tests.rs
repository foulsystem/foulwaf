// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `--check` and the bind refusal, in process. The serving is the end-to-end test's (`tests/e2e.rs`).

use std::path::PathBuf;

use foulwaf_spoa::exposition;

use super::*;
use crate::scraped;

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
fn check_prints_the_body_guard_warning_on_one_line_and_still_succeeds() {
    let dir = tempfile::tempdir().expect("a directory");
    let directives = format!("SecRequestBodyAccess On\n{RULE}");
    let application = format!(
        "default_application: main\napplications:\n  - name: main\n    directives: {directives:?}\n"
    );
    let path = write_config(&dir, "", &application);
    let (result, out, err) = run_check(&path);
    result.expect("warnings do not fail a check");
    assert!(out.ends_with(": ok\n"), "{out}");
    assert!(
        err.starts_with("warning: application \"main\": SecRequestBodyAccess is On and no rule"),
        "{err}"
    );
    assert!(err.ends_with("add the body guard (D224)\n"), "{err}");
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
    assert!(
        reloads
            .request(move || {
                counted.fetch_add(1, Ordering::SeqCst);
                wait.recv().expect("released");
            })
            .expect("a thread")
    );
    assert!(!reloads.request(job(&runs)).expect("no thread asked"));
    assert!(!reloads.request(job(&runs)).expect("no thread asked"));
    assert!(!reloads.request(job(&runs)).expect("no thread asked"));
    release.send(()).expect("sent");
    assert_eq!(reloads.next_done().await, Some(()));

    assert!(reloads.take_owed(), "one reload is owed");
    assert!(!reloads.take_owed(), "once");
    assert!(reloads.request(job(&runs)).expect("a thread"));
    assert_eq!(reloads.next_done().await, Some(()));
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
    assert!(
        reloads
            .request(|| panic!("the reload panicked"))
            .expect("a thread")
    );
    assert_eq!(reloads.next_done().await, Some(()));
    assert!(log.text().contains("a reload panicked"), "{}", log.text());
    assert!(
        reloads.request(|| {}).expect("a thread"),
        "the panic left no reload running"
    );
}

/// D215: a refused thread is an error, and leaves nothing running nor owed. `RUST_MIN_STACK` makes every stack `std`
/// asks for 2^62 bytes, which no OS grants; `std` reads it once, so the test runs itself again with it set.
#[test]
fn a_reload_that_gets_no_thread_is_an_error() {
    if std::env::var_os("RUST_MIN_STACK").is_none() {
        let output = std::process::Command::new(std::env::current_exe().expect("the test binary"))
            .args([
                "--exact",
                "app::tests::a_reload_that_gets_no_thread_is_an_error",
            ])
            .env("RUST_MIN_STACK", "4611686018427387904")
            .output()
            .expect("runs");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            stdout.contains("1 passed"),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    let mut reloads = Reloads::new();
    reloads.request(|| {}).expect_err("no thread");
    assert!(reloads.running.is_none() && !reloads.owed);
}

// ------------------------------------------------------------------------------------------------------ metrics

/// What `record` makes `exporter`'s recorder expose, in protobuf (D160) and in text.
fn exposed(record: impl FnOnce()) -> (Vec<exposition::Family>, String) {
    let recorder = exporter().expect("a valid exporter").build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, record);
    let protobuf = handle.render_protobuf();
    (scraped::decode(&protobuf), handle.render())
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
        let family = scraped::family(&families, name).expect("the family is exposed");
        assert_eq!(family.kind, Some(exposition::HISTOGRAM), "{name}");
        let [metric] = family.metric.as_slice() else {
            panic!("{name}: one series, not {}", family.metric.len());
        };
        assert_eq!(scraped::label(metric, "application"), Some("main"));
        let histogram = metric.histogram.as_ref().expect("a histogram");
        assert!(scraped::is_native(histogram), "{name}: {histogram:?}");
        assert_eq!(histogram.schema, Some(3), "{name}: factor 1.1");
        assert_eq!(histogram.zero_threshold, Some(ZERO_THRESHOLD));
        assert_eq!(histogram.sample_count, Some(2));
        assert_eq!(scraped::positive_count(histogram), 2);
        // The text format cannot carry a native histogram: a text scrape has none of it (D160).
        assert!(!text.contains(name), "{text}");
    }
}

#[test]
fn the_anomaly_score_keeps_coraza_spoa_s_classic_buckets() {
    let (families, text) = exposed(|| {
        metrics::histogram!("foulwaf_inbound_anomaly_score", "application" => "main").record(5.0);
    });
    let family = scraped::family(&families, "foulwaf_inbound_anomaly_score").expect("exposed");
    let histogram = family.metric[0].histogram.as_ref().expect("a histogram");
    assert!(!scraped::is_native(histogram), "{histogram:?}");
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

/// D191: a text and a protobuf scrape carry the same rule samples, the protobuf ones as counters; none without
/// `metrics.rule_profile.prometheus`.
#[test]
fn the_rule_metrics_are_alike_in_both_expositions() {
    let dir = tempfile::tempdir().expect("a directory");
    let profile = "metrics:\n  bind: 127.0.0.1:9100\n  rule_profile:\n    prometheus: true\n";
    let path = write_config(&dir, profile, &one_application());
    let runtime = Runtime::start(ConfigFile::read(&path).expect("valid")).expect("compiles");
    let request = foulwaf_runtime::Request {
        application: None,
        id: "1".to_owned(),
        connection: foulwaf_runtime::Connection {
            client_addr: [127, 0, 0, 1].into(),
        },
        client_port: 40_000,
        server: ([127, 0, 0, 1], 80).into(),
        method: b"GET".to_vec(),
        uri: b"/?x=bad".to_vec(),
        proto: b"HTTP/1.1".to_vec(),
        headers: Vec::new(),
        body: Vec::new(),
        body_truncated: None,
    };
    let summary = runtime
        .submit(request)
        .reply
        .recv_timeout(Duration::from_secs(10))
        .expect("answered")
        .expect("evaluated");
    assert!(summary.denial.is_some(), "rule 1 ran");
    let recorder = exporter().expect("a valid exporter").build_recorder();
    let costs = runtime.rule_costs().expect("the rule profile is on");
    let scrape = Scrape::new(
        recorder.handle(),
        Arc::default(),
        Some(Arc::new(OnceLock::from(costs))),
    );

    let text = String::from_utf8(scrape.render(Exposition::Text)).expect("UTF-8");
    let families = scraped::decode(&scrape.render(Exposition::Protobuf));
    let text_samples: Vec<&str> = text
        .lines()
        .filter(|line| line.starts_with("foulwaf_rule_evaluation"))
        .collect();
    assert_eq!(
        scraped::counter_samples(&families, "foulwaf_rule_evaluation"),
        text_samples
    );
    assert!(
        text_samples
            .contains(&"foulwaf_rule_evaluations_total{application=\"main\",rule_id=\"1\"} 1"),
        "{text}"
    );
    let seconds =
        scraped::family(&families, "foulwaf_rule_evaluation_seconds_total").expect("exposed");
    assert_eq!(seconds.kind, Some(exposition::COUNTER));
    assert!(
        seconds.metric[0]
            .counter
            .as_ref()
            .and_then(|counter| counter.value)
            .is_some_and(|value| value > 0.0),
        "{seconds:?}"
    );

    let off = Scrape::new(recorder.handle(), Arc::default(), None);
    let text = String::from_utf8(off.render(Exposition::Text)).expect("UTF-8");
    assert!(!text.contains("foulwaf_rule_evaluation"), "{text}");
    let families = scraped::decode(&off.render(Exposition::Protobuf));
    assert_eq!(
        scraped::counter_samples(&families, "foulwaf_rule_evaluation"),
        Vec::<String>::new()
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

#[test]
fn an_unspecified_bind_is_warned_of_and_a_named_one_is_not() {
    for (addr, warned) in [
        ("0.0.0.0:9000", true),
        ("[::]:9000", true),
        ("127.0.0.1:9000", false),
        ("10.1.2.3:9000", false),
        ("[::1]:9000", false),
    ] {
        let (log, _guard) = crate::testlog::capture();
        warn_if_unspecified(addr.parse().expect("an address"));
        assert_eq!(
            log.text().contains("SPOP has no authentication"),
            warned,
            "{addr}: {}",
            log.text()
        );
    }
}
