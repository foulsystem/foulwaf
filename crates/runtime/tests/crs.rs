//! The runtime over the real CRS: concurrent evaluation, the audit lines, and a reload that changes a verdict.

mod common;

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use common::{config_text, crs_directives, request, write_config};
use foulwaf_runtime::{ConfigFile, Failure, Runtime, Summary};

/// A `Write` that appends to a buffer the test can read after the runtime is dropped.
#[derive(Clone, Debug, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Sink {
    fn text(&self) -> String {
        let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const WAIT: Duration = Duration::from_secs(60);

/// `1' OR '1'='1`, which CRS scores 5 at once through libinjection (942100).
const SQLI: &str = "/search?q=1%27%20OR%20%271%27%3D%271";
const XSS: &str = "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E";
const BENIGN: &str = "/index.html?page=2";

fn start(top_level: &str, extra: &str, sink: Option<Sink>) -> Runtime {
    let text = config_text(top_level, &crs_directives(extra));
    let file = ConfigFile::from_bytes("/nonexistent/foulwaf.yaml".into(), text.into_bytes())
        .expect("the config is valid");
    match sink {
        Some(sink) => Runtime::start_with_audit_sink(file, Box::new(sink)),
        None => Runtime::start(file),
    }
    .expect("the CRS compiles")
}

fn answer(runtime: &Runtime, id: &str, target: &str) -> Summary {
    runtime
        .submit(request(id, target))
        .recv_timeout(WAIT)
        .expect("a reply comes")
        .expect("the request is evaluated")
}

#[test]
fn crs_denies_attacks_and_passes_normal_requests() {
    let runtime = start("", "", None);
    let benign = answer(&runtime, "a", BENIGN);
    assert_eq!(benign.denial, None);
    assert_eq!(benign.anomaly_score, 0);

    for target in [SQLI, XSS] {
        let attack = answer(&runtime, "b", target);
        let denial = attack.denial.expect("an attack is denied");
        assert_eq!((denial.status, denial.rule_id), (403, 949_110), "{target}");
        assert!(attack.anomaly_score >= 5, "{target}: {attack:?}");
        assert!(!attack.rule_ids.is_empty(), "{target}");
    }
}

#[test]
fn concurrent_evaluation_gives_the_same_answers_as_a_sequential_one() {
    const THREADS: usize = 8;
    const ROUNDS: usize = 40;
    let targets = [BENIGN, SQLI, XSS];
    let runtime = start("workers: 4\nqueue_size: 4096\n", "", None);

    let expected: BTreeMap<&str, Summary> = targets
        .iter()
        .map(|target| (*target, answer(&runtime, "seq", target)))
        .collect();

    std::thread::scope(|scope| {
        for thread in 0..THREADS {
            let (runtime, expected) = (&runtime, &expected);
            scope.spawn(move || {
                for round in 0..ROUNDS {
                    let target = targets[(thread + round) % targets.len()];
                    let got = answer(runtime, &format!("{thread}-{round}"), target);
                    assert_eq!(&got, &expected[target], "{target}");
                }
            });
        }
    });
    let stats = runtime.stats();
    assert_eq!(stats.requests, (targets.len() + THREADS * ROUNDS) as u64);
    assert_eq!(
        stats.panics + stats.queue_rejected + stats.expired + stats.engine_errors,
        0
    );
}

#[test]
fn the_audit_log_holds_one_wellformed_line_per_attack() {
    const ATTACKS: usize = 5;
    let sink = Sink::default();
    let runtime = start("", "", Some(sink.clone()));
    let sha256 = runtime.sha256().to_string();
    for index in 0..ATTACKS {
        let denied = answer(&runtime, &format!("attack-{index}"), SQLI);
        assert!(denied.denial.is_some());
        answer(&runtime, &format!("clean-{index}"), BENIGN);
    }
    // Dropping the runtime drains and flushes the audit channel.
    drop(runtime);

    let text = sink.text();
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("every line is one JSON object"))
        .collect();
    assert_eq!(lines.len(), ATTACKS, "{text}");
    for line in &lines {
        assert_eq!(line["application"], "main");
        assert_eq!(line["sha256"], sha256.as_str());
        assert_eq!(line["action"], "deny");
        assert_eq!(line["status"], 403);
        assert_eq!(line["interrupted_by"], 949_110);
        assert!(
            line["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("attack-"))
        );
        assert_eq!(line["client"], "127.0.0.1");
        assert_eq!(line["method"], "GET");
        assert_eq!(line["uri"], SQLI);
        assert!(
            line["blocking_score"]
                .as_u64()
                .is_some_and(|score| score >= 5)
        );
        assert!(line["ts"].as_str().is_some_and(|ts| ts.ends_with('Z')));
        assert!(line["queue_us"].is_u64() && line["eval_us"].is_u64());
        let rules = line["rules"].as_array().expect("rules is a list");
        assert!(rules.iter().any(|rule| rule["id"] == 942_100), "{line}");
        assert!(
            rules
                .iter()
                .all(|rule| rule["id"].is_u64() && rule["tags"].is_array())
        );
    }
}

#[test]
fn a_reload_changes_the_verdict_and_the_hash_in_the_audit_line() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("foulwaf.yaml");
    let sink = Sink::default();
    write_config(&path, "", &crs_directives(""));
    let runtime = Runtime::start_with_audit_sink(
        ConfigFile::read(&path).expect("the config is valid"),
        Box::new(sink.clone()),
    )
    .expect("the CRS compiles");
    let before = runtime.sha256();

    let target = "/teapot";
    assert_eq!(answer(&runtime, "one", target).denial, None);

    let rule = "SecRule REQUEST_URI \"@beginsWith /teapot\" \"id:1000,phase:1,deny,status:418,msg:'teapot',log\"";
    write_config(&path, "", &crs_directives(rule));
    let outcome = runtime.reload().expect("the new config compiles");
    assert!(outcome.changed);
    assert_ne!(outcome.sha256, before);

    let denial = answer(&runtime, "two", target)
        .denial
        .expect("the new rule denies");
    assert_eq!((denial.status, denial.rule_id), (418, 1000));

    // A broken edit keeps serving the last good rules.
    write_config(
        &path,
        "",
        &crs_directives("SecRule NOPE \"@rx x\" \"id:1\""),
    );
    assert!(runtime.reload().is_err());
    assert_eq!(runtime.sha256(), outcome.sha256);
    assert!(answer(&runtime, "three", target).denial.is_some());
    drop(runtime);

    let text = sink.text();
    let lines: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
        .collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(
        lines
            .iter()
            .all(|line| line["sha256"] == outcome.sha256.to_string().as_str())
    );
}

/// An evaluation past its deadline is answered as its application's `on_timeout` says, the top-level budget applying
/// where the application sets none, and leaves an audit line that says so (D85). The body is the quadratic JSON of
/// `docs/TODECIDE.md`, which no host walks within a millisecond.
#[test]
fn an_evaluation_past_its_deadline_is_answered_by_on_timeout() {
    let directives = format!("{:?}", crs_directives(""));
    let text = format!(
        "bind: 127.0.0.1:9000\nqueue_timeout: 10m\nevaluation_timeout: 1ms\napplications:\n  \
         - name: main\n    directives: {directives}\n  \
         - name: strict\n    on_timeout: deny\n    directives: {directives}\n"
    );
    let file = ConfigFile::from_bytes("/nonexistent/foulwaf.yaml".into(), text.into_bytes())
        .expect("the config is valid");
    let sink = Sink::default();
    let runtime =
        Runtime::start_with_audit_sink(file, Box::new(sink.clone())).expect("the CRS compiles");
    let nested = |application: &str| {
        let mut request = request(application, "/api");
        request.application = Some(application.to_owned());
        request.method = b"POST".to_vec();
        request
            .headers
            .push((b"Content-Type".to_vec(), b"application/json".to_vec()));
        request.body = vec![b'['; 1024 * 1024];
        runtime
            .submit(request)
            .recv_timeout(WAIT)
            .expect("a reply comes")
    };
    assert!(matches!(nested("main"), Err(Failure::Timeout)));
    let denial = nested("strict").expect("an answer").denial.expect("a deny");
    assert_eq!((denial.status, denial.rule_id), (403, 0));
    let stats = runtime.stats();
    assert_eq!((stats.timeouts, stats.timeout_errors), (2, 1));
    drop(runtime);

    let lines: BTreeMap<String, serde_json::Value> = sink
        .text()
        .lines()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).expect("one JSON object per line")
        })
        .map(|line| {
            (
                line["application"].as_str().unwrap_or_default().to_owned(),
                line,
            )
        })
        .collect();
    assert_eq!(lines.len(), 2);
    for (application, action) in [("main", "error"), ("strict", "deny")] {
        assert_eq!(lines[application]["timeout"], true, "{application}");
        assert_eq!(lines[application]["action"], action, "{application}");
    }
}
