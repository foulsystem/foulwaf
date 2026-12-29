// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The pool and the reload, against a fake evaluator that a test can hold or make panic.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};

use foulwaf_engine::{BodyGuardFault, Connection, RuleProfile};

use super::*;
use crate::config::{ConfigError, LogLevel};
use crate::pool::Reply;
use crate::request::Evaluation;
use crate::testmetrics::Recorded;

const WAIT: Duration = Duration::from_secs(10);

/// A rule of phase 2, so that an application has one (D82).
const RULE: &str = r#"SecRule ARGS "@rx x" "id:1,phase:2,pass""#;

/// `applications:` with one application, `main`, holding `RULE`.
const MAIN: &str = "applications:\n  - name: main\n    directives: 'SecRule ARGS \"@rx x\" \"id:1,phase:2,pass\"'\n";

fn request(id: &str) -> Request {
    let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
    Request {
        application: None,
        id: id.to_owned(),
        connection: Connection {
            client_addr: localhost,
        },
        client_port: 40_000,
        server: ([127, 0, 0, 1], 80).into(),
        method: b"GET".to_vec(),
        uri: b"/".to_vec(),
        proto: b"HTTP/1.1".to_vec(),
        headers: Vec::new(),
        body: Vec::new(),
        body_truncated: None,
    }
}

fn config_file(extra: &str, directives: &str) -> ConfigFile {
    let directives = format!("{directives}\n{RULE}");
    let text = format!(
        "bind: 127.0.0.1:9000\n{extra}default_application: main\napplications:\n  - name: main\n    directives: {directives:?}\n"
    );
    ConfigFile::from_bytes(
        PathBuf::from("/nonexistent/foulwaf.yaml"),
        text.into_bytes(),
    )
    .expect("the test config is valid")
}

/// An evaluator that tells `started` which request it runs, then waits for a token on `release` for the ids it is
/// told to hold, and panics on `boom`.
struct Fake {
    started: Sender<String>,
    release: Mutex<Receiver<()>>,
}

impl Fake {
    fn evaluator() -> (Arc<Evaluator>, Receiver<String>, Sender<()>) {
        let (started, started_rx) = mpsc::channel();
        let (release_tx, release) = mpsc::channel();
        let fake = Self {
            started,
            release: Mutex::new(release),
        };
        let evaluator: Arc<Evaluator> = Arc::new(
            move |_: &Program,
                  request: &Request,
                  _: Option<Instant>,
                  _: Option<&mut RuleProfile>| {
                assert_ne!(request.id, "boom", "a panic the test asked for");
                fake.started
                    .send(request.id.clone())
                    .expect("the test listens");
                if request.id.starts_with("hold") {
                    fake.release
                        .lock()
                        .expect("not poisoned")
                        .recv_timeout(WAIT)
                        .expect("the test releases");
                }
                Ok(Evaluation::default())
            },
        );
        (evaluator, started_rx, release_tx)
    }
}

fn start(file: ConfigFile, evaluator: &Arc<Evaluator>) -> Runtime {
    Runtime::start_with(file, None, evaluator).expect("the runtime starts")
}

#[test]
fn a_full_queue_answers_at_once() {
    let (evaluator, started, release) = Fake::evaluator();
    let runtime = start(config_file("workers: 1\nqueue_size: 1\n", ""), &evaluator);

    let running = runtime.submit(request("hold-1")).reply;
    assert_eq!(started.recv_timeout(WAIT).unwrap(), "hold-1");
    let queued = runtime.submit(request("hold-2")).reply;
    let rejected = runtime.submit(request("hold-3")).reply;
    // Answered without waiting for anything: the worker is still held.
    assert!(matches!(
        rejected.recv_timeout(Duration::from_millis(500)),
        Ok(Err(Failure::QueueFull))
    ));
    assert_eq!(runtime.stats().queue_rejected, 1);

    release.send(()).unwrap();
    release.send(()).unwrap();
    assert!(running.recv_timeout(WAIT).unwrap().is_ok());
    assert!(queued.recv_timeout(WAIT).unwrap().is_ok());
}

/// A request whose headers are `bytes` long, less its URI and their name.
fn sized(id: &str, bytes: usize) -> Request {
    let mut request = request(id);
    let name = b"cookie".to_vec();
    let value = vec![b'a'; bytes - request.uri.len() - name.len()];
    request.headers.push((name, value));
    request
}

/// D266: behind a worker that is busy, a small request goes before the large ones that came first.
#[test]
fn a_small_request_does_not_wait_for_the_large_ones_queued_before_it() {
    let (evaluator, started, release) = Fake::evaluator();
    let runtime = start(config_file("workers: 1\n", ""), &evaluator);
    let mut replies = vec![runtime.submit(sized("hold", 40_000)).reply];
    assert_eq!(started.recv_timeout(WAIT).unwrap(), "hold");
    for index in 0..10 {
        let large = sized(&format!("large-{index}"), 40_000);
        replies.push(runtime.submit(large).reply);
    }
    replies.push(runtime.submit(request("small")).reply);
    release.send(()).unwrap();
    for reply in replies {
        assert!(reply.recv_timeout(WAIT).unwrap().is_ok());
    }
    let order: Vec<_> = started.try_iter().collect();
    let large = (0..10).map(|index| format!("large-{index}"));
    let expected: Vec<_> = std::iter::once("small".to_owned()).chain(large).collect();
    assert_eq!(order, expected);
}

/// D266: a lane that is full refuses the requests of its size, counted under its name, and no other.
#[test]
fn a_full_lane_refuses_the_requests_of_its_size_only() {
    let (evaluator, started, release) = Fake::evaluator();
    let runtime = start(config_file("workers: 1\nqueue_size: 1\n", ""), &evaluator);
    let mut replies = vec![runtime.submit(request("hold")).reply];
    assert_eq!(started.recv_timeout(WAIT).unwrap(), "hold");
    let recorded = Recorded::default();
    metrics::with_local_recorder(&recorded, || {
        for (bytes, lane) in [
            (2_048, "2k"),
            (8_192, "8k"),
            (32_768, "32k"),
            (32_769, "larger"),
        ] {
            replies.push(runtime.submit(sized("queued", bytes)).reply);
            let refused = runtime.submit(sized("refused", bytes)).reply;
            assert!(matches!(refused.try_recv(), Ok(Err(Failure::QueueFull))));
            let series = format!("foulwaf_queue_errors_total{{lane={lane},kind=queue_full}}");
            assert_eq!(recorded.get(&series), Some(1.0), "{series}");
        }
    });
    release.send(()).unwrap();
    for reply in replies {
        assert!(reply.recv_timeout(WAIT).unwrap().is_ok());
    }
    metrics::with_local_recorder(&recorded, || runtime.gauges().publish());
    assert_eq!(recorded.get("foulwaf_queue_depth{}"), Some(0.0));
}

/// D37: a panic outside the guard of the evaluation, here in the waker of the integration, does not end the only worker.
#[test]
fn a_waker_that_panics_leaves_the_worker_serving() {
    struct Panics;
    impl std::task::Wake for Panics {
        fn wake(self: Arc<Self>) {
            panic!("a panic the test asked for");
        }
    }
    let (evaluator, started, release) = Fake::evaluator();
    let runtime = start(config_file("workers: 1\n", ""), &evaluator);
    let mut awaited = std::pin::pin!(runtime.submit(request("hold")).reply.into_future());
    assert_eq!(started.recv_timeout(WAIT).unwrap(), "hold");
    let waker = Arc::new(Panics).into();
    let mut context = std::task::Context::from_waker(&waker);
    assert!(awaited.as_mut().poll(&mut context).is_pending());
    release.send(()).unwrap();
    let after = runtime.submit(request("after")).reply;
    assert!(after.recv_timeout(WAIT).unwrap().is_ok());
}

#[test]
fn a_job_that_waited_too_long_is_dropped() {
    let (evaluator, started, release) = Fake::evaluator();
    let runtime = start(
        config_file("workers: 1\nqueue_timeout: 50ms\n", ""),
        &evaluator,
    );

    let running = runtime.submit(request("hold-1")).reply;
    assert_eq!(started.recv_timeout(WAIT).unwrap(), "hold-1");
    let stale = runtime.submit(request("late")).reply;
    std::thread::sleep(Duration::from_millis(150));
    release.send(()).unwrap();

    assert!(running.recv_timeout(WAIT).unwrap().is_ok());
    assert!(matches!(
        stale.recv_timeout(WAIT).unwrap(),
        Err(Failure::Expired)
    ));
    assert_eq!(runtime.stats().expired, 1);
    // The stale job never reached the evaluator.
    assert!(started.try_recv().is_err());
}

#[test]
fn a_panic_answers_one_request_and_the_thread_survives() {
    let (evaluator, started, _release) = Fake::evaluator();
    let runtime = start(config_file("workers: 1\n", ""), &evaluator);

    let boom = runtime.submit(request("boom")).reply;
    assert!(matches!(
        boom.recv_timeout(WAIT).unwrap(),
        Err(Failure::Panicked)
    ));
    // The only worker is still there.
    let after = runtime.submit(request("after")).reply;
    assert!(after.recv_timeout(WAIT).unwrap().is_ok());
    assert_eq!(started.recv_timeout(WAIT).unwrap(), "after");
    assert_eq!(runtime.stats().panics, 1);
}

#[test]
fn an_unknown_application_without_default_fails_and_the_runtime_answers_on() {
    let (evaluator, _started, _release) = Fake::evaluator();
    let file = ConfigFile::from_bytes(
        PathBuf::from("/nonexistent/foulwaf.yaml"),
        bare_config(RULE).into_bytes(),
    )
    .unwrap();
    let runtime = start(file, &evaluator);

    let mut named = request("x");
    named.application = Some("main".to_owned());
    assert!(
        runtime
            .submit(named)
            .reply
            .recv_timeout(WAIT)
            .unwrap()
            .is_ok()
    );

    let mut unknown = request("y");
    unknown.application = Some("other".to_owned());
    assert!(matches!(
        runtime.submit(unknown).reply.recv_timeout(WAIT).unwrap(),
        Err(Failure::UnknownApplication(name)) if name == "other"
    ));
    assert_eq!(runtime.stats().unknown_application, 1);

    // The error answers that request only.
    let mut after = request("z");
    after.application = Some("main".to_owned());
    assert!(
        runtime
            .submit(after)
            .reply
            .recv_timeout(WAIT)
            .unwrap()
            .is_ok()
    );
}

#[test]
fn a_request_for_an_unknown_or_no_application_takes_the_default() {
    // The applications differ by their number of request ops: `a` has 1, `b` has 2.
    let two_rules = format!("{RULE}\nSecRule ARGS \"@rx y\" \"id:2,phase:2,pass\"");
    let text = format!(
        "bind: 127.0.0.1:9000\ndefault_application: b\napplications:\n  - name: a\n    directives: {RULE:?}\n  - name: b\n    directives: {two_rules:?}\n"
    );
    let file = ConfigFile::from_bytes(
        PathBuf::from("/nonexistent/foulwaf.yaml"),
        text.into_bytes(),
    )
    .unwrap();
    let (evaluator, ops) = counting();
    let runtime = start(file, &evaluator);

    let ops_for = |application: Option<&str>| {
        let mut asked = request("x");
        asked.application = application.map(str::to_owned);
        assert!(
            runtime
                .submit(asked)
                .reply
                .recv_timeout(WAIT)
                .unwrap()
                .is_ok()
        );
        ops.recv_timeout(WAIT).unwrap()
    };
    assert_eq!(ops_for(Some("a")), 1);
    assert_eq!(ops_for(Some("zzz")), 2);
    assert_eq!(ops_for(None), 2);
}

fn write_config(path: &std::path::Path, directives: &str) {
    let directives = format!("{directives}\n{RULE}");
    let text = format!(
        "bind: 127.0.0.1:9000\ndefault_application: main\napplications:\n  - name: main\n    directives: {directives:?}\n"
    );
    std::fs::write(path, text).unwrap();
}

#[test]
fn a_reload_swaps_programs_and_keeps_the_old_ones_on_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    write_config(&path, "SecRuleEngine On");
    let (evaluator, _started, _release) = Fake::evaluator();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let first = runtime.sha256();

    // Nothing changed: no swap.
    let outcome = runtime.reload().unwrap();
    assert!(!outcome.changed);
    assert_eq!(outcome.sha256, first);

    // A valid change: new hash, new programs.
    write_config(&path, "SecRuleEngine DetectionOnly");
    let outcome = runtime.reload().unwrap();
    assert!(outcome.changed);
    assert_ne!(outcome.sha256, first);
    let second = runtime.sha256();
    assert_eq!(second, outcome.sha256);

    // A change that does not compile: the error is returned, the active programs stay.
    write_config(&path, "SecNoSuchDirective On");
    let error = runtime.reload().unwrap_err();
    assert!(matches!(error, LoadError::Compile { .. }), "{error}");
    assert_eq!(runtime.sha256(), second);
    assert!(
        runtime
            .submit(request("still-served"))
            .reply
            .recv_timeout(WAIT)
            .unwrap()
            .is_ok()
    );

    // A config that does not parse is no different.
    std::fs::write(&path, "bind: [").unwrap();
    assert!(matches!(
        runtime.reload().unwrap_err(),
        LoadError::Config(_)
    ));
    assert_eq!(runtime.sha256(), second);

    let stats = runtime.stats();
    assert_eq!(
        (stats.reloaded, stats.reload_unchanged, stats.reload_failed),
        (1, 1, 2)
    );
}

/// D170: an observer sees the active config, then each config a reload makes active, and not one that fails.
#[test]
fn an_observer_sees_each_config_that_becomes_active() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    let with_level = |level: &str| {
        std::fs::write(
            &path,
            format!("bind: 127.0.0.1:9000\nlog_level: {level}\n{MAIN}"),
        )
        .unwrap();
    };
    with_level("warn");
    let (evaluator, _started, _release) = Fake::evaluator();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let (seen, levels) = mpsc::channel();
    runtime.on_config(move |config| seen.send(config.log_level).unwrap());
    assert_eq!(levels.try_recv(), Ok(LogLevel::Warn));

    with_level("debug");
    runtime.reload().unwrap();
    assert_eq!(levels.try_recv(), Ok(LogLevel::Debug));
    with_level("loud");
    runtime.reload().unwrap_err();
    assert!(levels.try_recv().is_err());
}

/// D223: a config the integration refuses fails a reload as one that does not parse does: the reason is returned and
/// counted, no observer sees the config and the active programs stay. The poller's reload is the same one.
#[test]
fn a_reload_of_a_config_the_integration_refuses_keeps_the_old_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    let with_cap = |cap: usize| {
        std::fs::write(
            &path,
            format!("bind: 127.0.0.1:9000\nmax_connections: {cap}\n{MAIN}"),
        )
        .unwrap();
    };
    with_cap(4);
    let (evaluator, _started, _release) = Fake::evaluator();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let first = runtime.sha256();
    runtime.require(|config| {
        if config.max_connections.get() > 8 {
            return Err("no room for these connections".into());
        }
        Ok(())
    });
    let (seen, caps) = mpsc::channel();
    runtime.on_config(move |config| seen.send(config.max_connections.get()).unwrap());
    assert_eq!(caps.try_recv(), Ok(4));

    with_cap(9);
    let error = runtime.reload().unwrap_err();
    assert!(matches!(error, LoadError::Refused(_)), "{error}");
    assert_eq!(error.to_string(), "no room for these connections");
    assert!(matches!(runtime.poll().unwrap_err(), LoadError::Refused(_)));
    assert_eq!(runtime.stats().reload_failed, 2);
    assert_eq!(runtime.sha256(), first);
    assert!(caps.try_recv().is_err());

    // The largest it accepts: the reload goes through.
    with_cap(8);
    assert!(runtime.reload().unwrap().changed);
    assert_eq!(caps.try_recv(), Ok(8));
}

/// D170: the runtime's debug output shows its active config and its startup settings; the observers, closures,
/// are left out.
#[test]
fn the_runtime_debug_shows_its_config_and_startup_settings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    write_config(&path, "");
    let (evaluator, _started, _release) = Fake::evaluator();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    runtime.on_config(|_| {});

    let debug = format!("{runtime:?}");
    assert!(debug.contains("State { active: "), "{debug}");
    assert!(
        debug.contains("startup: Config { bind: Tcp(127.0.0.1:9000)"),
        "{debug}"
    );
    assert!(debug.contains(", .. }"), "{debug}");
}

#[test]
fn a_reload_reports_the_settings_that_need_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    write_config(&path, "");
    let (evaluator, _started, _release) = Fake::evaluator();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);

    std::fs::write(
        &path,
        format!("bind: 127.0.0.1:9001\nworkers: 3\nmax_in_flight: 7\nmax_connections: 7\nhandshake_timeout: 3s\nidle_timeout: 3s\ntracing:\n  otlp_endpoint: http://a\n{MAIN}"),
    )
    .unwrap();
    let outcome = runtime.reload().unwrap();
    assert!(outcome.changed);
    assert!(outcome.restart_required.contains(&"bind"));
    assert!(outcome.restart_required.contains(&"workers"));
    assert!(outcome.restart_required.contains(&"max_in_flight"));
    assert!(outcome.restart_required.contains(&"max_connections"));
    assert!(outcome.restart_required.contains(&"handshake_timeout"));
    assert!(outcome.restart_required.contains(&"idle_timeout"));
    assert!(outcome.restart_required.contains(&"tracing"));

    // The old values stay, so a reload that changes nothing still says so.
    let outcome = runtime.reload().unwrap();
    assert!(!outcome.changed);
    assert!(outcome.restart_required.contains(&"bind"));
}

/// D171: `tracing` needs a restart when any of its keys changes, `sample_ratio` alone included.
#[test]
fn a_reload_that_changes_the_sample_ratio_needs_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    let with_ratio = |ratio: &str| {
        std::fs::write(
            &path,
            format!("bind: 127.0.0.1:9000\ntracing:\n  otlp_endpoint: http://a\n  sample_ratio: {ratio}\n{MAIN}"),
        )
        .unwrap();
    };
    with_ratio("0.5");
    let (evaluator, _started, _release) = Fake::evaluator();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);

    with_ratio("0.25");
    let outcome = runtime.reload().unwrap();
    assert!(outcome.changed);
    assert_eq!(outcome.restart_required, ["tracing"]);
}

#[test]
fn the_poller_reloads_when_the_content_changes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    std::fs::write(
        &path,
        format!("bind: 127.0.0.1:9000\nreload:\n  check_interval: 20ms\n{MAIN}"),
    )
    .unwrap();
    let (evaluator, _started, _release) = Fake::evaluator();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let first = runtime.sha256();

    std::fs::write(
        &path,
        format!("bind: 127.0.0.1:9000\nreload:\n  check_interval: 20ms\n{MAIN}  - name: other\n    directives: '{RULE}'\n"),
    )
    .unwrap();
    let deadline = Instant::now() + WAIT;
    while runtime.sha256() == first && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_ne!(runtime.sha256(), first);
}

/// A config with one application `main` holding exactly `directives`.
fn bare_config(directives: &str) -> String {
    format!("bind: 127.0.0.1:9000\napplications:\n  - name: main\n    directives: {directives:?}\n")
}

#[test]
fn an_application_without_request_rules_fails_to_load() {
    for directives in [
        "",
        "SecRuleEngine On\nSecRequestBodyAccess On",
        "SecAction \"id:9,phase:5,pass\"",
    ] {
        let file = ConfigFile::from_bytes(
            PathBuf::from("/nonexistent/foulwaf.yaml"),
            bare_config(directives).into_bytes(),
        )
        .unwrap();
        let error = crate::loader::load(&file).unwrap_err();
        assert!(
            matches!(&error, LoadError::NoRequestRules { application } if application == "main"),
            "{directives:?}: {error}"
        );
    }
}

#[test]
fn an_include_in_the_directives_that_matches_nothing_fails_to_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    std::fs::create_dir(dir.path().join("rules")).unwrap();
    std::fs::write(
        dir.path().join("rules/a.conf"),
        format!("Include plugins/*-before.conf\n{RULE}\n"),
    )
    .unwrap();

    // A typo in the directives fails, even beside rules of phase 1 or 2.
    std::fs::write(&path, bare_config(&format!("Include rules/*.cof\n{RULE}"))).unwrap();
    let error = crate::loader::load(&ConfigFile::read(&path).unwrap()).unwrap_err();
    assert!(
        matches!(&error, LoadError::IncludeMatchesNothing { application, pattern }
            if application == "main" && pattern == "rules/*.cof"),
        "{error}"
    );

    // An empty glob inside an included file loads nothing, as before (D66).
    std::fs::write(&path, bare_config("Include rules/*.conf")).unwrap();
    assert!(crate::loader::load(&ConfigFile::read(&path).unwrap()).is_ok());
}

#[test]
fn a_reload_to_an_application_without_request_rules_keeps_the_old_state() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    write_config(&path, "");
    let (evaluator, _started, _release) = Fake::evaluator();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let before = runtime.sha256();

    std::fs::write(&path, bare_config("Include rules/*.cof")).unwrap();
    assert!(matches!(
        runtime.reload().unwrap_err(),
        LoadError::IncludeMatchesNothing { .. }
    ));
    std::fs::write(&path, bare_config("SecRuleEngine On")).unwrap();
    assert!(matches!(
        runtime.reload().unwrap_err(),
        LoadError::NoRequestRules { .. }
    ));
    assert_eq!(runtime.sha256(), before);
}

#[test]
fn check_returns_the_warnings_of_a_config_that_loads() {
    let file = config_file(
        "log_file: /dev/null\n",
        "SecRule ARGS \"@rx y\" \"id:2,phase:3,pass\"",
    );
    let warnings = Runtime::check(&file).unwrap();
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    assert_eq!(warnings[0], Warning::IgnoredKey("log_file".to_owned()));
    assert!(
        matches!(&warnings[1], Warning::PhasesNotEvaluated { application, rules }
            if application == "main" && rules.len() == 1),
        "{warnings:?}"
    );
    assert_eq!(
        warnings[1].to_string(),
        "application \"main\": 1 rule of phase 3 or 4 never runs: the runtime inspects requests only"
    );
}

#[test]
fn the_warning_of_several_rules_that_never_run_is_in_the_plural() {
    let file = config_file(
        "",
        "SecRule ARGS \"@rx y\" \"id:2,phase:3,pass\"\nSecRule ARGS \"@rx z\" \"id:3,phase:4,pass\"",
    );
    let warnings = Runtime::check(&file).unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(
        warnings[0].to_string(),
        "application \"main\": 2 rules of phase 3 or 4 never run: the runtime inspects requests only"
    );
}

/// D224's rule.
const GUARD: &str = r#"SecRule INBOUND_DATA_ERROR "@eq 1" "id:10001,phase:2,deny,status:403""#;

#[test]
fn check_warns_of_a_body_guard_that_cannot_work() {
    let missing = Runtime::check(&config_file("", "SecRequestBodyAccess On")).unwrap();
    assert_eq!(
        missing,
        [Warning::BodyGuard {
            application: "main".to_owned(),
            fault: BodyGuardFault::Missing,
        }]
    );
    assert_eq!(
        missing[0].to_string(),
        "application \"main\": SecRequestBodyAccess is On and no rule of phase 2 reads INBOUND_DATA_ERROR: a \
         truncated body passes with what follows its cut not inspected; add the body guard (D224)"
    );

    let never = Runtime::check(&config_file("", GUARD)).unwrap();
    assert!(
        matches!(&never[..], [Warning::BodyGuard { application, fault: BodyGuardFault::NeverFires { rule_id: 10_001, line: 1, .. } }]
            if application == "main"),
        "{never:?}"
    );
    assert_eq!(
        never[0].to_string(),
        "application \"main\": config:main:1: rule 10001 reads INBOUND_DATA_ERROR, which is never set while \
         SecRequestBodyAccess is Off: the rule never matches and no body is inspected; set SecRequestBodyAccess \
         On (D224)"
    );
}

#[test]
fn check_does_not_warn_of_a_body_guard_that_works_or_of_none_without_body_access() {
    let guarded = config_file("", &format!("SecRequestBodyAccess On\n{GUARD}"));
    assert_eq!(Runtime::check(&guarded).unwrap(), []);
    assert_eq!(Runtime::check(&config_file("", "")).unwrap(), []);
}

#[test]
fn check_warns_of_the_body_guard_after_the_rules_that_never_run() {
    let file = config_file(
        "",
        &format!(
            "SecRequestBodyAccess On\n{GUARD}\nSecRuleRemoveById 10001\nSecRule ARGS \"@rx y\" \"id:2,phase:3,pass\""
        ),
    );
    let warnings = Runtime::check(&file).unwrap();
    assert!(
        matches!(&warnings[..], [Warning::PhasesNotEvaluated { rules, .. }, Warning::BodyGuard { fault: BodyGuardFault::Missing, .. }]
            if rules.len() == 1),
        "{warnings:?}"
    );
}

#[test]
fn each_application_is_warned_of_its_own_body_guard() {
    let text = format!(
        "bind: 127.0.0.1:9000\napplications:\n  - name: open\n    directives: {:?}\n  - name: guarded\n    directives: {:?}\n",
        format!("SecRequestBodyAccess On\n{RULE}"),
        format!("SecRequestBodyAccess On\n{GUARD}"),
    );
    let file = ConfigFile::from_bytes(
        PathBuf::from("/nonexistent/foulwaf.yaml"),
        text.into_bytes(),
    )
    .unwrap();
    assert_eq!(
        Runtime::check(&file).unwrap(),
        [Warning::BodyGuard {
            application: "open".to_owned(),
            fault: BodyGuardFault::Missing,
        }]
    );
}

#[test]
fn check_warns_of_a_config_without_application() {
    let file = ConfigFile::from_bytes(
        PathBuf::from("/nonexistent/foulwaf.yaml"),
        b"bind: 127.0.0.1:9000\n".to_vec(),
    )
    .unwrap();
    assert_eq!(Runtime::check(&file).unwrap(), [Warning::NoApplication]);
}

#[test]
fn check_fails_where_a_start_fails_and_touches_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let audit = dir.path().join("audit.jsonl");
    let extra = format!("audit_log: {}\n", audit.display());
    let broken = config_file(&extra, "SecRule ARGS \"@rx\" \"nonsense\"");
    assert!(matches!(
        Runtime::check(&broken),
        Err(LoadError::Compile { .. })
    ));
    let no_rules = ConfigFile::from_bytes(
        PathBuf::from("/nonexistent/foulwaf.yaml"),
        bare_config("SecRuleEngine On").into_bytes(),
    )
    .unwrap();
    assert!(matches!(
        Runtime::check(&no_rules),
        Err(LoadError::NoRequestRules { .. })
    ));
    assert!(Runtime::check(&config_file(&extra, "")).is_ok());
    assert!(!audit.exists(), "a check opens no audit log");
}

/// A second rule, so that a program with it counts one more request operation than one without.
const SECOND_RULE: &str = r#"SecRule ARGS "@rx y" "id:2,phase:2,pass""#;

/// Whether a reload error is the one a test expects.
type Expected = fn(&LoadError) -> bool;

/// A config in `dir` whose only application is the file `apps/main.yaml`, holding `directives`. The poller runs every
/// `check_interval` when one is given; a test that reloads or polls by hand gives none, or the poller's own reloads
/// would race with it.
fn write_application_file(
    dir: &std::path::Path,
    directives: &str,
    check_interval: Option<&str>,
) -> PathBuf {
    let reload = check_interval.map_or_else(String::new, |interval| {
        format!("reload:\n  check_interval: {interval}\n")
    });
    let path = dir.join("foulwaf.yaml");
    std::fs::create_dir_all(dir.join("apps")).unwrap();
    std::fs::write(
        &path,
        format!("bind: 127.0.0.1:9000\n{reload}default_application: main\napplications:\n  - file: apps/main.yaml\n"),
    )
    .unwrap();
    std::fs::write(
        dir.join("apps/main.yaml"),
        format!("name: main\ndirectives: {directives:?}\n"),
    )
    .unwrap();
    path
}

/// An evaluator that sends the request operations of the program that runs each request.
fn counting() -> (Arc<Evaluator>, Receiver<usize>) {
    let (sender, receiver) = mpsc::channel();
    let evaluator: Arc<Evaluator> = Arc::new(
        move |program: &Program, _: &Request, _: Option<Instant>, _: Option<&mut RuleProfile>| {
            sender
                .send(program.request_ops())
                .expect("the test listens");
            Ok(Evaluation::default())
        },
    );
    (evaluator, receiver)
}

/// The request operations of the program that serves a request now.
fn rules_served(runtime: &Runtime, seen: &Receiver<usize>) -> usize {
    runtime
        .submit(request("probe"))
        .reply
        .recv_timeout(WAIT)
        .unwrap()
        .unwrap();
    seen.recv_timeout(WAIT).unwrap()
}

#[test]
fn a_relative_include_in_an_application_file_is_relative_to_that_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("apps")).unwrap();
    // The same name in two directories: one rule beside the config, two beside the application file.
    std::fs::write(dir.path().join("shared.conf"), format!("{RULE}\n")).unwrap();
    std::fs::write(
        dir.path().join("apps/shared.conf"),
        format!("{RULE}\n{SECOND_RULE}\n"),
    )
    .unwrap();
    std::fs::write(
        dir.path().join("apps/api.yaml"),
        "name: api\ndirectives: Include shared.conf\n",
    )
    .unwrap();
    let path = dir.path().join("foulwaf.yaml");
    std::fs::write(
        &path,
        "bind: 127.0.0.1:9000\napplications:\n  - name: web\n    directives: Include shared.conf\n  - file: apps/api.yaml\n",
    )
    .unwrap();

    let loaded = crate::loader::load(&ConfigFile::read(&path).unwrap()).unwrap();
    let rules: Vec<_> = loaded
        .applications
        .iter()
        .map(|app| (&*app.name, app.program.request_ops()))
        .collect();
    assert_eq!(rules, [("web", 1), ("api", 2)]);
}

#[test]
fn an_include_in_an_application_file_that_matches_nothing_fails_to_load() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_application_file(dir.path(), &format!("Include rules/*.cof\n{RULE}"), None);
    let error = crate::loader::load(&ConfigFile::read(&path).unwrap()).unwrap_err();
    assert!(
        matches!(&error, LoadError::IncludeMatchesNothing { application, pattern }
            if application == "main" && pattern == "rules/*.cof"),
        "{error}"
    );
}

#[test]
fn a_reload_re_reads_a_changed_application_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_application_file(dir.path(), RULE, None);
    let (evaluator, seen) = counting();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let first = runtime.sha256();
    assert_eq!(rules_served(&runtime, &seen), 1);

    // Only the application file changes: the config file is the same bytes.
    write_application_file(dir.path(), &format!("{RULE}\n{SECOND_RULE}"), None);
    let outcome = runtime.reload().unwrap();
    assert!(outcome.changed);
    assert_ne!(outcome.sha256, first);
    assert_eq!(rules_served(&runtime, &seen), 2);

    assert!(!runtime.reload().unwrap().changed);
}

/// An included file that changes, and a file that a glob starts to match, are inputs of the hash like the
/// application file: `reload` sees them before it compiles anything (D31).
#[test]
fn a_reload_sees_a_changed_included_file_and_a_new_glob_match() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_application_file(
        dir.path(),
        &format!("Include extra.conf\nInclude rules/*.conf\n{RULE}"),
        None,
    );
    let rule = |id: u32, pattern: &str| {
        format!("SecRule ARGS \"@rx {pattern}\" \"id:{id},phase:2,pass\"\n")
    };
    std::fs::create_dir(dir.path().join("apps/rules")).unwrap();
    std::fs::write(dir.path().join("apps/extra.conf"), rule(2, "y")).unwrap();
    std::fs::write(dir.path().join("apps/rules/a.conf"), rule(3, "z")).unwrap();
    let (evaluator, seen) = counting();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    assert_eq!(rules_served(&runtime, &seen), 3);
    assert!(!runtime.reload().unwrap().changed);

    std::fs::write(dir.path().join("apps/extra.conf"), rule(2, "yy")).unwrap();
    assert!(runtime.reload().unwrap().changed);
    assert!(!runtime.reload().unwrap().changed);

    std::fs::write(dir.path().join("apps/rules/b.conf"), rule(4, "w")).unwrap();
    assert!(runtime.reload().unwrap().changed);
    assert_eq!(rules_served(&runtime, &seen), 4);
}

#[test]
fn the_poller_reloads_when_only_an_application_file_changes() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_application_file(dir.path(), RULE, Some("20ms"));
    let (evaluator, seen) = counting();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let first = runtime.sha256();

    std::fs::write(
        dir.path().join("apps/main.yaml"),
        format!(
            "name: main\ndirectives: {:?}\n",
            format!("{RULE}\n{SECOND_RULE}")
        ),
    )
    .unwrap();
    let deadline = Instant::now() + WAIT;
    while runtime.sha256() == first && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_ne!(runtime.sha256(), first);
    assert_eq!(rules_served(&runtime, &seen), 2);
}

#[test]
fn a_reload_with_a_broken_application_file_keeps_the_old_rules() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_application_file(dir.path(), RULE, None);
    let application = dir.path().join("apps/main.yaml");
    let (evaluator, seen) = counting();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let before = runtime.sha256();

    // Each way a file breaks, and the error it gives.
    let cases: [(&str, Expected); 3] = [
        (
            "name: [\n",
            |error| matches!(error, LoadError::Config(ConfigError::Parse { path, .. }) if path.ends_with("apps/main.yaml")),
        ),
        ("name: main\nbogus: 1\n", |error| {
            matches!(error, LoadError::Config(ConfigError::Parse { path, .. }) if path.ends_with("apps/main.yaml"))
                && error.to_string().contains("bogus")
        }),
        // The engine's `{file}:{line}` names the directives, and not a line of the YAML file (D107).
        ("name: main\ndirectives: SecNoSuchDirective\n", |error| {
            matches!(error, LoadError::Compile { .. })
                && error.to_string().contains("apps/main.yaml#directives:1")
        }),
    ];
    for (broken, expected) in cases {
        std::fs::write(&application, broken).unwrap();
        let error = runtime.reload().unwrap_err();
        assert!(expected(&error), "{broken:?}: {error}");
        assert_eq!(runtime.sha256(), before);
        assert_eq!(rules_served(&runtime, &seen), 1);
    }
    std::fs::remove_file(&application).unwrap();
    let error = runtime.reload().unwrap_err();
    assert!(
        matches!(&error, LoadError::Config(ConfigError::ReadApplication { path, .. }) if path.ends_with("apps/main.yaml")),
        "{error}"
    );
    assert_eq!(runtime.sha256(), before);
    assert_eq!(rules_served(&runtime, &seen), 1);
    assert_eq!(runtime.stats().reload_failed, 4);
}

#[test]
fn the_poller_keeps_the_old_rules_while_an_application_file_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_application_file(dir.path(), RULE, Some("20ms"));
    let application = dir.path().join("apps/main.yaml");
    let (evaluator, seen) = counting();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let before = runtime.sha256();

    std::fs::remove_file(&application).unwrap();
    let deadline = Instant::now() + WAIT;
    while runtime.stats().reload_failed == 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(runtime.stats().reload_failed >= 1);
    assert_eq!(runtime.sha256(), before);
    assert_eq!(rules_served(&runtime, &seen), 1);

    // The file comes back, changed: the poller loads it.
    write_application_file(dir.path(), &format!("{RULE}\n{SECOND_RULE}"), Some("20ms"));
    let deadline = Instant::now() + WAIT;
    while runtime.sha256() == before && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_ne!(runtime.sha256(), before);
    assert_eq!(rules_served(&runtime, &seen), 2);
}

/// Replaces the file `path` with a link to `/dev/null`, a file that is not a regular one. A FIFO would do for the
/// poller too, but a test that meant to catch a block would then hang on the failure it looks for.
fn replace_with_a_device(path: &std::path::Path) {
    std::fs::remove_file(path).unwrap();
    std::os::unix::fs::symlink("/dev/null", path).unwrap();
}

#[test]
fn a_poll_refuses_an_application_file_replaced_by_a_non_regular_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_application_file(dir.path(), RULE, None);
    let (evaluator, seen) = counting();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let before = runtime.sha256();

    replace_with_a_device(&dir.path().join("apps/main.yaml"));
    let error = runtime.poll().unwrap_err();
    assert!(
        matches!(
            &error,
            LoadError::Config(ConfigError::ReadApplication { .. })
        ),
        "{error}"
    );
    assert!(error.to_string().contains("not a regular file"), "{error}");
    assert_eq!(runtime.sha256(), before);
    assert_eq!(rules_served(&runtime, &seen), 1);
}

#[test]
fn a_poll_refuses_a_config_file_replaced_by_a_non_regular_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_application_file(dir.path(), RULE, None);
    let (evaluator, seen) = counting();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let before = runtime.sha256();

    replace_with_a_device(&path);
    let error = runtime.poll().unwrap_err();
    assert!(
        matches!(&error, LoadError::Config(ConfigError::Read { .. })),
        "{error}"
    );
    assert!(error.to_string().contains("not a regular file"), "{error}");
    assert_eq!(runtime.sha256(), before);
    assert_eq!(rules_served(&runtime, &seen), 1);
}

#[test]
fn a_poll_refuses_an_included_file_replaced_by_a_non_regular_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_application_file(dir.path(), "Include extra.conf", None);
    let included = dir.path().join("apps/extra.conf");
    std::fs::write(&included, format!("{RULE}\n")).unwrap();
    let (evaluator, seen) = counting();
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let before = runtime.sha256();

    replace_with_a_device(&included);
    let error = runtime.poll().unwrap_err();
    assert!(matches!(&error, LoadError::Compile { .. }), "{error}");
    assert_eq!(runtime.sha256(), before);
    assert_eq!(rules_served(&runtime, &seen), 1);
}

#[test]
fn an_application_file_may_be_absolute_or_outside_the_config_directory() {
    let dir = tempfile::tempdir().unwrap();
    for (sub, rules) in [
        ("one", RULE.to_owned()),
        ("two", format!("{RULE}\n{SECOND_RULE}")),
    ] {
        std::fs::create_dir(dir.path().join(sub)).unwrap();
        std::fs::write(
            dir.path().join(sub).join("shared.conf"),
            format!("{rules}\n"),
        )
        .unwrap();
        std::fs::write(
            dir.path().join(sub).join("app.yaml"),
            format!("name: {sub}\ndirectives: Include shared.conf\n"),
        )
        .unwrap();
    }
    std::fs::create_dir(dir.path().join("conf")).unwrap();
    let path = dir.path().join("conf/foulwaf.yaml");
    std::fs::write(
        &path,
        format!(
            "bind: 127.0.0.1:9000\napplications:\n  - file: {}\n  - file: ../two/app.yaml\n",
            dir.path().join("one/app.yaml").display()
        ),
    )
    .unwrap();

    let loaded = crate::loader::load(&ConfigFile::read(&path).unwrap()).unwrap();
    let rules: Vec<_> = loaded
        .applications
        .iter()
        .map(|app| (&*app.name, app.program.request_ops()))
        .collect();
    assert_eq!(rules, [("one", 1), ("two", 2)]);
}

#[test]
fn check_compiles_the_application_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_application_file(dir.path(), RULE, None);
    assert!(Runtime::check(&ConfigFile::read(&path).unwrap()).is_ok());

    write_application_file(dir.path(), "SecNoSuchDirective", None);
    let error = Runtime::check(&ConfigFile::read(&path).unwrap()).unwrap_err();
    assert!(
        matches!(&error, LoadError::Compile { .. })
            && error.to_string().contains("apps/main.yaml#directives:1"),
        "{error}"
    );
}

/// The config of `the_rule_profile_*`: `main` with a rule of phase 1 and one of phase 2, and the rule profile
/// `on` or not (D190).
fn write_profiled_config(path: &std::path::Path, on: bool, directives: &str) {
    let profile = if on {
        "metrics:\n  bind: 127.0.0.1:9100\n  rule_profile:\n    endpoint: true\n    prometheus: true\n"
    } else {
        ""
    };
    let directives = format!(
        "{directives}\nSecRule REQUEST_METHOD \"@streq GET\" \"id:2,phase:1,pass,nolog\"\n{RULE}"
    );
    let text = format!(
        "bind: 127.0.0.1:9000\nworkers: 2\n{profile}default_application: main\napplications:\n  - name: main\n    directives: {directives:?}\n"
    );
    std::fs::write(path, text).unwrap();
}

/// The rules of `application` that ran, by id, with their evaluations.
fn evaluations(costs: &RuleCosts, application: &str) -> Vec<(u32, u64)> {
    let mut evaluations: Vec<(u32, u64)> = costs
        .top(application, usize::MAX)
        .expect("a known application")
        .iter()
        .map(|cost| (cost.rule_id, cost.evaluations))
        .collect();
    evaluations.sort_unstable();
    evaluations
}

/// Every rule of every application, those never evaluated included, by id with its evaluations, in the order of
/// [`RuleCosts::all`].
fn every(costs: &RuleCosts) -> Vec<(String, Vec<(u32, u64)>)> {
    costs
        .all()
        .into_iter()
        .map(|(application, costs)| {
            let costs = costs
                .iter()
                .map(|cost| (cost.rule_id, cost.evaluations))
                .collect();
            (application.to_string(), costs)
        })
        .collect()
}

#[test]
fn the_rule_profile_counts_each_rule_over_the_threads_and_starts_again_on_reload() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    write_profiled_config(&path, true, "");
    let evaluator: Arc<Evaluator> = Arc::new(request::evaluate);
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    let costs = runtime.rule_costs().expect("the rule profile is on");
    let serve = |count: usize| {
        let replies: Vec<Reply> = (0..count)
            .map(|index| runtime.submit(request(&index.to_string())).reply)
            .collect();
        for reply in replies {
            assert!(reply.recv_timeout(WAIT).unwrap().is_ok());
        }
    };

    serve(5);
    assert_eq!(evaluations(&costs, "main"), [(1, 5), (2, 5)]);
    assert_eq!(costs.top("main", 1).map(|top| top.len()), Some(1));
    assert_eq!(costs.top("main", 0), Some(Vec::new()));
    assert_eq!(costs.top("other", 10), None);
    let json = costs.top_json("main", 10).expect("a known application");
    let document: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(document["application"], "main");
    assert_eq!(document["sha256"], runtime.sha256().to_string());
    let rules = document["rules"].as_array().expect("a list of rules");
    for rule in rules {
        let (seconds, mean_micros) = (rule["seconds"].as_f64(), rule["mean_micros"].as_f64());
        let (Some(seconds), Some(mean_micros)) = (seconds, mean_micros) else {
            panic!("{rule}");
        };
        assert!(seconds > 0.0, "{rule}");
        assert!(
            (mean_micros * 5.0 - seconds * 1e6).abs() <= seconds * 1e-3,
            "{rule}"
        );
    }
    let mut rules: Vec<_> = rules
        .iter()
        .map(|rule| {
            (
                rule["rule_id"].as_u64(),
                rule["phase"].as_u64(),
                rule["evaluations"].as_u64(),
            )
        })
        .collect();
    rules.sort_unstable();
    assert_eq!(
        rules,
        [(Some(1), Some(2), Some(5)), (Some(2), Some(1), Some(5))]
    );
    assert_eq!(costs.top_json("other", 10), None);
    assert_eq!(every(&costs), [("main".to_owned(), vec![(2, 5), (1, 5)])]);

    // An unchanged reload keeps the counts; a new program starts them again.
    assert!(!runtime.reload().unwrap().changed);
    assert_eq!(evaluations(&costs, "main"), [(1, 5), (2, 5)]);
    write_profiled_config(&path, true, "SecRuleEngine DetectionOnly");
    assert!(runtime.reload().unwrap().changed);
    assert_eq!(evaluations(&costs, "main"), []);
    assert_eq!(every(&costs), [("main".to_owned(), vec![(2, 0), (1, 0)])]);
    serve(1);
    assert_eq!(evaluations(&costs, "main"), [(1, 1), (2, 1)]);

    // Turning the rule profile off needs a restart.
    write_profiled_config(&path, false, "SecRuleEngine DetectionOnly");
    assert!(
        runtime
            .reload()
            .unwrap()
            .restart_required
            .contains(&"metrics.rule_profile")
    );
}

#[test]
fn without_the_rule_profile_there_are_no_rule_costs() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    write_profiled_config(&path, false, "");
    let evaluator: Arc<Evaluator> = Arc::new(request::evaluate);
    let runtime = start(ConfigFile::read(&path).unwrap(), &evaluator);
    assert!(runtime.rule_costs().is_none());
}
