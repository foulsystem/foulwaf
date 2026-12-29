// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a request that a list answers gets, what it leaves behind, and what a reload does to both (D240, D242).

use std::cell::Cell;
use std::path::Path;

use metrics::{
    Counter, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit,
    with_local_recorder,
};

use super::routes::{WAIT, application, get, start, started, write};
use super::*;
use crate::request::Denial;

/// A request of `client` to `application`.
fn from(client: &str, application: &str) -> Request {
    let mut request = get(Some(application), "/?password=s3cret");
    request.connection.client_addr = client.parse().expect("a test address");
    request
}

/// The status of a denial; none for a pass.
fn status(answer: &Result<crate::Summary, Failure>) -> Option<u16> {
    let summary = answer.as_ref().expect("the request is answered");
    summary.denial.map(|denial| denial.status)
}

/// The files of the lists, in `dir`: `office` holds 192.0.2.0/24 and `guests` 192.0.2.7.
fn write_lists(dir: &Path) {
    write(&dir.join("office"), "192.0.2.0/24\n");
    write(&dir.join("guests"), "192.0.2.7\n");
}

const LISTS: &str = "lists:
  - {name: office, sources: [{file: office}]}
  - {name: guests, sources: [{file: guests}]}
";

/// The config file of `text`, in `dir`, with the lists.
fn config(dir: &Path, text: &str) -> ConfigFile {
    write_lists(dir);
    let path = dir.join("foulwaf.yaml");
    write(&path, &format!("bind: 127.0.0.1:9000\n{LISTS}{text}"));
    ConfigFile::read(&path).expect("the test config is valid")
}

#[test]
fn allow_and_deny_answer_at_once_and_no_evaluation_runs() {
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "allow: {{lists: [guests]}}\ndeny: {{lists: [office]}}\napplications:\n{}",
        application("a", 1)
    );
    let (runtime, rules) = start(config(dir.path(), &text));

    let answer = runtime
        .submit(from("192.0.2.1", "a"))
        .reply
        .try_recv()
        .unwrap();
    let denied = answer.unwrap();
    assert_eq!(
        denied.denial,
        Some(Denial {
            status: 403,
            rule_id: 0
        })
    );
    assert_eq!((denied.rule_ids, denied.anomaly_score), (Vec::new(), 0));
    let answer = runtime
        .submit(from("192.0.2.7", "a"))
        .reply
        .try_recv()
        .unwrap();
    assert_eq!(answer.unwrap(), crate::Summary::default());
    assert!(rules.try_recv().is_err(), "no program ran");

    // Another client reaches the program.
    let answer = runtime
        .submit(from("192.0.3.1", "a"))
        .reply
        .recv_timeout(WAIT);
    assert_eq!(status(&answer.unwrap()), None);
    assert_eq!(rules.try_recv(), Ok(1));
    assert_eq!(runtime.stats().requests, 3);
}

#[test]
fn a_log_only_deny_leaves_the_answer_to_the_program() {
    let dir = tempfile::tempdir().unwrap();
    let deny = r#"SecRule ARGS:x "@streq bad" "id:1,phase:2,deny,status:400""#;
    let text = format!(
        "deny: {{lists: [office], log_only: true}}\napplications:\n  - name: a\n    directives: {deny:?}\n"
    );
    let runtime = Runtime::start(config(dir.path(), &text)).unwrap();
    let submit = |uri: &[u8]| {
        let mut request = from("192.0.2.1", "a");
        request.uri = uri.to_vec();
        runtime.submit(request).reply.recv_timeout(WAIT).unwrap()
    };
    assert_eq!(status(&submit(b"/")), None);
    assert_eq!(status(&submit(b"/?x=bad")), Some(400));
}

/// D240: `log_only` alone says whether `deny` denies.
#[test]
fn detection_only_does_not_soften_a_deny() {
    let dir = tempfile::tempdir().unwrap();
    for mode in ["DetectionOnly", "Off", "On"] {
        let directives =
            format!("SecRuleEngine {mode}\nSecRule ARGS:x \"@streq bad\" \"id:1,phase:2,deny\"");
        let text = format!(
            "deny: {{lists: [office]}}\napplications:\n  - name: a\n    directives: {directives:?}\n"
        );
        let runtime = Runtime::start(config(dir.path(), &text)).unwrap();
        let answer = runtime
            .submit(from("192.0.2.1", "a"))
            .reply
            .recv_timeout(WAIT);
        assert_eq!(status(&answer.unwrap()), Some(403), "{mode}");
    }
}

/// D240: the blocks are the chosen application's, however it was chosen.
#[test]
fn the_blocks_are_those_of_the_application_the_request_reaches() {
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "default_application: b\ndeny: {{lists: [office]}}\napplications:\n{}    deny: {{}}\n{}routes:\n  - {{name: open, application: a, match: {{path: {{exact: /open}}}}}}\n",
        application("a", 1),
        application("b", 2)
    );
    let (runtime, rules) = start(config(dir.path(), &text));
    let submit = |application: Option<&str>, path: &str| {
        let mut request = from("192.0.2.1", "a");
        request.application = application.map(str::to_owned);
        request.uri = path.as_bytes().to_vec();
        status(&runtime.submit(request).reply.recv_timeout(WAIT).unwrap())
    };
    assert_eq!(submit(Some("a"), "/"), None);
    assert_eq!(submit(Some("b"), "/open"), None);
    assert_eq!(rules.try_iter().collect::<Vec<_>>(), [1, 1]);
    assert_eq!(submit(Some("b"), "/"), Some(403));
    assert_eq!(submit(None, "/"), Some(403));
    assert!(rules.try_recv().is_err());
}

/// One swap brings the lists, the routes and the applications of one config; a refused reload keeps them all.
#[test]
fn a_reload_swaps_the_lists_the_routes_and_the_applications_together() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("foulwaf.yaml");
    let first = format!(
        "default_application: a\napplications:\n{}    deny: {{lists: [office]}}\n",
        application("a", 1)
    );
    let (runtime, rules) = start(config(dir.path(), &first));
    let submit = |client: &str| {
        let answer = runtime.submit(from(client, "a")).reply.recv_timeout(WAIT);
        (status(&answer.unwrap()), rules.try_recv().ok())
    };
    assert_eq!(submit("192.0.2.1"), (Some(403), None));
    assert_eq!(submit("192.0.2.7"), (Some(403), None));
    assert_eq!(submit("198.51.100.1"), (None, Some(1)));

    // The list that was second is first, `a` allows it, and a route sends the clients of a new list to a new
    // application.
    write(&dir.path().join("partners"), "198.51.100.1\n");
    let second = format!(
        "bind: 127.0.0.1:9000\nlists:\n  - {{name: guests, sources: [{{file: guests}}]}}\n  - {{name: partners, sources: [{{file: partners}}]}}\napplications:\n{}    allow: {{lists: [guests]}}\n{}routes:\n  - {{name: partners, application: b, match: {{client_list: partners}}}}\n",
        application("a", 1),
        application("b", 2)
    );
    write(&path, &second);
    assert!(runtime.reload().unwrap().changed);
    let now = [
        ("192.0.2.1", (None, Some(1))),
        ("192.0.2.7", (None, None)),
        ("198.51.100.1", (None, Some(2))),
    ];
    for (client, expected) in now {
        assert_eq!(submit(client), expected, "{client}");
    }

    let before = runtime.sha256();
    for broken in [
        // The lists change, and a name they no longer have stays in a block or a route.
        second.replace("{name: guests,", "{name: renamed,"),
        second.replace("{name: partners, sources", "{name: renamed, sources"),
        second.replace("{file: partners}", "{file: absent}"),
        second.replace("allow: {lists", "allow: {log_only: true, lists"),
        second.replace("id:1,", "id:nope,"),
    ] {
        assert_ne!(broken, second);
        write(&path, &broken);
        runtime.reload().unwrap_err();
        assert_eq!(runtime.sha256(), before);
        for (client, expected) in now {
            assert_eq!(submit(client), expected, "{client}");
        }
    }
}

/// The audit lines of a request of the office and one of a guest, at the level `audit` sets, in an application whose
/// `deny` is `deny` and whose engine is `DetectionOnly`.
fn lines(audit: &str, deny: &str) -> Vec<serde_json::Value> {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("audit.jsonl");
    let directives =
        "SecRuleEngine DetectionOnly\nSecRule ARGS \"@streq bad\" \"id:1,phase:2,deny\"";
    let text = format!(
        "audit_log: {}\n{audit}allow: {{lists: [guests]}}\ndeny: {deny}\napplications:\n  - name: a\n    directives: {directives:?}\n",
        log.display()
    );
    let runtime = Runtime::start(config(dir.path(), &text)).unwrap();
    for client in ["192.0.2.1", "192.0.2.7"] {
        let answer = runtime.submit(from(client, "a")).reply.recv_timeout(WAIT);
        answer.unwrap().unwrap();
    }
    drop(runtime); // the writer ends once it has written what is queued
    std::fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn a_deny_is_logged_at_every_level_and_an_allow_under_all_and_verbose() {
    let deny = "{lists: [office]}";
    // With no level set, a request `DetectionOnly` evaluated is logged: these were not.
    for (audit, allowed) in [
        ("", false),
        ("audit: relevant\n", false),
        ("audit: all\n", true),
        ("audit: verbose\n", true),
    ] {
        let lines = lines(audit, deny);
        assert_eq!(lines.len(), 1 + usize::from(allowed), "{audit}: {lines:?}");
        let denied = &lines[0];
        assert_eq!(
            denied["access"],
            serde_json::json!({"action": "deny", "list": "office"})
        );
        assert_eq!(denied["reasons"], serde_json::json!(["access"]));
        assert_eq!(
            denied["verdict"],
            serde_json::json!({"action": "deny", "status": 403, "blocking_score": 0, "detection_score": 0, "rules": []})
        );
        assert_eq!(denied["application"], "a");
        assert_eq!(denied["request"]["client"]["address"], "192.0.2.1");
        assert_eq!(denied["request"]["uri"], "/?password=[redacted]");
        assert_eq!(
            (&denied["queue_us"], &denied["eval_us"]),
            (&0.into(), &0.into())
        );
        if let Some(line) = lines.get(1) {
            assert_eq!(
                line["access"],
                serde_json::json!({"action": "allow", "list": "guests"})
            );
            assert_eq!(line.get("reasons"), None, "its level alone writes it");
            assert_eq!(line["verdict"]["action"], "pass");
            assert_eq!(line["verdict"].get("status"), None);
        }
    }
}

#[test]
fn a_would_deny_is_logged_at_every_level_with_the_answer_of_the_program() {
    for audit in ["", "audit: relevant\n", "audit: all\n"] {
        let lines = lines(audit, "{lists: [office], log_only: true}");
        let line = &lines[0];
        assert_eq!(
            line["access"],
            serde_json::json!({"action": "would_deny", "list": "office"})
        );
        assert_eq!(line["reasons"], serde_json::json!(["access"]));
        assert_eq!(line["verdict"]["action"], "pass");
    }
}

/// A recorder that panics at the counters `breaks` picks, as a bug on the integration's thread would, and works for
/// the others.
pub(super) struct Broken {
    pub(super) breaks: fn(&Key) -> bool,
    pub(super) broke: Cell<bool>,
}

impl Recorder for Broken {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        if (self.breaks)(key) {
            self.broke.set(true);
            panic!("a broken recorder");
        }
        Counter::noop()
    }

    fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
        Gauge::noop()
    }

    fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
        Histogram::noop()
    }
}

/// D40: the request alone fails, not the integration's thread, which is this one.
#[test]
fn a_panic_while_a_list_answers_fails_that_request_alone() {
    let dir = tempfile::tempdir().unwrap();
    let text = format!(
        "deny: {{lists: [office]}}\napplications:\n{}",
        application("a", 1)
    );
    let (runtime, _rules) = start(config(dir.path(), &text));
    let broken = Broken {
        breaks: |key| {
            key.labels()
                .any(|label| label.value() == "deny" && label.key() == "outcome")
        },
        broke: Cell::new(false),
    };
    let answer = with_local_recorder(&broken, || {
        runtime
            .submit(from("192.0.2.1", "a"))
            .reply
            .try_recv()
            .unwrap()
    });
    assert!(broken.broke.get());
    assert!(matches!(answer, Err(Failure::Panicked)), "{answer:?}");
    assert_eq!(runtime.stats().panics, 1);
}

#[test]
fn a_config_without_blocks_evaluates_every_request() {
    let (runtime, rules) = started(&format!(
        "bind: 127.0.0.1:9000\napplications:\n{}",
        application("a", 1)
    ));
    let answer = runtime
        .submit(from("192.0.2.1", "a"))
        .reply
        .recv_timeout(WAIT);
    assert_eq!(status(&answer.unwrap()), None);
    assert_eq!(rules.try_recv(), Ok(1));
}
