// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The runtime over the real CRS: concurrent evaluation, the audit lines, a reload that changes a verdict, and the
//! audit lines of the HTTP check's config as go-ftw reads them (D109), and the records each audit level writes.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

mod common;
// The schema describes the released agent, which has both features: without one, the loader refuses its source.
#[cfg(all(feature = "crowdsec", feature = "lists-http"))]
mod config_schema;
mod schema;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::Path;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use common::{config_text, crs_directives, request, write_config};
use foulwaf_runtime::{ConfigFile, Failure, Runtime, Summary};
use proptest::prelude::*;
use proptest::test_runner::TestRunner;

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
        .reply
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

/// D228: `UNIQUE_ID` is the request's id, the one the audit record is written under.
#[test]
fn unique_id_is_the_id_of_the_audit_record() {
    let sink = Sink::default();
    let runtime = start(
        "",
        "SecRule UNIQUE_ID \"@rx .\" \"id:1000,phase:1,pass,log,msg:'unique id %{UNIQUE_ID}'\"",
        Some(sink.clone()),
    );
    assert!(answer(&runtime, "7-1-10", SQLI).denial.is_some());
    drop(runtime);

    let text = sink.text();
    let record: serde_json::Value = serde_json::from_str(text.trim_end()).expect("one JSON line");
    assert_eq!(record["id"], "7-1-10");
    let rules = record["verdict"]["rules"]
        .as_array()
        .expect("rules is a list");
    let said: Vec<&serde_json::Value> = rules
        .iter()
        .filter(|rule| rule["id"] == 1000)
        .map(|rule| &rule["msg"])
        .collect();
    assert_eq!(said, ["unique id 7-1-10"], "{record}");
}

/// D228: the CRS samples on the request's id. Rule 901410 keeps the first two decimal digits of the id's SHA-1 in hex,
/// and 901450 removes the CRS from a request whose number is not under `tx.sampling_percentage`. The numbers of
/// `7-1-0` to `7-1-11` are 74, 70, 94, 89, 34, 84, 47, 61, 30, 77, 15 and 20 (`printf 7-1-0 | shasum`): at 50, five
/// of the twelve are inspected, and the same attack passes in the seven others.
#[test]
fn a_sampling_percentage_inspects_the_requests_whose_id_draws_under_it() {
    let directives = "Include @coraza.conf-recommended\n\
        Include @crs-setup.conf.example\n\
        SecRuleEngine On\n\
        SecAction \"id:900400,phase:1,pass,nolog,setvar:tx.sampling_percentage=50\"\n\
        Include @owasp_crs/*.conf\n";
    let text = config_text("", directives);
    let file = ConfigFile::from_bytes("/nonexistent/foulwaf.yaml".into(), text.into_bytes())
        .expect("the config is valid");
    let runtime = Runtime::start(file).expect("the CRS compiles");
    let denied: Vec<u32> = (0..12)
        .filter(|frame| {
            answer(&runtime, &format!("7-1-{frame}"), SQLI)
                .denial
                .is_some()
        })
        .collect();
    assert_eq!(denied, [4, 6, 8, 10, 11]);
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
        assert_eq!(schema::errors(line), Vec::<String>::new(), "{line}");
        assert_eq!(line["application"], "main");
        assert_eq!(line["sha256"], sha256.as_str());
        assert_eq!(line["verdict"]["action"], "deny");
        assert_eq!(line["verdict"]["status"], 403);
        assert_eq!(line["verdict"]["interrupted_by"], 949_110);
        assert!(
            line["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("attack-"))
        );
        assert_eq!(line["request"]["client"]["address"], "127.0.0.1");
        assert_eq!(line["request"]["method"], "GET");
        assert_eq!(line["request"]["uri"], SQLI);
        assert!(
            line["verdict"]["blocking_score"]
                .as_u64()
                .is_some_and(|score| score >= 5)
        );
        assert!(line["ts"].as_str().is_some_and(|ts| ts.ends_with('Z')));
        assert!(line["queue_us"].is_u64() && line["eval_us"].is_u64());
        let rules = line["verdict"]["rules"]
            .as_array()
            .expect("rules is a list");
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
/// where the application sets none, and leaves an audit line that says so (D85). The body is a thousand arguments of a
/// kilobyte, each read by every rule of CRS that reads `ARGS`: about 100 ms of a release build on a fast laptop, a
/// hundred times the budget. A body that only its processor reads is too fast: a megabyte of `[` fails at the JSON
/// depth limit in one pass (D127), well within the millisecond on an idle host.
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
    let slow = |application: &str| {
        let mut request = request(application, "/form");
        request.application = Some(application.to_owned());
        request.method = b"POST".to_vec();
        request.headers.push((
            b"Content-Type".to_vec(),
            b"application/x-www-form-urlencoded".to_vec(),
        ));
        let value = "a".repeat(1024);
        request.body = (0..1000)
            .map(|index| format!("field{index}={value}"))
            .collect::<Vec<_>>()
            .join("&")
            .into_bytes();
        runtime
            .submit(request)
            .reply
            .recv_timeout(WAIT)
            .expect("a reply comes")
    };
    assert!(matches!(slow("main"), Err(Failure::Timeout)));
    let denial = slow("strict").expect("an answer").denial.expect("a deny");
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
        assert_eq!(schema::errors(&lines[application]), Vec::<String>::new());
        assert_eq!(
            lines[application]["verdict"]["timeout"], true,
            "{application}"
        );
        assert_eq!(
            lines[application]["verdict"]["action"], action,
            "{application}"
        );
    }
}

/// The directory of the HTTP check's configs (D109).
const E2E: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../e2e");

/// The key of `e2e/ftw.yml` that says where go-ftw finds the rule ids in a log line.
#[derive(serde::Deserialize)]
struct FtwConfig {
    custom_log_id_regex: String,
}

/// The rule ids go-ftw v2.8.0 reads from `line`: the first group of every match of `custom_log_id_regex` of
/// `e2e/ftw.yml` (`waflog/read.go:55-103`).
fn ftw_rule_ids(line: &str) -> BTreeSet<u64> {
    let text = std::fs::read_to_string(format!("{E2E}/ftw.yml")).expect("e2e/ftw.yml is read");
    let config: FtwConfig = serde_saphyr::from_str(&text).expect("e2e/ftw.yml is go-ftw's config");
    let regex = regex::Regex::new(&config.custom_log_id_regex).expect("the regex compiles");
    regex
        .captures_iter(line)
        .map(|captures| captures[1].parse().expect("a rule id is digits"))
        .collect()
}

/// The ids of the `rules` of an audit line.
fn logged_rule_ids(line: &serde_json::Value) -> BTreeSet<u64> {
    line["verdict"]["rules"]
        .as_array()
        .expect("rules is a list")
        .iter()
        .map(|rule| rule["id"].as_u64().expect("a rule id is a number"))
        .collect()
}

/// The agent's config of the HTTP check, `e2e/foulwaf.yaml`, its audit lines going to `sink`. Its deadlines are
/// lifted, so that a slow run (`just valgrind`) times out no evaluation: the file's own `queue_timeout` and
/// `evaluation_timeout` (D206) give way to the lifted ones.
fn start_e2e(sink: &Sink) -> Runtime {
    let path = format!("{E2E}/foulwaf.yaml");
    let text = std::fs::read_to_string(&path).expect("e2e/foulwaf.yaml is read");
    let own: String = text
        .lines()
        .filter(|line| {
            !line.starts_with("queue_timeout:") && !line.starts_with("evaluation_timeout:")
        })
        .flat_map(|line| [line, "\n"])
        .collect();
    let lifted = format!("queue_timeout: 10m\nevaluation_timeout: 10m\n{own}");
    let file = ConfigFile::from_bytes(path.into(), lifted.into_bytes())
        .expect("e2e/foulwaf.yaml is valid");
    Runtime::start_with_audit_sink(file, Box::new(sink.clone())).expect("e2e/foulwaf.yaml compiles")
}

/// go-ftw's marker request leaves one audit line in which go-ftw v2.8.0 finds the marker: the line, lowercased, holds
/// the header's name and the stage id (`waflog/read.go:302-303`; the request: `runner/run.go:270-305`,
/// `utils/generic.go:16-26`). The marker rule passes, and stops every other rule: its line holds no rule id but its
/// own.
#[test]
fn a_marker_request_leaves_the_line_go_ftw_looks_for() {
    let sink = Sink::default();
    let runtime = start_e2e(&sink);
    let marker = "920100-4-0f8fad5b-d9cb-469f-a165-70867728950e-s";
    let mut marking = request("4242", "/status/200");
    marking.headers = [
        ("Accept", "*/*"),
        ("User-Agent", "go-ftw test agent"),
        ("Host", "localhost"),
        ("X-CRS-Test", marker),
    ]
    .into_iter()
    .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
    .collect();
    let summary = runtime
        .submit(marking)
        .reply
        .recv_timeout(WAIT)
        .expect("a reply comes")
        .expect("the request is evaluated");
    assert_eq!(summary.denial, None);
    drop(runtime);

    let text = sink.text();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1, "{text}");
    let lower = lines[0].to_lowercase();
    assert!(
        lower.contains("x-crs-test") && lower.contains(marker),
        "{text}"
    );
    assert_eq!(ftw_rule_ids(lines[0]), BTreeSet::from([999_999]), "{text}");
}

/// The rule ids go-ftw reads from an audit line are exactly those of its `rules`, and never an `id` it only quotes:
/// the request id, a string, digits though it is, and a `{"id":123` in the matched data, which the line holds with its
/// quotes escaped. Under the profile's `DetectionOnly` the attack passes, and its line says what would have denied it.
#[test]
fn go_ftw_reads_the_matched_rules_of_an_audit_line_and_no_other_id() {
    // `{"id":123}1' OR '1'='1`, which 942100 matches with the JSON in its data.
    const QUOTING: &str = "/search?q=%7B%22id%22%3A123%7D1%27%20OR%20%271%27%3D%271";
    let sink = Sink::default();
    let runtime = start_e2e(&sink);
    let summary = answer(&runtime, "4242", QUOTING);
    assert_eq!(summary.denial, None);
    drop(runtime);

    let text = sink.text();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1, "{text}");
    let line: serde_json::Value = serde_json::from_str(lines[0]).expect("one JSON object");
    assert_eq!(schema::errors(&line), Vec::<String>::new(), "{line}");
    assert_eq!(line["id"], "4242");
    assert_eq!(line["verdict"]["would_deny"]["rule_id"], 949_110);
    assert!(
        lines[0].contains(r#"{\"id\":123"#),
        "the matched data holds the quoted id: {text}"
    );
    let read = ftw_rule_ids(lines[0]);
    assert!(read.contains(&942_100), "{text}");
    assert!(!read.contains(&123), "{text}");
    assert_eq!(read, logged_rule_ids(&line));
}

/// The records of a CRS deployment at each level hold to the published schema, and hide what `audit_redact` and
/// `audit_redact_args` name (D79, D89, D151): `relevant` logs the attack alone, `all` the clean request too, and
/// `verbose` adds the headers and what each rule matched.
#[test]
fn each_level_writes_records_that_hold_to_the_schema() {
    // `1' OR '1'='1` in an argument redaction does not hide, and `1' OR '2'='2` in one it hides; libinjection matches
    // both (942100).
    const ATTACK: &str =
        "/login?user=1%27%20OR%20%271%27%3D%271&password=1%27%20OR%20%272%27%3D%272";
    let records = |level: &str| -> Vec<serde_json::Value> {
        let sink = Sink::default();
        let runtime = start(&format!("audit: {level}\n"), "", Some(sink.clone()));
        answer(&runtime, "clean", BENIGN);
        let mut attack = request("attack", ATTACK);
        attack.headers.extend([
            (b"Authorization".to_vec(), b"Bearer s3cr3t-t0k3n".to_vec()),
            (b"Cookie".to_vec(), b"session=c00k1e; theme=dark".to_vec()),
        ]);
        runtime
            .submit(attack)
            .reply
            .recv_timeout(WAIT)
            .expect("a reply comes")
            .expect("the request is evaluated")
            .denial
            .expect("the attack is denied");
        // Bytes that are not UTF-8 are written as base64 (D88).
        let mut raw = request("raw", BENIGN);
        raw.uri = b"/?q=\xff".to_vec();
        runtime
            .submit(raw)
            .reply
            .recv_timeout(WAIT)
            .expect("a reply comes")
            .expect("the request is evaluated");
        drop(runtime);
        let text = sink.text();
        for secret in ["s3cr3t-t0k3n", "c00k1e", "'2'='2", "%272%27"] {
            assert!(!text.contains(secret), "{level}: {text}");
        }
        text.lines()
            .map(|line| serde_json::from_str(line).expect("one JSON object per line"))
            .inspect(|record| assert_eq!(schema::errors(record), Vec::<String>::new(), "{record}"))
            .collect()
    };
    let ids = |records: &[serde_json::Value]| -> Vec<String> {
        records
            .iter()
            .map(|record| record["id"].as_str().unwrap_or_default().to_owned())
            .collect()
    };
    // CRS finds the byte that is not UTF-8 worth a rule, the clean request nothing.
    let relevant = records("relevant");
    assert_eq!(ids(&relevant), ["attack", "raw"]);
    assert_eq!(
        relevant[0]["request"]["uri"],
        "/login?user=1%27%20OR%20%271%27%3D%271&password=[redacted]"
    );
    assert_eq!(relevant[0]["request"].get("headers"), None);
    assert_eq!(
        relevant[1]["request"]["uri"],
        serde_json::json!({"base64": "Lz9xPf8="})
    );
    assert_eq!(ids(&records("all")), ["clean", "attack", "raw"]);
    let verbose = records("verbose");
    assert_eq!(ids(&verbose), ["clean", "attack", "raw"]);
    let attack = &verbose[1];
    let headers = attack["request"]["headers"]
        .as_array()
        .expect("verbose holds the headers");
    assert!(
        headers.contains(&serde_json::json!(["Authorization", "[redacted]"])),
        "{attack}"
    );
    assert!(
        headers.contains(&serde_json::json!([
            "Cookie",
            "session=[redacted]; theme=[redacted]"
        ])),
        "{attack}"
    );
    let matches: Vec<&serde_json::Value> = attack["verdict"]["rules"]
        .as_array()
        .expect("rules is a list")
        .iter()
        .filter(|rule| rule["id"] == 942_100)
        .flat_map(|rule| {
            rule["matches"]
                .as_array()
                .expect("verbose holds the matches")
        })
        .collect();
    assert!(
        matches.contains(&&serde_json::json!({"variable": "ARGS:user", "value": "1' OR '1'='1"})),
        "{attack}"
    );
    assert!(
        matches.contains(&&serde_json::json!({"variable": "ARGS:password", "value": "[redacted]"})),
        "{attack}"
    );
}

/// D240: the records of the requests a list answers, and of one it only reports, hold to the schema. `allow` and `deny`
/// answer an attack without CRS; `log_only` leaves it to CRS.
#[test]
fn the_records_of_a_list_hold_to_the_schema() {
    let dir = tempfile::tempdir().expect("a directory");
    let listed = dir.path().join("local");
    std::fs::write(&listed, "127.0.0.1\n").expect("the list is written");
    let lists =
        format!("audit: verbose\nlists: [{{name: local, sources: [{{file: {listed:?}}}]}}]\n");
    for (block, action, denied_by, reasons) in [
        ("allow: {lists: local}", "allow", None, None),
        (
            "deny: {lists: local}",
            "deny",
            Some(0),
            Some(serde_json::json!(["access"])),
        ),
        (
            "deny: {lists: local, log_only: true}",
            "would_deny",
            Some(949_110),
            Some(serde_json::json!(["relevant", "access"])),
        ),
    ] {
        let sink = Sink::default();
        let runtime = start(&format!("{lists}{block}\n"), "", Some(sink.clone()));
        let summary = answer(&runtime, "attack", SQLI);
        assert_eq!(
            summary.denial.map(|denial| denial.rule_id),
            denied_by,
            "{block}"
        );
        drop(runtime);
        let text = sink.text();
        let record: serde_json::Value =
            serde_json::from_str(text.trim_end()).expect("one JSON line");
        assert_eq!(schema::errors(&record), Vec::<String>::new(), "{record}");
        assert_eq!(
            record["access"],
            serde_json::json!({"action": action, "list": "local"}),
            "{record}"
        );
        assert_eq!(record.get("reasons"), reasons.as_ref(), "{record}");
    }
}

/// D258: the records that the hub tests of `crowdsec/` give the CrowdSec parser hold to the schema, so a change of the
/// record that the parser cannot read fails here.
#[test]
fn the_records_of_the_crowdsec_hub_tests_hold_to_the_schema() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crowdsec/.tests");
    for name in ["foulwaf-logs", "foulwaf-repeated-denials"] {
        let log = std::fs::read_to_string(tests.join(name).join(format!("{name}.log")))
            .expect("the log is read");
        // The other lines are the ones the parser skips: not JSON, another version, or no record.
        let records: Vec<serde_json::Value> = log
            .lines()
            .filter_map(|line| serde_json::from_str(line).ok())
            .filter(|line: &serde_json::Value| line["v"] == 1 && line["verdict"].is_object())
            .collect();
        assert!(!records.is_empty(), "{name}");
        for record in records {
            assert_eq!(schema::errors(&record), Vec::<String>::new(), "{record}");
        }
    }
}

/// D234, D240, D250: the records of a located client hold to the schema, at each level, and say which list, country or AS
/// number answered.
#[test]
fn the_records_of_a_located_client_hold_to_the_schema() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../geoip/tests/fixtures/test-data");
    let (country, asn) = (
        data.join("GeoLite2-Country-Test.mmdb"),
        data.join("GeoLite2-ASN-Test.mmdb"),
    );
    let dir = tempfile::tempdir().expect("a directory");
    let listed = dir.path().join("l");
    std::fs::write(&listed, "89.160.20.112\n").expect("the list is written");
    let lists = format!("lists: [{{name: l, sources: [{{file: {listed:?}}}]}}]\n");
    let none = serde_json::Value::Null;
    for (level, block, access) in [
        ("relevant", "", none.clone()),
        ("all", "", none.clone()),
        ("verbose", "", none.clone()),
        (
            "all",
            "allow: {lists: l}",
            serde_json::json!({"action": "allow", "list": "l"}),
        ),
        (
            "relevant",
            "deny: {lists: l}",
            serde_json::json!({"action": "deny", "list": "l"}),
        ),
        (
            "relevant",
            "deny: {lists: l, log_only: true}",
            serde_json::json!({"action": "would_deny", "list": "l"}),
        ),
        (
            "all",
            "allow: {country: {in: se}}",
            serde_json::json!({"action": "allow", "country": "SE"}),
        ),
        (
            "relevant",
            "deny: {country: {not_in: FR}}",
            serde_json::json!({"action": "deny", "country": "SE"}),
        ),
        (
            "relevant",
            "deny: {asn: {in: 29518}, log_only: true}",
            serde_json::json!({"action": "would_deny", "asn": 29_518}),
        ),
    ] {
        let sink = Sink::default();
        let geo = format!("geo: {{country: {country:?}, asn: {asn:?}}}\n");
        let top_level = format!("audit: {level}\n{geo}{lists}{block}\n");
        let runtime = start(&top_level, "", Some(sink.clone()));
        let mut attack = request("attack", SQLI);
        attack.connection.client_addr = [89, 160, 20, 112].into();
        runtime
            .submit(attack)
            .reply
            .recv_timeout(WAIT)
            .expect("a reply comes")
            .expect("the request is answered");
        drop(runtime);
        let record: serde_json::Value =
            serde_json::from_str(sink.text().trim_end()).expect("one JSON line");
        assert_eq!(schema::errors(&record), Vec::<String>::new(), "{record}");
        assert_eq!(
            record["request"]["client"]["geo"],
            serde_json::json!({"continent": "EU", "country": "SE", "registered_country": "DE", "asn": 29_518, "as_org": "Bredband2 AB"}),
            "{top_level}"
        );
        assert_eq!(record["access"], access, "{top_level}");
        let denies = !access.is_null() && access["action"] != "allow";
        let reasons = record["reasons"].as_array();
        let said = reasons.is_some_and(|reasons| reasons.contains(&"access".into()));
        assert_eq!(said, denies, "{record}");
    }
}

/// A transaction that takes `audit_slow_threshold` or longer is logged at `relevant` though no rule matched, with the
/// reason `slow` and the time of each phase (D152). Five hundred arguments, each read by every rule of CRS that reads
/// `ARGS`, take more than a millisecond on any host.
#[test]
fn a_slow_clean_request_is_logged_at_relevant() {
    let sink = Sink::default();
    let runtime = start(
        "audit: relevant\naudit_slow_threshold: 1ms\n",
        "",
        Some(sink.clone()),
    );
    let mut slow = request("slow", "/form");
    slow.method = b"POST".to_vec();
    slow.body = (0..500)
        .map(|index| format!("field{index}=hello"))
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes();
    slow.headers.extend([
        (
            b"Content-Type".to_vec(),
            b"application/x-www-form-urlencoded".to_vec(),
        ),
        (
            b"Content-Length".to_vec(),
            slow.body.len().to_string().into_bytes(),
        ),
    ]);
    let summary = runtime
        .submit(slow)
        .reply
        .recv_timeout(WAIT)
        .expect("a reply comes")
        .expect("the request is evaluated");
    assert_eq!(summary.denial, None);
    drop(runtime);
    let text = sink.text();
    let record: serde_json::Value = serde_json::from_str(text.trim_end()).expect("one JSON line");
    assert_eq!(schema::errors(&record), Vec::<String>::new(), "{record}");
    assert_eq!(record["reasons"], serde_json::json!(["slow"]), "{record}");
    assert_eq!(
        record["verdict"]["rules"],
        serde_json::json!([]),
        "{record}"
    );
    let phases = &record["phases_us"];
    let sum: u64 = ["request_headers", "request_body", "logging"]
        .iter()
        .map(|phase| phases[phase].as_u64().expect("a number"))
        .sum();
    assert!(sum >= 1000 - 3, "{record}");
}

/// D219: a long matched argument is cut where the record writes it, a rule's `msg` and `data` at 280 bytes and a
/// value of `matches` at 1,024, so the record of a request does not grow with the request.
#[test]
fn a_long_matched_argument_does_not_make_a_long_record() {
    let sink = Sink::default();
    let runtime = start(
        "audit: verbose\n",
        "SecRuleEngine DetectionOnly\n",
        Some(sink.clone()),
    );
    for (id, pad) in [("short", 4_000), ("long", 100_000)] {
        let mut body =
            b"q=%3Cscript%3Ealert(1)%3C/script%3E%27%20or%201=1--%20;cat%20/etc/passwd".to_vec();
        body.resize(body.len() + pad, b'a');
        let mut form = request(id, "/comment");
        form.method = b"POST".to_vec();
        form.headers.extend([
            (
                b"Content-Type".to_vec(),
                b"application/x-www-form-urlencoded".to_vec(),
            ),
            (
                b"Content-Length".to_vec(),
                body.len().to_string().into_bytes(),
            ),
        ]);
        form.body = body;
        runtime
            .submit(form)
            .reply
            .recv_timeout(WAIT)
            .expect("a reply comes")
            .expect("the request is evaluated");
    }
    drop(runtime);
    let text = sink.text();
    let lines: Vec<&str> = text.lines().collect();
    let [short, long] = lines[..] else {
        panic!("two records: {text}");
    };
    for line in [short, long] {
        let record: serde_json::Value = serde_json::from_str(line).expect("one JSON line");
        assert_eq!(schema::errors(&record), Vec::<String>::new(), "{record}");
        let rules = record["verdict"]["rules"].as_array().expect("a list");
        assert!(rules.len() > 3, "{record}");
        let length = |value: &serde_json::Value| value.as_str().expect("UTF-8 text").len();
        for rule in rules {
            assert!(length(&rule["msg"]) <= 280, "{rule}");
            assert!(length(&rule["data"]) <= 280, "{rule}");
            for found in rule["matches"].as_array().expect("verbose") {
                assert!(length(&found["value"]) <= 1024, "{found}");
            }
        }
    }
    // Only the digits of `body_len` differ.
    assert!(
        long.len() <= short.len() + 16,
        "{} and {} bytes",
        short.len(),
        long.len()
    );
}

/// D151, D219: what a second audit found shown of a password at `verbose` under CRS at paranoia level 2. Chained rules
/// (932240, 942440 and 942200) read `MATCHED_VARS`, whose key is `ARGS:password`, and wrote the whole value;
/// 942200's `data` held a `%{TX.0}` capture of it; and the `t:urlDecodeUni` copy of the URI showed what follows a
/// decoded space. Each secret is a word no rule or label of the record holds.
#[test]
fn what_a_second_audit_found_of_a_hidden_password_stays_hidden() {
    let sink = Sink::default();
    let runtime = start(
        "audit: verbose\n",
        "SecRuleEngine DetectionOnly\n\
         SecAction \"id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=2,\
         setvar:tx.detection_paranoia_level=2\"\n",
        Some(sink.clone()),
    );
    let form = |id: &str, body: &str| {
        let mut form = request(id, "/login");
        form.method = b"POST".to_vec();
        form.headers.extend([
            (
                b"Content-Type".to_vec(),
                b"application/x-www-form-urlencoded".to_vec(),
            ),
            (
                b"Content-Length".to_vec(),
                body.len().to_string().into_bytes(),
            ),
        ]);
        form.body = body.as_bytes().to_vec();
        form
    };
    let submit = |request| {
        runtime
            .submit(request)
            .reply
            .recv_timeout(WAIT)
            .expect("a reply comes")
            .expect("the request is evaluated");
    };
    submit(form(
        "chained",
        "password=MyS3cretHead%27%20OR%20%271%27%3D%271%27%20--%20MyS3cretTail",
    ));
    submit(form(
        "capture",
        "password=%27%20SELECT%20TailSecret%20FROM%20users%20--%20MyS3cretTail%27",
    ));
    submit(request(
        "decoded-space",
        "/login?password=Head%20TailSecret&x=../../../etc/passwd",
    ));
    drop(runtime);
    let text = sink.text();
    let records: Vec<serde_json::Value> = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("one JSON line"))
        .collect();
    assert_eq!(records.len(), 3, "{text}");
    for record in &records {
        let text = record.to_string();
        for (index, secret) in ["MyS3cretHead", "MyS3cretTail", "TailSecret"]
            .into_iter()
            .enumerate()
        {
            // The message names the case and the word by position, not the record: a failing run is read in `sink`.
            assert!(
                !text.contains(secret),
                "the record of {} shows secret {index}",
                record["id"]
            );
        }
    }
    // The case reaches the rules the audit named: a record without them proves nothing.
    let ids = logged_rule_ids(&records[0]);
    assert!(
        [932_240, 942_440].iter().all(|id| ids.contains(id)),
        "{ids:?}"
    );
    assert!(
        logged_rule_ids(&records[1]).contains(&942_200),
        "{records:?}"
    );
}

/// An audit sink that sends each line to the test.
struct Lines(Sender<Vec<u8>>);

impl Write for Lines {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // A test that failed no longer reads.
        let _ = self.0.send(buf.to_vec());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The record of `line`, which D260 bounds and the schema describes.
fn bounded_record(line: &[u8]) -> serde_json::Value {
    assert!(line.len() <= 16_384, "{} bytes", line.len());
    let newline = line.iter().position(|byte| *byte == b'\n');
    assert_eq!(newline, Some(line.len() - 1), "one line");
    let record: serde_json::Value = serde_json::from_slice(line).expect("one JSON line");
    assert_eq!(schema::errors(&record), Vec::<String>::new(), "{record}");
    if record.get("cut").is_none() {
        assert_eq!(record["verdict"].get("rules_omitted"), None);
        assert_eq!(record["request"].get("headers_omitted"), None);
    }
    record
}

/// D260: the two requests whose lines were the longest, 192,388 and 1,097,542 bytes, at each level: a form of control
/// characters under paranoia level 4, and a multipart body whose part of a long name has 1,600 headers, each of which
/// two rules match. The rule that would have denied and the critical ones are written.
#[test]
fn a_hostile_request_has_a_line_of_16_kib_at_most() {
    let form = [
        b"q=1%27%20OR%20%271%27%3D%271".as_slice(),
        &b"%01".repeat(4000),
    ]
    .concat();
    let multipart = format!(
        "--b\r\nContent-Disposition: form-data; name=\"{}\"\r\n{}\r\n1' OR '1'='1\r\n--b--\r\n",
        "n".repeat(62_000),
        "Content-Transfer-Encoding: 7bit a:\r\n".repeat(1600)
    );
    let post = |content_type: &str, body: Vec<u8>| {
        let mut post = request("7-1-10", "/comment");
        post.method = b"POST".to_vec();
        let header = |name: &str, value: &str| (name.as_bytes().to_vec(), value.into());
        post.headers.extend([
            header("Content-Type", content_type),
            header("Content-Length", &body.len().to_string()),
        ]);
        post.body = body;
        post
    };
    for level in ["relevant", "all", "verbose"] {
        for (paranoia, content_type, body, critical, long) in [
            (
                4,
                "application/x-www-form-urlencoded",
                form.clone(),
                [942_100, 949_110],
                true,
            ),
            (
                1,
                "multipart/form-data; boundary=b",
                multipart.clone().into_bytes(),
                [922_120, 922_130],
                false,
            ),
        ] {
            let directives = format!(
                "Include @coraza.conf-recommended\n\
                 Include @crs-setup.conf.example\n\
                 SecRuleEngine DetectionOnly\n\
                 SecAction \"id:900000,phase:1,pass,t:none,nolog,\
                 setvar:tx.blocking_paranoia_level={paranoia},\
                 setvar:tx.detection_paranoia_level={paranoia}\"\n\
                 Include @owasp_crs/*.conf\n"
            );
            let text = config_text(&format!("audit: {level}\n"), &directives);
            let file =
                ConfigFile::from_bytes("/nonexistent/foulwaf.yaml".into(), text.into_bytes())
                    .expect("the config is valid");
            let (sender, lines) = std::sync::mpsc::channel();
            let runtime = Runtime::start_with_audit_sink(file, Box::new(Lines(sender)))
                .expect("the CRS compiles");
            runtime
                .submit(post(content_type, body))
                .reply
                .recv_timeout(WAIT)
                .expect("a reply comes")
                .expect("the request is evaluated");
            let line = lines.recv_timeout(WAIT).expect("a line is written");
            let record = bounded_record(&line);
            assert_eq!(record.get("cut").is_some(), long, "{level}");
            let rules = record["verdict"]["rules"].as_array().expect("a list");
            let holds = |id: &serde_json::Value| rules.iter().any(|rule| rule["id"] == *id);
            let would_deny = &record["verdict"]["would_deny"]["rule_id"];
            assert!(holds(would_deny), "{would_deny}: {record}");
            for id in critical {
                assert!(holds(&id.into()), "{id}: {record}");
            }
        }
    }
}

/// Bytes a client can send: short of any kind, or one kind repeated.
fn hostile(longest: usize) -> impl Strategy<Value = Vec<u8>> {
    let unit = prop::sample::select(vec![&b"a"[..], b"\x01", b"\"", b"\xff", "é".as_bytes()]);
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..60),
        (unit, 0..longest).prop_map(|(unit, times)| unit.repeat(times)),
    ]
}

/// D260: whatever the request is, at each level, its line is at most 16,384 bytes, holds to the schema, counts what it
/// leaves out and has what always stays, the rule that denied among it: the last of 60 that match, the only one
/// without a severity.
#[test]
fn whatever_a_request_is_its_line_is_bounded_and_says_what_always_stays() {
    let mut directives = "SecRuleEngine On\nSecRequestBodyAccess On\n".to_owned();
    for (n, severity) in (1..60).zip(["NOTICE", "CRITICAL", "WARNING"].into_iter().cycle()) {
        let tag = format!("tag-{n}-").repeat(n * 4);
        writeln!(
            directives,
            "SecRule REQUEST_URI|REQUEST_HEADERS|ARGS \"@rx .\" \"id:{},phase:2,pass,log,\
             severity:{severity},tag:'{tag}',msg:'%{{MATCHED_VAR}}',logdata:'%{{MATCHED_VAR}}'\"",
            942_000 + n
        )
        .expect("a string takes a write");
    }
    directives.push_str(
        "SecRule REQUEST_METHOD \"@rx ^\" \"id:942060,phase:2,deny,status:403,log,msg:'denied'\"\n",
    );
    for level in ["relevant", "all", "verbose"] {
        let text = config_text(&format!("audit: {level}\n"), &directives);
        let file = ConfigFile::from_bytes("/nonexistent/foulwaf.yaml".into(), text.into_bytes())
            .expect("the config is valid");
        let (sender, lines) = std::sync::mpsc::channel();
        let runtime =
            Runtime::start_with_audit_sink(file, Box::new(Lines(sender))).expect("it compiles");
        let cut = Cell::new(0);
        let cases = (
            "[a\u{1}\"é]{0,600}",
            hostile(600),
            hostile(70_000),
            hostile(600),
            prop::collection::vec((hostile(400), hostile(3000)), 0..60),
            prop::collection::vec(hostile(2000), 0..40),
        );
        let config = ProptestConfig {
            cases: 48,
            failure_persistence: None,
            ..ProptestConfig::default()
        };
        TestRunner::new(config)
            .run(&cases, |(id, method, uri, proto, headers, arguments)| {
                let mut sent = request(&id, "");
                sent.uri = [b"/", uri.as_slice()].concat();
                sent.method = method;
                sent.proto = proto;
                sent.headers.extend(headers);
                sent.headers.push((
                    b"Content-Type".to_vec(),
                    b"application/x-www-form-urlencoded".to_vec(),
                ));
                sent.body = arguments.join(&b"&q="[..]);
                let summary = runtime
                    .submit(sent)
                    .reply
                    .recv_timeout(WAIT)
                    .expect("a reply comes")
                    .expect("the request is evaluated");
                let line = lines.recv_timeout(WAIT).expect("a line is written");
                let record = bounded_record(&line);
                cut.set(cut.get() + u32::from(record.get("cut").is_some()));
                let written = record["id"].as_str().expect("the id is a string");
                prop_assert!(id.starts_with(written) && (written == id || written.len() >= 46));
                prop_assert_eq!(&record["application"], "main");
                prop_assert_eq!(&record["request"]["client"]["address"], "127.0.0.1");
                prop_assert_eq!(&record["reasons"], &serde_json::json!(["relevant"]));
                prop_assert_eq!(&record["verdict"]["action"], "deny");
                prop_assert_eq!(&record["verdict"]["interrupted_by"], 942_060);
                let rules = record["verdict"]["rules"].as_array().expect("a list");
                prop_assert_eq!(
                    rules.last().map(|rule| &rule["msg"]),
                    Some(&"denied".into())
                );
                let omitted = record["verdict"]["rules_omitted"].as_u64().unwrap_or(0);
                prop_assert_eq!(rules.len() as u64 + omitted, summary.rule_ids.len() as u64);
                Ok(())
            })
            .expect("the bound holds");
        assert!(cut.get() > 10, "{level}: {} lines cut", cut.get());
    }
}
