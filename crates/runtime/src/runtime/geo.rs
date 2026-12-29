// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Where the audit records say a client is, what the `country` and `asn` conditions do with it, what each lookup counts,
//! and what a reload does to them (D234, D248, D250).

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;

use metrics::with_local_recorder;
use serde_json::{Value, json};

use super::access::Broken;
use super::routes::{WAIT, get, write};
use super::*;
use crate::geo::tests::{GOOGLE, LINKOPING, LONDON};
use crate::pool::Reply;
use crate::testmetrics::Recorded;

/// Copies the test database `name` of `crates/geoip` to `to`.
pub(super) fn copy(name: &str, to: &Path) {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../geoip/tests/fixtures/test-data");
    std::fs::copy(data.join(name), to).unwrap();
}

/// The value of the network `network` in the JSON the test database `name` is written from.
fn source(name: &str, network: &str) -> Value {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../geoip/tests/fixtures/source-data");
    let text = std::fs::read_to_string(data.join(name)).unwrap();
    let networks: Vec<BTreeMap<String, Value>> = serde_json::from_str(&text).unwrap();
    networks
        .into_iter()
        .find_map(|mut entry| entry.remove(network))
        .unwrap()
}

/// A config file in a directory that holds the databases `country.mmdb` and `asn.mmdb`, with its audit log.
pub(super) struct Setup {
    pub(super) dir: tempfile::TempDir,
}

pub(super) const BOTH: &str = "geo: {country: country.mmdb, asn: asn.mmdb}\n";

impl Setup {
    pub(super) fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        copy(
            "GeoLite2-Country-Test.mmdb",
            &dir.path().join("country.mmdb"),
        );
        copy("GeoLite2-ASN-Test.mmdb", &dir.path().join("asn.mmdb"));
        Self { dir }
    }

    /// Writes the config of `text`, whose application denies `x=bad`.
    pub(super) fn write(&self, text: &str) -> std::path::PathBuf {
        let path = self.dir.path().join("foulwaf.yaml");
        let log = self.log();
        let directives = r#"SecRule ARGS:x "@streq bad" "id:1,phase:2,deny""#;
        write(
            &path,
            &format!(
                "bind: 127.0.0.1:9000\naudit_log: {log:?}\ndefault_application: a\n{text}applications:\n  - name: a\n    directives: {directives:?}\n"
            ),
        );
        path
    }

    pub(super) fn start(&self, text: &str) -> Runtime {
        Runtime::start(ConfigFile::read(&self.write(text)).unwrap()).unwrap()
    }

    fn log(&self) -> std::path::PathBuf {
        self.dir.path().join("audit.jsonl")
    }

    /// The records of `runtime`, which it stops.
    pub(super) fn records(&self, runtime: Runtime) -> Vec<Value> {
        drop(runtime); // the writer ends once it has written what is queued
        std::fs::read_to_string(self.log())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// The `request.client` of each.
    fn clients(&self, runtime: Runtime) -> Vec<Value> {
        self.records(runtime)
            .into_iter()
            .map(|record| record["request"]["client"].clone())
            .collect()
    }

    /// Breaks the record of `GOOGLE` in the ASN database, and no other, with a text that is not UTF-8.
    fn corrupt(&self) {
        let path = self.dir.path().join("asn.mmdb");
        let mut bytes = std::fs::read(&path).unwrap();
        let name = b"Google Inc.";
        let at = bytes.windows(name.len()).position(|part| part == name);
        bytes[at.unwrap()] = 0xff;
        std::fs::write(&path, bytes).unwrap();
    }
}

/// A request of `client` for `uri`, which names no application.
pub(super) fn from(client: &str, uri: &str) -> Request {
    let mut request = get(None, uri);
    request.connection.client_addr = client.parse().unwrap();
    request
}

/// Submits a request of `client` for `uri`, and waits for its answer, which is no failure.
fn submit(runtime: &Runtime, client: &str, uri: &str) -> crate::Summary {
    runtime
        .submit(from(client, uri))
        .reply
        .recv_timeout(WAIT)
        .unwrap()
        .unwrap()
}

/// The `geo` of the record of a request of `client`, under `geo` as the config writes it.
fn located(geo: &str, client: &str) -> Option<Value> {
    let setup = Setup::new();
    let runtime = setup.start(&format!("audit: all\n{geo}"));
    submit(&runtime, client, "/");
    let clients = setup.clients(runtime);
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0]["address"], client);
    clients[0].get("geo").cloned()
}

fn london() -> Value {
    json!({"continent": "EU", "country": "GB", "registered_country": "US"})
}

#[test]
fn a_record_holds_what_the_sources_of_the_databases_say() {
    let country = source("GeoLite2-Country-Test.json", "81.2.69.142/31");
    let expected = json!({
        "continent": country["continent"]["code"],
        "country": country["country"]["iso_code"],
        "registered_country": country["registered_country"]["iso_code"],
    });
    assert_eq!(expected, london(), "the source is as it was");
    assert_eq!(located(BOTH, LONDON), Some(expected.clone()));
    let mapped = format!("::ffff:{LONDON}");
    assert_eq!(located(BOTH, &mapped), Some(expected));

    let country = source("GeoLite2-Country-Test.json", "89.160.20.112/28");
    let system = source("GeoLite2-ASN-Test.json", "89.160.20.112/29");
    let both = json!({
        "continent": country["continent"]["code"],
        "country": country["country"]["iso_code"],
        "registered_country": country["registered_country"]["iso_code"],
        "asn": system["autonomous_system_number"],
        "as_org": system["autonomous_system_organization"],
    });
    assert_eq!(both["asn"], 29_518);
    assert_eq!(located(BOTH, LINKOPING), Some(both));
    // 7018 has no organisation there.
    assert_eq!(located(BOTH, "12.81.96.1"), Some(json!({"asn": 7018})));
}

#[test]
fn an_address_without_a_record_or_a_config_without_a_database_has_no_geo() {
    assert_eq!(located(BOTH, "127.0.0.1"), None);
    assert_eq!(located("", LINKOPING), None);
    assert_eq!(located("geo: {}\n", LINKOPING), None);
}

#[test]
fn one_database_alone_gives_its_fields() {
    let country = located("geo: {country: country.mmdb}\n", LINKOPING).unwrap();
    assert_eq!(country["country"], "SE");
    assert_eq!(country.get("asn"), None);
    assert_eq!(
        located("geo: {asn: asn.mmdb}\n", LINKOPING),
        Some(json!({"asn": 29_518, "as_org": "Bredband2 AB"}))
    );
}

/// The series of `foulwaf_geo_lookups_total` that `recorded` has, by their labels.
fn lookups(recorded: &Recorded) -> Vec<(&'static str, f64)> {
    [
        "database=asn,result=error",
        "database=asn,result=found",
        "database=asn,result=not_found",
        "database=country,result=error",
        "database=country,result=found",
        "database=country,result=not_found",
    ]
    .into_iter()
    .filter_map(|labels| {
        let count = recorded.get(&format!("foulwaf_geo_lookups_total{{{labels}}}"))?;
        Some((labels, count))
    })
    .collect()
}

/// D40, D250: the request alone fails, not the integration's thread, which is this one, wherever the lookup was made. No
/// application counts one that failed while its routes were read.
#[test]
fn a_panic_in_a_lookup_fails_that_request_alone() {
    let route = "routes: [{name: r, application: a, match: {country: {in: FR}}}]\n";
    for (config, requests) in [("", 1), ("deny: {country: {in: FR}}\n", 1), (route, 0)] {
        let setup = Setup::new();
        let runtime = setup.start(&format!("{BOTH}{config}"));
        let broken = Broken {
            breaks: |key| key.name() == "foulwaf_geo_lookups_total",
            broke: Cell::new(false),
        };
        let (log, guard) = crate::testlog::capture();
        let submitted = with_local_recorder(&broken, || runtime.submit(get(None, "/")));
        drop(guard);
        assert!(broken.broke.get());
        let answer = submitted.reply.try_recv().unwrap();
        assert!(matches!(answer, Err(Failure::Panicked)), "{answer:?}");
        assert_eq!(submitted.location, Location::default());
        let expected = Stats {
            requests,
            panics: 1,
            ..Stats::default()
        };
        assert_eq!(runtime.stats(), expected, "{config}");
        assert_eq!(log.text().matches("request panicked").count(), 1);
        assert!(submit(&runtime, LONDON, "/?x=bad").denial.is_some());
    }
}

/// D249: the reply of a request that a list denies has no location, which its record has, though a country would have
/// denied it too; that of a request that fails after its lookup has it.
#[test]
fn a_list_s_deny_alone_keeps_the_location_from_the_reply() {
    for (block, denied, silent) in [
        ("allow: {lists: listed}", false, false),
        ("deny: {lists: listed}", true, true),
        ("deny: {country: {in: SE}, lists: listed}", true, true),
        ("deny: {country: {in: SE}}", true, false),
        ("deny: {asn: {not_in: 1}}", true, false),
    ] {
        let setup = Setup::new();
        write(&setup.dir.path().join("list"), &format!("{LINKOPING}\n"));
        let lists = "lists: [{name: listed, sources: [{file: list}]}]\n";
        let runtime = setup.start(&format!("audit: all\n{BOTH}{lists}{block}\n"));
        let submit = || {
            let submitted = runtime.submit(from(LINKOPING, "/"));
            assert_eq!(submitted.location == Location::default(), silent, "{block}");
            submitted.reply.try_recv().unwrap()
        };
        assert_eq!(submit().unwrap().denial.is_some(), denied);
        let broken = Broken {
            breaks: |key| key.name() == "foulwaf_access_total",
            broke: Cell::new(false),
        };
        let answer = with_local_recorder(&broken, submit);
        assert!(matches!(answer, Err(Failure::Panicked)), "{answer:?}");
        assert_eq!(setup.clients(runtime)[0]["geo"]["country"], "SE");
    }
}

/// D234: the conditions of two routes and of both blocks, the record and the reply share one lookup. The metric has no
/// value of the client.
#[test]
fn a_request_is_looked_up_once() {
    for (by, access) in [
        ("asn", json!({"action": "deny", "asn": 29_518})),
        ("country", json!({"action": "deny", "country": "SE"})),
    ] {
        looked_up_once(by, &access);
    }
}

fn looked_up_once(by: &str, access: &Value) {
    let setup = Setup::new();
    let country = if by == "country" { "SE" } else { "FR" };
    let runtime = setup.start(&format!(
        "{BOTH}allow: {{country: {{in: FR}}}}
deny: {{country: {{in: {country}}}, asn: {{in: 29518}}}}
routes:
  - {{name: france, application: a, match: {{country: {{in: FR}}}}}}
  - {{name: sweden, application: a, match: {{country: {{in: SE}}, asn: {{in: 29518}}}}}}
"
    ));
    let recorded = Recorded::default();
    let submitted = with_local_recorder(&recorded, || runtime.submit(from(LINKOPING, "/")));
    assert_eq!(submitted.location.asn, Some(29_518));
    assert!(
        submitted
            .reply
            .try_recv()
            .unwrap()
            .unwrap()
            .denial
            .is_some()
    );
    assert_eq!(
        lookups(&recorded),
        [
            ("database=asn,result=found", 1.0),
            ("database=country,result=found", 1.0)
        ]
    );
    let denied = format!("foulwaf_access_total{{application=a,action=deny,by={by},list=}}");
    assert_eq!(recorded.get(&denied), Some(1.0));
    let records = setup.records(runtime);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["route"], "sweden");
    assert_eq!(records[0]["access"], *access);
    assert_eq!(records[0]["request"]["client"]["geo"]["country"], "SE");
}

/// D234: a lookup that fails leaves the address with no value.
#[test]
fn a_corrupt_record_is_unknown_to_a_condition() {
    for (condition, denied) in [
        ("in: 15169", false),
        ("in: [1, unknown]", true),
        ("not_in: 15169", true),
        ("not_in: [15169, unknown]", false),
    ] {
        let setup = Setup::new();
        setup.corrupt();
        let runtime = setup.start(&format!("{BOTH}deny: {{asn: {{{condition}}}}}\n"));
        let answer = submit(&runtime, GOOGLE, "/");
        assert_eq!(answer.denial.is_some(), denied, "{condition}");
        let access = json!({"action": "deny", "asn": null});
        let expected: Vec<Value> = denied.then_some(access).into_iter().collect();
        let records = setup.records(runtime);
        let said: Vec<Value> = records.iter().map(|line| line["access"].clone()).collect();
        assert_eq!(said, expected, "{condition}");
    }
}

#[test]
fn an_unknown_country_is_null_in_the_record() {
    let setup = Setup::new();
    let runtime = setup.start(&format!("{BOTH}deny: {{country: {{in: unknown}}}}\n"));
    assert!(submit(&runtime, GOOGLE, "/").denial.is_some());
    let access = json!({"action": "deny", "country": null});
    assert_eq!(setup.records(runtime)[0]["access"], access);
}

#[test]
fn a_corrupt_record_is_counted_and_costs_the_request_the_fields_of_its_database_alone() {
    let setup = Setup::new();
    setup.corrupt();
    let runtime = setup.start(&format!("audit: all\n{BOTH}"));
    let recorded = Recorded::default();
    with_local_recorder(&recorded, || {
        assert_eq!(submit(&runtime, GOOGLE, "/").denial, None);
        assert!(submit(&runtime, GOOGLE, "/?x=bad").denial.is_some());
        assert_eq!(submit(&runtime, LINKOPING, "/").denial, None);
    });
    assert_eq!(
        lookups(&recorded),
        [
            ("database=asn,result=error", 2.0),
            ("database=asn,result=found", 1.0),
            ("database=country,result=found", 1.0),
            ("database=country,result=not_found", 2.0),
        ]
    );
    let clients = setup.clients(runtime);
    assert_eq!(clients[0].get("geo"), None);
    assert_eq!(clients[2]["geo"]["asn"], 29_518);
}

/// Each reload changes `geo` alone.
#[test]
fn a_reload_adds_changes_and_removes_the_databases() {
    let setup = Setup::new();
    let runtime = setup.start("audit: all\n");
    let recorded = Recorded::default();
    let reload = |geo: &str| {
        setup.write(&format!("audit: all\n{geo}"));
        assert!(runtime.reload().unwrap().changed);
        with_local_recorder(&recorded, || submit(&runtime, LINKOPING, "/"));
        lookups(&recorded)
    };
    submit(&runtime, LINKOPING, "/");
    let first = [
        ("database=asn,result=found", 1.0),
        ("database=country,result=found", 1.0),
    ];
    assert_eq!(reload(BOTH), first);
    // The counter of `asn` goes on where it was, though its database is another.
    copy("GeoLite2-ASN-Test.mmdb", &setup.dir.path().join("b.mmdb"));
    let second = [
        ("database=asn,result=found", 2.0),
        ("database=country,result=found", 1.0),
    ];
    assert_eq!(reload("geo: {asn: b.mmdb}\n"), second);
    // A database that is refused leaves the ones in use, and their counters.
    setup.write("audit: all\ngeo: {asn: country.mmdb}\n");
    runtime.reload().unwrap_err();
    submit(&runtime, LINKOPING, "/");
    let third = [
        ("database=asn,result=found", 3.0),
        ("database=country,result=found", 1.0),
    ];
    assert_eq!(lookups(&recorded), third);
    assert_eq!(reload(""), third);

    let system = json!({"asn": 29_518, "as_org": "Bredband2 AB"});
    let clients = setup.clients(runtime);
    let geo: Vec<Option<&Value>> = clients.iter().map(|client| client.get("geo")).collect();
    assert_eq!(geo.len(), 5);
    assert_eq!(geo[0], None);
    assert_eq!(geo[1].unwrap()["country"], "SE");
    assert_eq!(geo[1].unwrap()["asn"], 29_518);
    assert_eq!(geo[2..], [Some(&system), Some(&system), None]);
}

/// D31: conditions and the databases they need come and stay together.
#[test]
fn a_reload_that_takes_the_database_of_a_condition_is_refused() {
    let block = "deny: {country: {in: SE}}\n";
    let route = "routes: [{name: r, application: a, match: {country: {in: SE}}}]\n";
    for conditions in [block.to_owned(), format!("{block}{route}")] {
        let setup = Setup::new();
        let runtime = setup.start(BOTH);
        assert_eq!(submit(&runtime, LINKOPING, "/").denial, None);
        setup.write(&format!("{BOTH}{conditions}"));
        assert!(runtime.reload().unwrap().changed);
        let before = runtime.sha256();
        for without in ["", "geo: {asn: asn.mmdb}\n"] {
            setup.write(&format!("{without}{conditions}"));
            let error = runtime.reload().unwrap_err().to_string();
            assert!(error.contains("`geo.country` names none"), "{error}");
            assert_eq!(runtime.sha256(), before);
            let submitted = runtime.submit(from(LINKOPING, "/"));
            assert_eq!(submitted.location.asn, Some(29_518));
            assert!(
                submitted
                    .reply
                    .try_recv()
                    .unwrap()
                    .unwrap()
                    .denial
                    .is_some()
            );
        }
    }
}

/// D234, D250: a request that no application takes is looked up when a condition of a route is reached, after those that
/// need no lookup, and its reply then says where it is from.
#[test]
fn a_route_looks_up_a_client_only_when_its_other_conditions_hold() {
    for (conditions, looked_up) in [
        ("method: POST", false),
        ("path: {prefix: /a}", false),
        ("header: {name: x, present: true}", false),
        ("host: {exact: a.test}", false),
        ("method: GET, path: {prefix: /}", true),
    ] {
        let setup = Setup::new();
        let path = setup.write(&format!(
            "{BOTH}routes: [{{name: r, application: a, match: {{country: {{in: FR}}, {conditions}}}}}]\n"
        ));
        let text = std::fs::read_to_string(&path).unwrap();
        write(&path, &text.replace("default_application: a\n", ""));
        let runtime = Runtime::start(ConfigFile::read(&path).unwrap()).unwrap();
        let recorded = Recorded::default();
        let submitted = with_local_recorder(&recorded, || runtime.submit(from(LINKOPING, "/")));
        let answer = submitted.reply.try_recv().unwrap();
        assert!(matches!(answer, Err(Failure::UnknownApplication(_))));
        assert_eq!(submitted.location.asn.is_some(), looked_up, "{conditions}");
        assert_eq!(!lookups(&recorded).is_empty(), looked_up, "{conditions}");
    }
}

/// A request that no application takes has no record, and `foulwaf_requests_total` does not count it either.
#[test]
fn a_request_without_an_application_is_not_looked_up_and_one_the_queue_refuses_is() {
    let setup = Setup::new();
    let path = setup.write(&format!("workers: 1\nqueue_size: 1\n{BOTH}"));
    let text = std::fs::read_to_string(&path).unwrap();
    write(&path, &text.replace("default_application: a\n", ""));
    let (release, held) = mpsc::channel::<()>();
    let held = Mutex::new(held);
    let evaluator: Arc<Evaluator> = Arc::new(
        move |_: &Program,
              _: &Request,
              _: Option<Instant>,
              _: Option<&mut foulwaf_engine::RuleProfile>| {
            let _ = held.lock().unwrap().recv_timeout(WAIT);
            Ok(crate::request::Evaluation::default())
        },
    );
    let runtime = Runtime::start_with(ConfigFile::read(&path).unwrap(), None, &evaluator).unwrap();
    let recorded = Recorded::default();
    with_local_recorder(&recorded, || {
        let submit = |application| {
            let mut request = get(application, "/");
            request.connection.client_addr = LINKOPING.parse().unwrap();
            runtime.submit(request)
        };
        let unknown = submit(None);
        assert_eq!(unknown.location, Location::default());
        let unknown = unknown.reply.recv_timeout(WAIT).unwrap();
        assert!(matches!(unknown, Err(Failure::UnknownApplication(_))));
        assert_eq!(lookups(&recorded), []);
        // One is held by the worker, one waits: the third, at the latest, is refused.
        let replies: Vec<Reply> = (0..3)
            .map(|_| {
                let submitted = submit(Some("a"));
                assert_eq!(submitted.location.asn, Some(29_518));
                submitted.reply
            })
            .collect();
        assert!(runtime.stats().queue_rejected > 0);
        assert_eq!(
            lookups(&recorded),
            [
                ("database=asn,result=found", 3.0),
                ("database=country,result=found", 3.0)
            ]
        );
        drop(release);
        for reply in replies {
            let _ = reply.recv_timeout(WAIT).unwrap();
        }
    });
}
