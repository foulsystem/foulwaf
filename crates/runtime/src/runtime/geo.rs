//! Where the audit records say a client is, what each lookup counts, and what a reload does to both (D234, D248).

use std::cell::Cell;
use std::collections::BTreeMap;
use std::path::Path;

use metrics::with_local_recorder;
use serde_json::{Value, json};

use super::access::Broken;
use super::routes::{WAIT, get, write};
use super::*;
use crate::pool::Reply;
use crate::testmetrics::Recorded;

/// In the Country test database, and not in the ASN one.
const LONDON: &str = "81.2.69.142";

/// In both test databases.
const LINKOPING: &str = "89.160.20.112";

/// In the ASN test database, and not in the Country one.
const GOOGLE: &str = "1.0.0.1";

/// Copies the test database `name` of `crates/geoip` to `to`.
fn copy(name: &str, to: &Path) {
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
struct Setup {
    dir: tempfile::TempDir,
}

const BOTH: &str = "geo: {country: country.mmdb, asn: asn.mmdb}\n";

impl Setup {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        copy(
            "GeoLite2-Country-Test.mmdb",
            &dir.path().join("country.mmdb"),
        );
        copy("GeoLite2-ASN-Test.mmdb", &dir.path().join("asn.mmdb"));
        Self { dir }
    }

    /// Writes the config of `text`, whose application denies `x=bad`.
    fn write(&self, text: &str) -> std::path::PathBuf {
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

    fn start(&self, text: &str) -> Runtime {
        Runtime::start(ConfigFile::read(&self.write(text)).unwrap()).unwrap()
    }

    fn log(&self) -> std::path::PathBuf {
        self.dir.path().join("audit.jsonl")
    }

    /// The `request.client` of each record of `runtime`, which it stops.
    fn clients(&self, runtime: Runtime) -> Vec<Value> {
        drop(runtime); // the writer ends once it has written what is queued
        std::fs::read_to_string(self.log())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .map(|record| record["request"]["client"].clone())
            .collect()
    }
}

/// Submits a request of `client` for `uri`, and waits for its answer, which is no failure.
fn submit(runtime: &Runtime, client: &str, uri: &str) -> crate::Summary {
    let mut request = get(None, uri);
    request.connection.client_addr = client.parse().unwrap();
    runtime
        .submit(request)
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

/// D40: the request alone fails, not the integration's thread, which is this one.
#[test]
fn a_panic_in_a_lookup_fails_that_request_alone() {
    let setup = Setup::new();
    let runtime = setup.start(BOTH);
    let broken = Broken {
        breaks: |key| key.name() == "foulwaf_geo_lookups_total",
        broke: Cell::new(false),
    };
    let submitted = with_local_recorder(&broken, || runtime.submit(get(None, "/")));
    assert!(broken.broke.get());
    let answer = submitted.reply.try_recv().unwrap();
    assert!(matches!(answer, Err(Failure::Panicked)), "{answer:?}");
    assert_eq!(submitted.location, Location::default());
    assert_eq!(runtime.stats().panics, 1);
    assert!(submit(&runtime, LONDON, "/?x=bad").denial.is_some());
}

/// D249: the reply of a request that a list denies has no location, which its record has; that of a request that fails
/// after its lookup has it.
#[test]
fn a_list_s_deny_alone_keeps_the_location_from_the_reply() {
    for (block, denied) in [("allow", false), ("deny", true)] {
        let setup = Setup::new();
        write(&setup.dir.path().join("list"), &format!("{LINKOPING}\n"));
        let lists = "lists: [{name: listed, sources: [{file: list}]}]\n";
        let runtime = setup.start(&format!(
            "audit: all\n{BOTH}{lists}{block}: {{lists: [listed]}}\n"
        ));
        let submit = || {
            let mut request = get(None, "/");
            request.connection.client_addr = LINKOPING.parse().unwrap();
            let submitted = runtime.submit(request);
            assert_eq!(submitted.location == Location::default(), denied, "{block}");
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

/// A text that is not UTF-8 breaks the record of `GOOGLE` in the ASN database, and no other.
#[test]
fn a_corrupt_record_is_counted_and_costs_the_request_the_fields_of_its_database_alone() {
    let setup = Setup::new();
    let path = setup.dir.path().join("asn.mmdb");
    let mut bytes = std::fs::read(&path).unwrap();
    let name = b"Google Inc.";
    let at = bytes.windows(name.len()).position(|part| part == name);
    bytes[at.unwrap()] = 0xff;
    std::fs::write(&path, bytes).unwrap();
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
