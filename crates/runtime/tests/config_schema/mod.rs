// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The config's JSON Schema, `crates/runtime/schema/foulwaf.schema.json`, against what the runtime loads (D263).

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::path::Path;

use foulwaf_runtime::Config;
use regex::Regex;
use serde_json::Value;

use crate::schema::errors_in;

const CONFIG: &str = include_str!("../../schema/foulwaf.schema.json");

/// What the loader says against `yaml`.
fn refusal(yaml: &str) -> Option<String> {
    let loaded = Config::from_yaml(yaml, Path::new("/etc/foulwaf/foulwaf.yaml"));
    loaded.err().map(|error| error.to_string())
}

/// The places where `yaml` breaks the schema. It is read as the loader reads it: only `true` and `false` are booleans.
fn broken(yaml: &str) -> Vec<String> {
    let options = serde_saphyr::options! { strict_booleans: true };
    let value: Value = serde_saphyr::from_str_with_options(yaml, options).expect("YAML");
    errors_in(CONFIG, &value)
}

/// Whatever the loader takes, the schema takes: an editor marks no config that works.
#[test]
fn the_schema_takes_the_configs_that_load() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut loaded = BTreeSet::new();
    for dir in ["apps/spoa", "e2e", "fuzz/seeds/runtime_config"] {
        for entry in fs::read_dir(root.join(dir)).expect("the directory is read") {
            let path = entry.expect("an entry").path();
            if path.extension().is_none_or(|extension| extension != "yaml") {
                continue;
            }
            let yaml = fs::read_to_string(&path).expect("the file is read");
            if refusal(&yaml).is_none() {
                assert_eq!(broken(&yaml), Vec::<String>::new(), "{}", path.display());
                loaded.extend(path.file_name().map(ToOwned::to_owned));
            }
        }
    }
    for name in [
        "foulwaf.example.yaml",
        "foulwaf.yaml",
        "routes.yaml",
        "lists.yaml",
    ] {
        assert!(loaded.contains(OsStr::new(name)), "{name}: {loaded:?}");
    }
}

/// A config with `key: value` at the top level.
fn top(line: &str) -> String {
    format!("bind: 127.0.0.1:9000\n{line}\n")
}

fn source(source: &str) -> String {
    top(&format!("lists: [{{name: l, sources: [{source}]}}]"))
}

/// A config whose one route has the `match` `conditions`.
fn route(conditions: &str) -> String {
    top(&format!(
        "applications: [{{name: a}}]\ngeo: {{country: c.mmdb, asn: a.mmdb}}\nlists: [{{name: l, sources: [{{file: f}}]}}]\nroutes: [{{name: r, application: a, match: {conditions}}}]"
    ))
}

fn deny(block: &str) -> String {
    top(&format!(
        "geo: {{country: c.mmdb, asn: a.mmdb}}\nlists: [{{name: l, sources: [{{file: f}}]}}]\ndeny: {block}"
    ))
}

#[test]
fn both_take_each_form_of_a_value() {
    for yaml in [
        "bind: unix:///run/foulwaf.sock".to_owned(),
        "bind: tcp://0.0.0.0:9000".to_owned(),
        "bind: '[::1]:9000'".to_owned(),
        top("log_level: warning"),
        top("log_file: /dev/stdout"),
        top("applications: [{name: a, transaction_ttl_ms: 60000, log_level: info}]"),
        top("applications: [{name: a, allow: {}, deny: {}, on_timeout: pass, audit: all}]"),
        top("tracing: {otlp_endpoint: 'http://otel:4318', sample_ratio: 1, slow: 1s}"),
        top("tracing: {otlp_endpoint: 'http://otel:4318/a@b'}"),
        top("metrics: {bind: '[::]:9100', rule_profile: {endpoint: true}}"),
        top("reload: {check_interval: 007m}"),
        top("lists: [{name: l, sources: [{file: f}], min_prefix: {ipv4: 0, ipv6: 128}}]"),
        source("{file: f, format: text}"),
        source("{file: f, format: jsonl, field: ip}"),
        source(
            "{http: 'https://a.example/x?y=@', interval: 1h, max_bytes: 1, ca_file: c, format: jsonl, field: ''}",
        ),
        source(
            "{crowdsec: 'HTTP://lapi:8080/a/', api_key_file: k, interval: 1s, full_interval: 1m}",
        ),
        route("{}"),
        route("{host: {exact: a.example}, path: [{prefix: /a}, {exact: /b}], query: {regex: ''}}"),
        route("{host: [{suffix: example.com}, {regex: '^a'}, {exact: '[::1]'}]}"),
        route("{method: GET, proto: [HTTP/1.1], server_port: [443, 8443], client_list: l}"),
        route("{header: [{name: a, present: true}, {name: a, exact: ''}, {name: a, regex: b}]}"),
        route("{client: 192.0.2.0/24, server: ['2001:db8::/32']}"),
        route("{country: {in: fr}, asn: {not_in: [64496, unknown]}}"),
        deny("{lists: l}"),
        deny("{lists: [l], log_only: true}"),
        deny("{country: {not_in: [NO, unknown]}, log_only: false}"),
    ] {
        assert_eq!(refusal(&yaml), None, "{yaml}");
        assert_eq!(broken(&yaml), Vec::<String>::new(), "{yaml}");
    }
}

#[test]
fn both_refuse_a_bad_value() {
    for yaml in [
        "log_level: info".to_owned(),
        "bind: localhost:9000".to_owned(),
        "bind: unix://run/a".to_owned(),
        top("log_filter: ''"),
        top("workers: 0"),
        top("queue_size: 0"),
        top("max_in_flight: 65536"),
        top("max_connections: 65536"),
        top("queue_timeout: 200"),
        top("queue_timeout: 0s"),
        top("queue_timeout: 1.5s"),
        top("audit_log: ''"),
        top("audit_redact: ['']"),
        top("audit_redact: cookie"),
        top("applications: [{directives: ''}]"),
        top("applications: [{name: ''}]"),
        top("applications: [{file: ''}]"),
        top("applications: [{file: a.yaml, name: a}]"),
        top("metrics: {bind: localhost:9100}"),
        top("tracing: {}"),
        top("tracing: {otlp_endpoint: 'https://otel'}"),
        top("tracing: {otlp_endpoint: 'http://u@otel'}"),
        top("tracing: {otlp_endpoint: 'http://otel', sample_ratio: 1.1}"),
        top("geo: {asn: ''}"),
        top("lists: [{name: l, sources: []}]"),
        top("lists: [{name: '', sources: [{file: f}]}]"),
        top("lists: [{name: l, sources: [{file: f}], min_prefix: {ipv4: 33}}]"),
        top("lists: [{name: l, sources: [{file: f}], min_prefix: {ipv6: 129}}]"),
        source("{}"),
        source("{file: f, http: 'https://a'}"),
        source("{file: f, interval: 1h}"),
        source("{file: f, format: jsonl}"),
        source("{file: f, field: ip}"),
        source("{file: f, format: text, field: ip}"),
        source("{http: 'http://a.example'}"),
        source("{http: 'https://a.example/#a'}"),
        source("{http: 'https://a@b.example'}"),
        source("{http: 'https://a.example', max_bytes: 0}"),
        source("{http: 'https://a.example', ca_file: ''}"),
        source("{http: 'https://a.example', api_key_file: k}"),
        source("{crowdsec: 'http://lapi'}"),
        source("{crowdsec: 'http://lapi', api_key_file: ''}"),
        source("{crowdsec: 'https://lapi', api_key_file: k}"),
        source("{crowdsec: 'http://lapi', api_key_file: k, format: text}"),
        top("applications: [{name: a}]\nroutes: [{name: r, application: a}]"),
        top("applications: [{name: a}]\nroutes: [{name: r, match: {}}]"),
        top("applications: [{name: a}]\nroutes: [{name: '', application: a, match: {}}]"),
        route("{host: []}"),
        route("{host: {exact: A.example}}"),
        route("{host: {suffix: .example.com}}"),
        route("{host: {exact: a, suffix: b}}"),
        route("{path: {exact: ''}}"),
        route("{path: {prefix: '/a?b'}}"),
        route("{method: ''}"),
        route("{server_port: 0}"),
        route("{server_port: 65536}"),
        route("{client: []}"),
        route("{client_list: []}"),
        route("{header: {name: a}}"),
        route("{header: {name: '', present: true}}"),
        route("{header: {name: a, present: false}}"),
        route("{header: {name: a, exact: b, regex: c}}"),
        route("{country: {}}"),
        route("{country: {in: FR, not_in: SE}}"),
        route("{country: {in: FRA}}"),
        route("{country: {in: []}}"),
        route("{asn: {in: AS64496}}"),
        route("{asn: {in: '64496'}}"),
        route("{asn: {in: 4294967296}}"),
        deny("{lists: []}"),
        deny("{log_only: true}"),
        deny("{lists: l, log_only: yes}"),
    ] {
        assert!(refusal(&yaml).is_some(), "the loader takes {yaml}");
        assert!(!broken(&yaml).is_empty(), "the schema takes {yaml}");
    }
}

/// The names that the loader says it expects in place of the `zz` of `yaml`.
fn expected(yaml: &str) -> BTreeSet<String> {
    let refusal = refusal(yaml).expect("`zz` is refused");
    let names = refusal
        .lines()
        .next()
        .and_then(|line| line.split_once("`zz`, expected "))
        .map(|(_, names)| names.to_owned())
        .expect("the names that are expected");
    let name = Regex::new("`([^`]+)`").expect("a regex");
    name.captures_iter(&names)
        .map(|found| found[1].to_owned())
        .collect()
}

/// Each object and each choice of the schema has the names of the loader: a key added to one alone fails here.
#[test]
fn the_schema_has_the_names_of_the_loader() {
    let schema: Value = serde_json::from_str(CONFIG).expect("the schema is JSON");
    for (yaml, places) in [
        (top("zz: 1"), &["/properties"][..]),
        (
            top("applications: [{zz: 1}]"),
            &[
                "/$defs/application/properties",
                "/$defs/application_file/properties",
            ],
        ),
        (top("lists: [{zz: 1}]"), &["/$defs/list/properties"]),
        (
            source("{zz: 1}"),
            &[
                "/$defs/file_source/properties",
                "/$defs/http_source/properties",
                "/$defs/crowdsec_source/properties",
            ],
        ),
        (
            top("lists: [{name: l, sources: [{file: f}], min_prefix: {zz: 1}}]"),
            &["/$defs/list/properties/min_prefix/properties"],
        ),
        (top("allow: {zz: 1}"), &["/$defs/allow/properties"]),
        (deny("{zz: 1}"), &["/$defs/deny/properties"]),
        (top("routes: [{zz: 1}]"), &["/$defs/route/properties"]),
        (route("{zz: 1}"), &["/$defs/match/properties"]),
        (route("{host: {zz: a}}"), &["/$defs/host/properties"]),
        (route("{path: {zz: a}}"), &["/$defs/path_test/properties"]),
        (route("{query: {zz: a}}"), &["/$defs/query/properties"]),
        (route("{header: {zz: a}}"), &["/$defs/header/properties"]),
        (route("{country: {zz: a}}"), &["/$defs/country/properties"]),
        (route("{asn: {zz: a}}"), &["/$defs/asn/properties"]),
        (top("geo: {zz: 1}"), &["/$defs/geo/properties"]),
        (top("metrics: {zz: 1}"), &["/$defs/metrics/properties"]),
        (
            top("metrics: {rule_profile: {zz: 1}}"),
            &["/$defs/metrics/properties/rule_profile/properties"],
        ),
        (top("reload: {zz: 1}"), &["/properties/reload/properties"]),
        (top("tracing: {zz: 1}"), &["/$defs/tracing/properties"]),
        (top("log_level: zz"), &["/properties/log_level/enum"]),
        (top("log_format: zz"), &["/properties/log_format/enum"]),
        (top("on_timeout: zz"), &["/$defs/on_timeout/enum"]),
        (top("audit: zz"), &["/$defs/audit/enum"]),
        (source("{file: f, format: zz}"), &["/$defs/format/enum"]),
    ] {
        let written: BTreeSet<String> = places
            .iter()
            .flat_map(|place| match schema.pointer(place) {
                Some(Value::Object(properties)) => properties.keys().cloned().collect(),
                Some(Value::Array(names)) => names
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
                _ => Vec::new(),
            })
            .collect();
        assert_eq!(written, expected(&yaml), "{places:?}");
    }
}
