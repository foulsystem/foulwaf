// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A check of a JSON value against a JSON Schema of `crates/runtime/schema/`: the audit record's, or the config's (D263).
//!
//! It knows the keywords of JSON Schema 2020-12 these use, as the specification defines them
//! (<https://json-schema.org/draft/2020-12/json-schema-validation>), and refuses a schema that uses any other: a
//! keyword it would skip cannot pass a line it should fail.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::net::IpAddr;

use regex::Regex;
use serde_json::{Map, Value};

/// The schema, as published.
pub(crate) const RECORD: &str = include_str!("../../schema/audit-record-v1.json");

/// The keywords this check knows.
const KNOWN: [&str; 26] = [
    "$schema",
    "$id",
    "$defs",
    "$ref",
    "title",
    "description",
    "type",
    "const",
    "enum",
    "minimum",
    "maximum",
    "pattern",
    "format",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "minLength",
    "minProperties",
    "maxProperties",
    "oneOf",
    "anyOf",
    // These two say something to a reader and nothing of a value.
    "default",
    "deprecated",
];

/// The places where `value` breaks the record's schema; empty when it holds to it.
pub(crate) fn errors(value: &Value) -> Vec<String> {
    errors_in(RECORD, value)
}

/// The places where `value` breaks `schema`.
pub(crate) fn errors_in(schema: &str, value: &Value) -> Vec<String> {
    let schema: Value = serde_json::from_str(schema).expect("the schema is JSON");
    let mut errors = Vec::new();
    check(&schema, &schema, value, "$", &mut errors);
    errors
}

fn check(root: &Value, schema: &Value, value: &Value, at: &str, errors: &mut Vec<String>) {
    let Some(schema) = schema.as_object() else {
        // `false`, which refuses every value.
        assert_eq!(schema, &Value::Bool(false), "{at}: no schema");
        errors.push(format!("{at}: refused, got {value}"));
        return;
    };
    for keyword in schema.keys() {
        assert!(
            KNOWN.contains(&keyword.as_str()),
            "{at}: the check does not know the keyword {keyword}"
        );
    }
    if let Some(Value::String(reference)) = schema.get("$ref") {
        let name = reference.strip_prefix("#/$defs/");
        assert!(
            name.is_some(),
            "{at}: a reference out of $defs: {reference}"
        );
        check(
            root,
            &root["$defs"][name.unwrap_or_default()],
            value,
            at,
            errors,
        );
    }
    let mut fail = |message: String| errors.push(format!("{at}: {message}, got {value}"));
    if let Some(expected) = schema.get("type").and_then(Value::as_str) {
        let holds = match expected {
            "object" => value.is_object(),
            "array" => value.is_array(),
            "string" => value.is_string(),
            "integer" => value.is_i64() || value.is_u64(),
            "boolean" => value.is_boolean(),
            "number" => value.is_number(),
            other => {
                fail(format!("the check does not know the type {other}"));
                return;
            }
        };
        if !holds {
            fail(format!("not of type {expected}"));
            return;
        }
    }
    check_scalar(schema, value, &mut fail);
    let holding = |choices: &[Value]| {
        let holds = |choice: &&Value| {
            let mut inner = Vec::new();
            check(root, choice, value, at, &mut inner);
            inner.is_empty()
        };
        choices.iter().filter(holds).count()
    };
    if let Some(Value::Array(choices)) = schema.get("oneOf") {
        let holding = holding(choices);
        if holding != 1 {
            fail(format!("holds to {holding} of the oneOf choices, not one"));
        }
    }
    if let Some(Value::Array(choices)) = schema.get("anyOf")
        && holding(choices) == 0
    {
        fail("holds to none of the anyOf choices".to_owned());
    }
    if let Some(object) = value.as_object() {
        check_object(root, schema, object, at, errors);
    }
    if let Some(items) = value.as_array() {
        let length = items.len() as u64;
        if schema
            .get("minItems")
            .and_then(Value::as_u64)
            .is_some_and(|minimum| length < minimum)
        {
            errors.push(format!("{at}: fewer items than minItems"));
        }
        if schema
            .get("maxItems")
            .and_then(Value::as_u64)
            .is_some_and(|maximum| length > maximum)
        {
            errors.push(format!("{at}: more items than maxItems"));
        }
        if let Some(item) = schema.get("items") {
            for (index, value) in items.iter().enumerate() {
                check(root, item, value, &format!("{at}[{index}]"), errors);
            }
        }
    }
}

/// `const`, `enum`, `minimum`, `maximum`, `pattern` and `format`.
fn check_scalar(schema: &Map<String, Value>, value: &Value, fail: &mut impl FnMut(String)) {
    if let Some(expected) = schema.get("const")
        && value != expected
    {
        fail(format!("not {expected}"));
    }
    if let Some(Value::Array(allowed)) = schema.get("enum")
        && !allowed.contains(value)
    {
        fail(format!("not one of {allowed:?}"));
    }
    if let Some(number) = value.as_f64() {
        if schema
            .get("minimum")
            .and_then(Value::as_f64)
            .is_some_and(|minimum| number < minimum)
        {
            fail("below the minimum".to_owned());
        }
        if schema
            .get("maximum")
            .and_then(Value::as_f64)
            .is_some_and(|maximum| number > maximum)
        {
            fail("above the maximum".to_owned());
        }
    }
    if let Some(text) = value.as_str() {
        if schema
            .get("minLength")
            .and_then(Value::as_u64)
            .is_some_and(|minimum| (text.chars().count() as u64) < minimum)
        {
            fail("shorter than minLength".to_owned());
        }
        if let Some(pattern) = schema.get("pattern").and_then(Value::as_str)
            && !Regex::new(pattern)
                .expect("the pattern compiles")
                .is_match(text)
        {
            fail(format!("does not match {pattern}"));
        }
        match schema.get("format").and_then(Value::as_str) {
            Some("ip") if text.parse::<IpAddr>().is_err() => fail("not an IP address".to_owned()),
            Some("ip") | None => {}
            Some(other) => fail(format!("the check does not know the format {other}")),
        }
    }
}

fn check_object(
    root: &Value,
    schema: &Map<String, Value>,
    object: &Map<String, Value>,
    at: &str,
    errors: &mut Vec<String>,
) {
    let empty = Map::new();
    let properties = schema
        .get("properties")
        .and_then(Value::as_object)
        .unwrap_or(&empty);
    for required in schema
        .get("required")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let name = required.as_str().expect("a required name is a string");
        if !object.contains_key(name) {
            errors.push(format!("{at}: {name} is missing"));
        }
    }
    let count = object.len() as u64;
    let bound = |keyword: &str| schema.get(keyword).and_then(Value::as_u64);
    if bound("minProperties").is_some_and(|minimum| count < minimum)
        || bound("maxProperties").is_some_and(|maximum| count > maximum)
    {
        errors.push(format!("{at}: {count} properties"));
    }
    for (name, value) in object {
        let place = format!("{at}.{name}");
        match properties.get(name) {
            Some(property) => check(root, property, value, &place, errors),
            None if schema.get("additionalProperties") == Some(&Value::Bool(false)) => {
                errors.push(format!("{place}: not a property the schema allows"));
            }
            None => {}
        }
    }
}

/// A record that holds to the schema, with every field that has a check of its own.
fn valid() -> Value {
    serde_json::json!({
        "v": 1,
        "ts": "2023-11-14T22:13:20.001Z",
        "sha256": "0".repeat(64),
        "id": "a",
        "application": "main",
        "access": {"action": "would_deny", "list": "office"},
        "reasons": ["relevant", "slow", "access"],
        "cut": true,
        "request": {
            "client": {
                "address": "192.0.2.1",
                "port": 1,
                "geo": {"continent": "EU", "country": "GB", "registered_country": "US", "asn": 1, "as_org": "a"},
            },
            "server": {"address": "::1", "port": 443},
            "method": "GET",
            "uri": {"base64": "Lz9xPf8i"},
            "proto": "HTTP/1.1",
            "headers": [["Host", "a"]],
            "headers_omitted": 1,
            "body_len": 0,
        },
        "verdict": {
            "action": "pass",
            "blocking_score": 0,
            "detection_score": 0,
            "rules": [{"id": 1, "severity": "CRITICAL", "msg": "", "data": "", "tags": [], "matches": [{"variable": "ARGS:a", "value": "b"}], "matches_omitted": 1}],
            "rules_omitted": 1,
        },
        "queue_us": 0,
        "eval_us": 0,
        "phases_us": {"request_headers": 0, "request_body": 0, "logging": 0},
    })
}

/// The check fails what breaks the schema, so it can pass what holds to it.
#[test]
fn the_check_fails_what_breaks_the_schema() {
    let valid = valid();
    assert_eq!(errors(&valid), Vec::<String>::new());
    for (pointer, broken) in [
        ("/v", serde_json::json!(2)),
        ("/ts", serde_json::json!("2023-11-14 22:13:20")),
        ("/sha256", serde_json::json!("h")),
        ("/request/client/address", serde_json::json!("localhost")),
        ("/request/client/port", serde_json::json!(65_536)),
        ("/request/client/geo/continent", serde_json::json!("Europe")),
        ("/request/client/geo/country", serde_json::json!(null)),
        (
            "/request/client/geo/registered_country",
            serde_json::json!("U1"),
        ),
        ("/request/client/geo/asn", serde_json::json!("1")),
        (
            "/request/client/geo/as_org",
            serde_json::json!({"base64": "Zg=="}),
        ),
        ("/request/uri", serde_json::json!({"base64": "%%%"})),
        (
            "/request/uri",
            serde_json::json!({"base64": "Zg==", "text": "f"}),
        ),
        ("/request/headers/0", serde_json::json!(["Host"])),
        ("/verdict/action", serde_json::json!("drop")),
        ("/verdict/rules/0/id", serde_json::json!(-1)),
        ("/verdict/rules/0/severity", serde_json::json!("critical")),
        ("/verdict/rules/0/matches/0/value", serde_json::json!(1)),
        ("/eval_us", serde_json::json!("1")),
        ("/reasons", serde_json::json!([])),
        ("/reasons/1", serde_json::json!("all")),
        (
            "/reasons",
            serde_json::json!(["relevant", "slow", "access", "slow"]),
        ),
        ("/access/action", serde_json::json!("pass")),
        ("/access/list", serde_json::json!(1)),
        ("/access", serde_json::json!({"list": "office"})),
        ("/phases_us/logging", serde_json::json!(-1)),
        ("/cut", serde_json::json!(false)),
        ("/request/headers_omitted", serde_json::json!(0)),
        ("/verdict/rules_omitted", serde_json::json!(0)),
        ("/verdict/rules/0/matches_omitted", serde_json::json!(0)),
        (
            "/verdict/rules/0/matches",
            serde_json::json!(vec![
                serde_json::json!({"variable": "ARGS:a", "value": "b"});
                17
            ]),
        ),
    ] {
        let mut record = valid.clone();
        *record.pointer_mut(pointer).expect("the place exists") = broken;
        assert!(!errors(&record).is_empty(), "{pointer}");
    }
    for (object, extra) in [
        ("", "route"),
        ("/request", "body"),
        ("/request/client", "country"),
        ("/request/server", "geo"),
        ("/request/client/geo", "city"),
        ("/verdict", "reason"),
        ("/phases_us", "queue"),
        ("/access", "by"),
    ] {
        let mut record = valid.clone();
        record
            .pointer_mut(object)
            .and_then(Value::as_object_mut)
            .expect("an object")
            .insert(extra.to_owned(), Value::Null);
        assert!(!errors(&record).is_empty(), "{object}/{extra}");
    }
    let mut record = valid;
    record.as_object_mut().expect("an object").remove("verdict");
    assert!(!errors(&record).is_empty(), "verdict is required");
}

/// D240, D250: one of the three, and no more; no value is `null`.
#[test]
fn an_access_says_the_list_the_country_or_the_as_number_that_answered() {
    let errors_of = |access| {
        let mut record = valid();
        record["access"] = access;
        errors(&record)
    };
    for access in [
        serde_json::json!({"action": "deny", "country": "SE"}),
        serde_json::json!({"action": "deny", "country": null}),
        serde_json::json!({"action": "allow", "asn": 64_496}),
        serde_json::json!({"action": "allow", "asn": null}),
    ] {
        assert_eq!(errors_of(access), Vec::<String>::new());
    }
    for access in [
        serde_json::json!({"action": "deny"}),
        serde_json::json!({"action": "deny", "list": "office", "country": "SE"}),
        serde_json::json!({"action": "deny", "country": "SE", "asn": 1}),
        serde_json::json!({"action": "deny", "country": "unknown"}),
        serde_json::json!({"action": "deny", "asn": "64496"}),
    ] {
        assert!(!errors_of(access.clone()).is_empty(), "{access}");
    }
}
