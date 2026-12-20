//! The flattening against what Coraza gives, case by case. The oracle differential (`state/body/parity.rs`) covers
//! the rest; these are the shapes `json_test.go` of Coraza and the walk of `gjson` make worth a name.

use std::fmt::Write as _;
use std::num::NonZeroUsize;
use std::time::Instant;

use super::{Error, Limits, Outcome, flatten};
use crate::deadline::{Deadline, STEPS};

fn limit(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).unwrap_or(NonZeroUsize::MIN)
}

fn run_with(body: &[u8], depth: usize, arguments: usize) -> (Vec<(String, String)>, Outcome) {
    let mut entries = Vec::new();
    let outcome = flatten(
        body,
        Limits {
            depth: limit(depth),
            arguments: limit(arguments),
        },
        &mut Deadline::new(None),
        |name, value| {
            entries.push((
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(&value).into_owned(),
            ));
        },
    );
    (entries, outcome)
}

fn run(body: &str) -> (Vec<(String, String)>, Outcome) {
    run_with(body.as_bytes(), 1024, 1000)
}

fn pairs(entries: &[(&str, &str)]) -> Vec<(String, String)> {
    entries
        .iter()
        .map(|&(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

fn valid(entries: &[(&str, &str)]) -> (Vec<(String, String)>, Outcome) {
    (pairs(entries), Outcome::default())
}

fn invalid(entries: &[(&str, &str)]) -> (Vec<(String, String)>, Outcome) {
    (
        pairs(entries),
        Outcome {
            truncated: false,
            error: Some(Error::Invalid),
        },
    )
}

#[test]
fn an_object_flattens_to_dotted_names() {
    assert_eq!(
        run(r#"{"data":{"name":"John","age":30},"items":[1,2,3]}"#),
        valid(&[
            ("json.data.name", "John"),
            ("json.data.age", "30"),
            ("json.items.0", "1"),
            ("json.items.1", "2"),
            ("json.items.2", "3"),
            ("json.items", "3"),
        ])
    );
}

#[test]
fn an_array_adds_its_length_after_its_elements() {
    assert_eq!(
        run(r#"[{"a":[1,{"b":null}]},[]]"#),
        valid(&[
            ("json.0.a.0", "1"),
            ("json.0.a.1.b", ""),
            ("json.0.a", "2"),
            ("json", "2"),
        ])
    );
}

#[test]
fn tokens_keep_their_text() {
    assert_eq!(
        run(r#"{"a":1.50e3,"b":true,"c":false,"d":null,"e":-0,"f":"x\u00e9\ud83d\ude00\n"}"#),
        valid(&[
            ("json.a", "1.50e3"),
            ("json.b", "true"),
            ("json.c", "false"),
            ("json.d", ""),
            ("json.e", "-0"),
            ("json.f", "xé😀\n"),
        ])
    );
}

#[test]
fn a_name_used_twice_and_a_dotted_name_each_add_an_entry() {
    assert_eq!(
        run(r#"{"a":{"b":1},"a.b":2,"a":3}"#),
        valid(&[("json.a.b", "1"), ("json.a.b", "2"), ("json.a", "3")])
    );
}

#[test]
fn a_root_that_is_no_container_is_one_element() {
    assert_eq!(run("5"), valid(&[("json.0", "5"), ("json", "1")]));
    assert_eq!(
        run("  \"a\\n\""),
        valid(&[("json.0", "a\n"), ("json", "1")])
    );
    assert_eq!(run("null"), valid(&[("json.0", ""), ("json", "1")]));
    // `nan` is a number, whose text a rule sees; only `nu` makes a `null`.
    assert_eq!(run("nan").0, pairs(&[("json.0", "nan"), ("json", "1")]));
}

#[test]
fn an_empty_container_and_an_empty_body_add_nothing() {
    assert_eq!(run("{}"), valid(&[]));
    assert_eq!(run("[]"), valid(&[]));
    assert_eq!(run("").1.error, Some(Error::Invalid));
    assert_eq!(run("  ").0, pairs(&[]));
}

#[test]
fn a_cut_body_gives_what_came_and_is_invalid() {
    assert_eq!(run(r#"{"a":1"#), invalid(&[("json.a", "1")]));
    assert_eq!(
        run(r#"{"a":[1,2"#),
        invalid(&[("json.a.0", "1"), ("json.a.1", "2"), ("json.a", "2")])
    );
}

#[test]
fn text_after_the_root_closes_is_read_as_more_members() {
    // `ForEach` of the root runs to the end of the body, not to the matching `}`.
    assert_eq!(
        run(r#"{"a":1}"b":2"#),
        invalid(&[("json.a", "1"), ("json.b", "2")])
    );
}

#[test]
fn the_byte_after_a_value_is_stepped_over() {
    // After a string the loop skips the byte that follows the closing quote: here the `"` that opens `b`.
    assert_eq!(run(r#"{"a":"x""b":1}"#).1.error, Some(Error::Invalid));
}

#[test]
fn unescape_stops_at_what_it_does_not_know() {
    assert_eq!(run(r#"{"a":"x\qy"}"#).0, pairs(&[("json.a", "x")]));
    assert_eq!(run(r#"{"a":"\u12G4z"}"#).0, pairs(&[("json.a", "\0z")]));
    assert_eq!(
        run(r#"{"a":"\ud800\u0041"}"#).0,
        pairs(&[("json.a", "\u{fffd}")])
    );
    assert_eq!(run(r#"{"a":"\ud800"}"#).0, pairs(&[("json.a", "\u{fffd}")]));
}

#[test]
fn the_validator_is_rfc_8259() {
    for good in [
        "0",
        "-1.5e+3",
        r#""\u00Ff""#,
        "[ ]",
        "{ }",
        r#"{"a" : [ true , null ] }"#,
        "\t[1]\r\n",
    ] {
        assert_eq!(run(good).1.error, None, "{good}");
    }
    for bad in [
        "01",
        "1.",
        ".5",
        "-",
        "[1,]",
        "{\"a\":1,}",
        "[1 2]",
        "{a:1}",
        "\"\t\"",
        "tru",
        "nulll",
        "[",
        "\u{feff}{}",
        "{}x",
        "{}{}",
    ] {
        assert_eq!(run(bad).1.error, Some(Error::Invalid), "{bad:?}");
    }
}

#[test]
fn nesting_past_the_limit_fails_whether_or_not_the_walk_got_there() {
    let recursion = Some(Error::Recursion);
    // The walk meets the third container with nothing left.
    assert_eq!(
        run_with(br#"{"a":{"b":{"c":1}}}"#, 2, 1000).1.error,
        recursion
    );
    assert_eq!(run_with(br#"{"a":{"b":{"c":1}}}"#, 3, 1000).1.error, None);
    // The walk stops at the argument limit before the deep tail, and the count finds it.
    let (entries, outcome) = run_with(b"[1,2,[[[3]]]]", 2, 1);
    assert_eq!(entries, pairs(&[("json.0", "1")]));
    assert_eq!(
        outcome,
        Outcome {
            truncated: true,
            error: Some(Error::Recursion)
        }
    );
}

#[test]
fn a_body_nested_a_million_deep_costs_no_stack() {
    let body = "[".repeat(1_000_000);
    let (_, outcome) = run_with(body.as_bytes(), 1024, 1000);
    assert_eq!(outcome.error, Some(Error::Recursion));
    // Under the limit the validator is the only deep reader.
    let deep = format!("{}{}", "[".repeat(1000), "]".repeat(1000));
    // Its length entries are what outgrow the byte budget; the walk and the validator both get through.
    let error = run(&deep).1.error;
    assert!(
        !matches!(error, Some(Error::Recursion | Error::Invalid)),
        "{error:?}"
    );
}

#[test]
fn the_argument_limit_cuts_the_walk_and_flags_it() {
    let (entries, outcome) = run_with(br#"{"a":1,"b":2,"c":3}"#, 1024, 2);
    assert_eq!(entries, pairs(&[("json.a", "1"), ("json.b", "2")]));
    assert_eq!(
        outcome,
        Outcome {
            truncated: true,
            error: None
        }
    );
}

#[test]
fn a_cut_array_has_no_length_and_the_lengths_count_apart() {
    let (entries, outcome) = run_with(b"[1,2,3]", 1024, 2);
    assert_eq!(entries, pairs(&[("json.0", "1"), ("json.1", "2")]));
    assert!(outcome.truncated);
    // The lengths have a count of their own: here two leaves, then two lengths that fill it, and the root's is cut.
    let (entries, outcome) = run_with(b"[[1],[2]]", 1024, 2);
    assert_eq!(
        entries,
        pairs(&[
            ("json.0.0", "1"),
            ("json.0", "1"),
            ("json.1.0", "2"),
            ("json.1", "1"),
        ])
    );
    assert!(outcome.truncated);
}

#[test]
fn the_flattened_form_has_a_byte_budget() {
    // Fifty levels of long names, then leaves: each leaf repeats the path, and a few outgrow the 4096-byte floor.
    let mut body = String::new();
    for _ in 0..50 {
        write!(body, r#"{{"{}":"#, "k".repeat(20)).unwrap_or_default();
    }
    body.push('{');
    for i in 0..200 {
        write!(body, r#""{i}":1,"#).unwrap_or_default();
    }
    body.push_str(r#""z":1}"#);
    body.push_str(&"}".repeat(50));
    let (entries, outcome) = run_with(body.as_bytes(), 1024, 1000);
    assert!(entries.len() > 1);
    assert!(matches!(outcome.error, Some(Error::Budget { .. })));
    assert_eq!(
        outcome.error.map(|e| e.to_string()),
        Some(format!(
            "flattened form exceeds the {} byte budget for a {} byte body",
            (body.len() * 8).max(4096),
            body.len()
        ))
    );
}

/// D85: the walk reads the clock once per batch of steps, so a deadline that passed ends it within one batch,
/// with no outcome: no failure, and no cut to report.
#[test]
fn a_passed_deadline_ends_the_walk_within_one_batch_of_steps() {
    let body = format!("[{}0]", "0,".repeat(STEPS * 4));
    let limits = Limits {
        depth: limit(1024),
        arguments: limit(STEPS * 8),
    };
    let mut deadline = Deadline::new(Some(Instant::now()));
    let mut emitted = 0_usize;
    let outcome = flatten(body.as_bytes(), limits, &mut deadline, |_, _| emitted += 1);
    assert!(deadline.passed());
    assert_eq!(outcome, Outcome::default());
    assert!(emitted <= STEPS, "{emitted} entries");
}

#[test]
fn a_hostile_slice_never_panics() {
    for body in [
        &b"{\"a\""[..],
        b"{\"a\":",
        b"{\"a\":\"",
        b"{\"a\":\"\\",
        b"[\"\\u",
        b"[\"\\ud800\\u",
        b"(((((",
        b"[1)",
        b"\xff\xfe",
        b"{\"\\ud83d\\ude00\":1}",
    ] {
        for end in 0..=body.len() {
            let _ = run_with(body.get(..end).unwrap_or_default(), 4, 3);
        }
    }
}
