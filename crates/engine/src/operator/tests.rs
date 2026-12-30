// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `Matcher::evaluate` and `Link::bind` on hand-built tables. The operators have their own tests, each
//! beside its code.

use std::sync::Arc;

use regex::bytes::Regex;

use super::expand::stub::{Stub, literal, template, tx};
use super::*;
use crate::compile::ir::{
    NumericOperator, Reading, RegexId, Rx, TemplateId, TextOperator, TransformationChainId,
};
use crate::compile::regexes::{Flavor, build};
use crate::seclang::Template;
use crate::transform::ValueId;

fn tables(templates: Vec<Template>, patterns: &[&str]) -> TableParts {
    TableParts {
        chains: Box::default(),
        templates: templates.into_boxed_slice(),
        regexes: patterns
            .iter()
            .map(|pattern| build(pattern, Flavor::Operator).expect("a valid pattern"))
            .collect::<Vec<Regex>>()
            .into_boxed_slice(),
    }
}

fn link(matcher: Matcher, negated: bool, capture: bool) -> Link {
    Link {
        targets: Box::default(),
        negated,
        matcher,
        transformations: TransformationChainId(0),
        multi_match: false,
        capture,
        effects: Box::default(),
    }
}

fn run(matcher: &Matcher, value: &[u8], tables: &TableParts, macros: &Stub) -> bool {
    let env = Env { tables, macros };
    matcher.evaluate(value, &env, &mut Scratch::default(), None)
}

fn numeric(operator: NumericOperator) -> Matcher {
    Matcher::Numeric {
        operator,
        operand: TemplateId(0),
    }
}

fn text(operator: TextOperator) -> Matcher {
    Matcher::Text {
        operator,
        operand: TemplateId(0),
    }
}

#[test]
fn a_numeric_operand_expands_its_macro() {
    let tables = tables(vec![template(vec![tx("limit")])], &[]);
    let macros = Stub::default().tx("limit", "5");
    let gt = numeric(NumericOperator::Gt);
    assert!(run(&gt, b"6", &tables, &macros));
    assert!(!run(&gt, b"5", &tables, &macros));
}

/// An unset macro is the empty string, which is 0.
#[test]
fn an_unset_numeric_operand_is_zero() {
    let tables = tables(vec![template(vec![tx("nope")])], &[]);
    let none = Stub::default();
    assert!(run(&numeric(NumericOperator::Eq), b"0", &tables, &none));
    assert!(run(&numeric(NumericOperator::Gt), b"1", &tables, &none));
    assert!(!run(&numeric(NumericOperator::Lt), b"0", &tables, &none));
}

#[test]
fn a_literal_operand_needs_no_macro_source() {
    let tables = tables(vec![template(vec![literal("GET HEAD POST")])], &[]);
    let none = Stub::default();
    assert!(run(&text(TextOperator::Within), b"HEAD", &tables, &none));
    assert!(!run(&text(TextOperator::Within), b"PUT", &tables, &none));
    assert!(!run(&text(TextOperator::Streq), b"GET", &tables, &none));
}

#[test]
fn a_text_operand_expands_its_macro() {
    let tables = tables(
        vec![template(vec![literal("/"), tx("base"), literal("/")])],
        &[],
    );
    let macros = Stub::default().tx("base", "admin");
    assert!(run(
        &text(TextOperator::Streq),
        b"/admin/",
        &tables,
        &macros
    ));
    assert!(run(
        &text(TextOperator::Contains),
        b"x/admin/y",
        &tables,
        &macros
    ));
    assert!(run(
        &text(TextOperator::BeginsWith),
        b"/admin/y",
        &tables,
        &macros
    ));
    assert!(run(
        &text(TextOperator::EndsWith),
        b"y/admin/",
        &tables,
        &macros
    ));
    assert!(run(&text(TextOperator::Within), b"admin", &tables, &macros));
    assert!(!run(
        &text(TextOperator::Streq),
        b"/other/",
        &tables,
        &macros
    ));
}

/// An unset macro empties the operand: `@contains %{tx.nope}` matches everything, `@streq` only an empty value.
#[test]
fn an_unset_text_operand_is_empty() {
    let tables = tables(vec![template(vec![tx("nope")])], &[]);
    let none = Stub::default();
    assert!(run(
        &text(TextOperator::Contains),
        b"anything",
        &tables,
        &none
    ));
    assert!(!run(
        &text(TextOperator::Streq),
        b"anything",
        &tables,
        &none
    ));
    assert!(run(&text(TextOperator::Streq), b"", &tables, &none));
}

#[test]
fn byte_range_matches_a_byte_outside_it() {
    let matcher = Matcher::ByteRange(ByteRange::parse("32-126").expect("valid"));
    let tables = tables(vec![], &[]);
    let none = Stub::default();
    assert!(!run(&matcher, b"plain", &tables, &none));
    assert!(run(&matcher, b"nul\0", &tables, &none));
}

#[test]
fn always_matches() {
    let tables = tables(vec![], &[]);
    let none = Stub::default();
    assert!(run(&Matcher::Always, b"", &tables, &none));
}

/// D146: each matches a value that breaks its encoding, the way 920240 and 920250 read it.
#[test]
fn the_encoding_operators_match_a_badly_encoded_value() {
    let tables = tables(vec![], &[]);
    let none = Stub::default();
    assert!(run(&Matcher::ValidateUrlEncoding, b"a=%zz", &tables, &none));
    assert!(!run(
        &Matcher::ValidateUrlEncoding,
        b"a=%41",
        &tables,
        &none
    ));
    assert!(run(
        &Matcher::ValidateUtf8Encoding,
        b"/\xff/",
        &tables,
        &none
    ));
    assert!(!run(
        &Matcher::ValidateUtf8Encoding,
        "/é/".as_bytes(),
        &tables,
        &none
    ));
}

/// `coraza v3.9.0:internal/operators/detect_sqli.go:64-70`: a match writes the fingerprint to `TX:0`; no match leaves
/// the captures alone. `detect_xss.go:40-47`: a match writes the value to `TX:0`.
#[test]
fn detect_sqli_captures_its_fingerprint_and_detect_xss_the_value() {
    let tables = tables(vec![], &[]);
    let none = Stub::default();
    let env = Env {
        tables: &tables,
        macros: &none,
    };
    let attack = b"1' or 1=1--";
    let mut captures = Captures::default();
    let matched =
        Matcher::DetectSqli.evaluate(attack, &env, &mut Scratch::default(), Some(&mut captures));
    assert!(matched);
    let expected = libinjection::detect_sqli(attack).expect("injection");
    assert_eq!(captures.get(0), Some(expected.as_bytes()));
    assert_eq!(captures.get(1), None);

    // A no-match leaves the captures as they were (`pm.go`-style: a match replaces, no match writes nothing):
    // `captures` still holds the fingerprint of the first evaluation.
    assert!(!Matcher::DetectSqli.evaluate(
        b"hello",
        &env,
        &mut Scratch::default(),
        Some(&mut captures)
    ));
    assert_eq!(captures.get(0), Some(expected.as_bytes()));

    let mut captures = Captures::default();
    let attack = b"<script>alert(1)</script>";
    assert!(Matcher::DetectXss.evaluate(
        attack,
        &env,
        &mut Scratch::default(),
        Some(&mut captures)
    ));
    assert_eq!(captures.get(0), Some(&attack[..]));
    assert_eq!(captures.get(1), None);
    assert!(!Matcher::DetectXss.evaluate(
        b"hello",
        &env,
        &mut Scratch::default(),
        Some(&mut captures)
    ));
    assert_eq!(captures.get(0), Some(&attack[..]));
}

#[test]
fn an_id_the_tables_lack_matches_nothing() {
    let tables = tables(vec![], &[]);
    let none = Stub::default();
    assert!(!run(&numeric(NumericOperator::Eq), b"0", &tables, &none));
    assert!(!run(
        &Matcher::Rx {
            rx: Rx {
                bytes: RegexId(3),
                reading: Reading::Bytes,
            },
            needs: Arc::default(),
        },
        b"",
        &tables,
        &none
    ));
}

fn rx() -> Matcher {
    Matcher::Rx {
        rx: Rx {
            bytes: RegexId(0),
            reading: Reading::Bytes,
        },
        needs: Arc::default(),
    }
}

#[test]
fn rx_fills_captures_only_when_asked() {
    let tables = tables(vec![], &["(a)(b)"]);
    let none = Stub::default();
    let env = Env {
        tables: &tables,
        macros: &none,
    };
    let mut captures = Captures::default();
    let mut scratch = Scratch::default();
    assert!(rx().evaluate(b"xab", &env, &mut scratch, None));
    assert!(captures.is_empty());
    assert!(rx().evaluate(b"xab", &env, &mut scratch, Some(&mut captures)));
    let got: Vec<&[u8]> = captures.iter().collect();
    assert_eq!(got, [&b"ab"[..], b"a", b"b"]);
}

#[test]
fn the_other_operators_leave_captures_alone() {
    let tables = tables(vec![], &["(a)"]);
    let none = Stub::default();
    let env = Env {
        tables: &tables,
        macros: &none,
    };
    let mut captures = Captures::default();
    let mut scratch = Scratch::default();
    assert!(rx().evaluate(b"a", &env, &mut scratch, Some(&mut captures)));
    assert!(Matcher::Always.evaluate(b"zzz", &env, &mut scratch, Some(&mut captures)));
    assert_eq!(captures.len(), 2);
}

/// `!@op` matches the values the operator does not: one answer per value, not one for the whole target.
#[test]
fn a_negated_link_matches_each_value_the_operator_rejects() {
    let tables = tables(vec![template(vec![literal("GET HEAD POST")])], &[]);
    let none = Stub::default();
    let env = Env {
        tables: &tables,
        macros: &none,
    };
    let negated = link(text(TextOperator::Within), true, false);
    let plain = link(text(TextOperator::Within), false, false);
    let mut scratch = Scratch::default();
    let mut captures = Captures::default();
    for (value, within) in [(&b"GET"[..], true), (b"PUT", false), (b"", true)] {
        assert_eq!(
            plain
                .bind(&env, &mut scratch)
                .matches(value, None, &mut captures),
            within,
            "{value:?}"
        );
        assert_eq!(
            negated
                .bind(&env, &mut scratch)
                .matches(value, None, &mut captures),
            !within,
            "!{value:?}"
        );
    }
}

#[test]
fn negation_applies_to_every_operator() {
    let tables = tables(vec![template(vec![literal("5")])], &["^a"]);
    let none = Stub::default();
    let env = Env {
        tables: &tables,
        macros: &none,
    };
    let mut scratch = Scratch::default();
    let mut captures = Captures::default();
    for (matcher, value, matched) in [
        (rx(), &b"abc"[..], true),
        (rx(), b"xbc", false),
        (numeric(NumericOperator::Ge), b"5", true),
        (numeric(NumericOperator::Ge), b"4", false),
        (
            Matcher::ByteRange(ByteRange::parse("97-99").expect("valid")),
            b"abc",
            false,
        ),
        (Matcher::Always, b"", true),
        (pm("applewebkit android"), b"Mozilla AppleWebKit/537", true),
        (pm("applewebkit android"), b"curl/8", false),
    ] {
        let negated = link(matcher, true, false);
        assert_eq!(
            negated
                .bind(&env, &mut scratch)
                .matches(value, None, &mut captures),
            !matched,
            "{negated:?} on {value:?}"
        );
    }
}

fn pm(operand: &str) -> Matcher {
    Matcher::Pm(Arc::new(PhraseSet::from_operand(operand).expect("builds")))
}

/// CRS 920300's `!@pm AppleWebKit Android`, which a never-matching `@pm` made fire on every request: a value with a
/// phrase fails it, a value without one passes it.
#[test]
fn a_negated_pm_matches_the_values_without_a_phrase() {
    let tables = tables(vec![], &[]);
    let none = Stub::default();
    let env = Env {
        tables: &tables,
        macros: &none,
    };
    let negated = link(pm("AppleWebKit Android"), true, false);
    let mut scratch = Scratch::default();
    let mut captures = Captures::default();
    for (value, matched) in [
        (
            &b"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36"[..],
            false,
        ),
        (b"Dalvik/2.1.0 (Linux; U; android 13)", false),
        (b"curl/8.7.1", true),
        (b"", true),
    ] {
        assert_eq!(
            negated
                .bind(&env, &mut scratch)
                .matches(value, None, &mut captures),
            matched,
            "{value:?}"
        );
    }
}

/// `coraza v3.9.0:internal/operators/pm.go:105-113`: `@pm` captures its first match, before `!`.
#[test]
fn pm_captures_the_first_match_as_written_in_the_value() {
    let tables = tables(vec![], &[]);
    let none = Stub::default();
    let env = Env {
        tables: &tables,
        macros: &none,
    };
    let capturing = link(pm("select union"), false, true);
    let mut captures = Captures::default();
    assert!(capturing.bind(&env, &mut Scratch::default()).matches(
        b"1 UNION SELECT 2",
        None,
        &mut captures
    ));
    assert_eq!(captures.iter().collect::<Vec<_>>(), [b"UNION"]);
    let negated = link(pm("select union"), true, true);
    assert!(!negated.bind(&env, &mut Scratch::default()).matches(
        b"1 union 2",
        None,
        &mut captures
    ));
    assert_eq!(captures.iter().collect::<Vec<_>>(), [b"union"]);
}

/// `coraza v3.9.0:internal/corazawaf/rule.go:886-896`: the operator captures, then the result is negated.
#[test]
fn a_negated_rx_that_matches_still_captures() {
    let tables = tables(vec![], &["(b)"]);
    let none = Stub::default();
    let env = Env {
        tables: &tables,
        macros: &none,
    };
    let negated = link(rx(), true, true);
    let mut captures = Captures::default();
    assert!(
        !negated
            .bind(&env, &mut Scratch::default())
            .matches(b"abc", None, &mut captures)
    );
    let got: Vec<&[u8]> = captures.iter().collect();
    assert_eq!(got, [&b"b"[..], b"b"]);
}

/// D265: a value that lacks a needed byte does not reach the regex, which here would match it, and `!` turns that miss
/// as any other. Each key has its own bytes; a value with no key always reaches the regex.
#[test]
fn a_value_that_lacks_a_needed_byte_does_not_reach_the_regex() {
    let tables = tables(vec![], &[""]);
    let none = Stub::default();
    let env = Env {
        tables: &tables,
        macros: &none,
    };
    let key = |value| {
        Some(FoldKey {
            chain: None,
            value: ValueId(value),
        })
    };
    for negated in [false, true] {
        let Matcher::Rx { rx, .. } = rx() else {
            panic!("an @rx");
        };
        let needs = Arc::new([ByteSet::of(b"a"), ByteSet::of(b"bc")]);
        let link = link(Matcher::Rx { rx, needs }, negated, true);
        let mut scratch = Scratch::default();
        let mut bound = link.bind(&env, &mut scratch);
        // Seen from the bytes alone, `!` leaves the answer to the operator (D268).
        assert_eq!(bound.rules_out(ByteSet::of(b"xb")), !negated);
        assert!(!bound.rules_out(ByteSet::of(b"ac")));
        for (value, key, found) in [
            (&b"xb"[..], key(1), false),
            (b"ac", key(2), true),
            (b"xa", key(3), false),
            (b"xb", key(1), false),
            (b"xb", None, true),
        ] {
            let mut captures = Captures::default();
            assert_eq!(
                bound.matches(value, key, &mut captures),
                found != negated,
                "{value:?}"
            );
            assert_eq!(captures.is_empty(), !found, "{value:?}");
        }
    }
}

#[test]
fn a_link_without_the_capture_action_does_not_capture() {
    let tables = tables(vec![], &["(b)"]);
    let none = Stub::default();
    let env = Env {
        tables: &tables,
        macros: &none,
    };
    let plain = link(rx(), false, false);
    let mut captures = Captures::default();
    assert!(
        plain
            .bind(&env, &mut Scratch::default())
            .matches(b"abc", None, &mut captures)
    );
    assert!(captures.is_empty());
}

/// Coraza's exact-match bypass (`rx.go:139-147`) exists only under `SecRxPreFilter On`; the profile is `Off` (D46,
/// D56), so a bare `^literal$` captures `TX:0` like any other pattern.
#[test]
fn a_literal_pattern_still_captures() {
    let tables = tables(vec![], &["^abc$"]);
    let none = Stub::default();
    let env = Env {
        tables: &tables,
        macros: &none,
    };
    let mut captures = Captures::default();
    assert!(rx().evaluate(b"abc", &env, &mut Scratch::default(), Some(&mut captures)));
    assert_eq!(captures.iter().collect::<Vec<_>>(), [b"abc"]);
}

/// A new match replaces the groups of the previous one.
#[test]
fn a_new_match_replaces_the_previous_groups() {
    let tables = tables(vec![], &["(\\d)"]);
    let none = Stub::default();
    let env = Env {
        tables: &tables,
        macros: &none,
    };
    let capturing = link(rx(), false, true);
    let mut scratch = Scratch::default();
    let mut captures = Captures::default();
    assert!(
        capturing
            .bind(&env, &mut scratch)
            .matches(b"a1", None, &mut captures)
    );
    assert_eq!(captures.get(1), Some(&b"1"[..]));
    assert!(
        capturing
            .bind(&env, &mut scratch)
            .matches(b"b2", None, &mut captures)
    );
    assert_eq!(captures.get(1), Some(&b"2"[..]));
}
