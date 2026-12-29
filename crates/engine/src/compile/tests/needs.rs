// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! D265: a value that lacks a byte every match of an `@rx` holds is one the `@rx` does not match.

use std::sync::Arc;

use proptest::prelude::*;
use regex::bytes::Regex;

use super::super::ir::{Matcher, Rx, Site};
use super::super::regexes::Regexes;
use super::compile_crs;
use super::reject_first::{intern, pattern, sample, value};
use crate::operator::{ByteSet, Folds};

/// The sets the compiler gives the `@rx` operand `pattern`.
fn needs(pattern: &str) -> Arc<[ByteSet]> {
    let site = Site {
        file: "t".into(),
        line: 1,
    };
    let (_, needs) = Regexes::default()
        .intern_rx(pattern, &site)
        .expect("a valid pattern");
    needs
}

/// Whether the prefilter lets `value` through to the regex.
fn passes(needs: &[ByteSet], value: &[u8]) -> bool {
    needs.iter().all(|need| need.meets(ByteSet::of(value)))
}

/// Whether the `@rx` or its negation, which reads without the retry on the bytes, matches `value`.
fn matches(regexes: &[Regex], rx: Rx, value: &[u8]) -> bool {
    [rx, rx.negated()]
        .iter()
        .any(|rx| rx.matches(regexes, value, &mut Folds::default(), None, None))
}

/// The values a pattern's sets let through and those they stop.
#[test]
fn the_sets_are_those_every_match_holds() {
    let rows: [(&str, &[&str], &[&str]); 19] = [
        ("ab", &["ab", "ba"], &["a", "b", ""]),
        ("(?i)a", &["a", "A"], &["b"]),
        ("[ab]c", &["ac", "bc"], &["ab", "c"]),
        ("[^a]", &["b", "é"], &["a", ""]),
        (r"[\x00-\x7e]", &["a"], &["é", ""]),
        (r"[\x80-\xff]", &["é"], &["e"]),
        ("a*b", &["b"], &["a"]),
        ("a?", &["", "b"], &[]),
        ("a+b{2}", &["ab"], &["a", "b"]),
        ("a{0,3}", &["b"], &[]),
        ("(a)(?:b)", &["ab"], &["a", "b"]),
        ("a|b", &["a", "b"], &["c", ""]),
        ("a(?:|b)", &["a"], &["b"]),
        ("x=|y=", &["x=", "="], &["xy"]),
        (r"^\s*$", &["", "a"], &[]),
        (r"\bab\b", &["ab"], &["a"]),
        ("é", &["é", "€"], &["e"]),
        (r"\xe9", &["é"], &["e"]),
        (r"(?u:\x{2019})", &["’"], &["'"]),
    ];
    for (pattern, through, stopped) in rows {
        let needs = needs(pattern);
        for value in through {
            assert!(passes(&needs, value.as_bytes()), "{pattern} on {value:?}");
        }
        for value in stopped {
            assert!(!passes(&needs, value.as_bytes()), "{pattern} on {value:?}");
        }
    }
}

/// A pattern that several rules have keeps its sets for each.
#[test]
fn a_pattern_interned_again_has_the_same_sets() {
    let mut regexes = Regexes::default();
    let site = Site {
        file: "t".into(),
        line: 1,
    };
    let [first, again] =
        [0, 1].map(|_| regexes.intern_rx("a(\\(|b;)", &site).expect("a pattern").1);
    assert_eq!(first, again);
    assert_eq!(*first, [ByteSet::of(b"(;"), ByteSet::of(b"a")]);
}

/// The set ordinary text lacks is the one tested first, and a set that another one implies is dropped.
#[test]
fn the_rarest_set_is_first_and_no_set_is_implied_by_another() {
    let set = ByteSet::of;
    assert_eq!(*needs(r"\w+[ab]a\("), [set(b"("), set(b"a")]);
    assert_eq!(
        *needs("(?:a|bc;)[a-z]"),
        [set(b"a;"), set(b"abcdefghijklmnopqrstuvwxyz")]
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(20_000))]

    #[test]
    fn a_value_an_rx_matches_passes(pattern in pattern(), value in value()) {
        let mut regexes = Regexes::default();
        let Some(rx) = intern(&mut regexes, &pattern) else {
            return Ok(());
        };
        prop_assert!(
            passes(&needs(&pattern), &value) || !matches(regexes.all(), rx, &value),
            "{pattern} matches {value:02x?}"
        );
    }
}

/// Over the `@rx` of CRS at PL4 and the values of its regression tests.
#[test]
fn a_value_a_crs_rx_matches_passes() {
    let program = compile_crs(4);
    let compiled = program.compiled();
    let regexes = &compiled.tables.regexes;
    let links: Vec<(Rx, &[ByteSet])> = compiled
        .phases
        .iter()
        .flat_map(|ops| ops.iter())
        .flat_map(|op| op.links.iter())
        .filter_map(|link| match &link.matcher {
            Matcher::Rx { rx, needs } => Some((*rx, &**needs)),
            _ => None,
        })
        .collect();
    // Every sixth value keeps the test to a few seconds in a debug build.
    let mut values: Vec<Vec<u8>> = super::fold::crs_sample().into_iter().step_by(6).collect();
    values.extend(sample());
    let (mut matched, mut stopped) = (0_usize, 0_usize);
    for value in &values {
        for &(rx, needs) in &links {
            let (found, through) = (matches(regexes, rx, value), passes(needs, value));
            assert!(
                through || !found,
                "{rx:?} on {:?}",
                String::from_utf8_lossy(value)
            );
            matched += usize::from(found);
            stopped += usize::from(!through);
        }
    }
    assert!(
        matched > 1_000 && stopped > values.len() * links.len() / 3,
        "{matched} matches, {stopped} stopped, of {} values and {} links",
        values.len(),
        links.len()
    );
}
