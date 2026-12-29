// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! D210: an `@rx` that counts no characters runs the byte regex on the value, and folds it only when that matches. The
//! verdict and the groups are those of always folding it.

use proptest::prelude::*;
use proptest::test_runner::TestCaseResult;
use regex::bytes::Regex;

use super::super::ir::{Characters, FoldWhen, Matcher, Reading, Rx, Site};
use super::super::regexes::Regexes;
use super::compile_crs;
use crate::operator::{Captures, FoldKey, Folds};
use crate::transform::ValueId;

/// The operand of an `@rx` as the compiler builds it, in `regexes`.
pub(super) fn intern(regexes: &mut Regexes, pattern: &str) -> Option<Rx> {
    let site = Site {
        file: "t".into(),
        line: 1,
    };
    regexes.intern_rx(pattern, &site).ok().map(|(rx, _)| rx)
}

/// `rx` read as D203 did, whatever the pattern: a value is folded first, read on its copy and, when the reading
/// retries, on its bytes after it. The copy and the starts of the characters come from `std` (`utf8_chunks`), not from
/// the engine's decoder, and the verdict does not go through the condition of `Rx::matches` that D210 added, so a
/// change of that condition is not a change here. A reading that does not fold is the engine's.
fn always_folding(regexes: &[Regex], rx: Rx, value: &[u8]) -> Option<Vec<Vec<u8>>> {
    let retried = match rx.reading {
        Reading::Characters(Characters::Folded(_)) => false,
        Reading::CharactersThenBytes(Characters::Folded(_)) => true,
        Reading::Bytes
        | Reading::Characters(Characters::Twin(_))
        | Reading::CharactersThenBytes(Characters::Twin(_)) => {
            return read(regexes, rx, value);
        }
    };
    let regex = regexes.get(rx.bytes.0)?;
    let (mut copy, mut starts, mut at) = (Vec::new(), Vec::new(), 0_usize);
    for chunk in value.utf8_chunks() {
        for character in chunk.valid().chars() {
            starts.push(at);
            copy.push(
                u8::try_from(character)
                    .ok()
                    .filter(u8::is_ascii)
                    .unwrap_or(0xFF),
            );
            at = at.saturating_add(character.len_utf8());
        }
        for _ in chunk.invalid() {
            starts.push(at);
            copy.push(0xFF);
            at = at.saturating_add(1);
        }
    }
    starts.push(at);
    let mut found = regex.capture_locations();
    if regex.captures_read(&mut found, &copy).is_some() {
        let start = |offset: usize| starts.get(offset).copied().unwrap_or_default();
        let mut captures = Captures::default();
        captures.fill(value, found.len(), |group| {
            found.get(group).map(|(from, to)| (start(from), start(to)))
        });
        return Some(captures.iter().map(<[u8]>::to_vec).collect());
    }
    retried
        .then(|| {
            let bytes = Rx {
                reading: Reading::Bytes,
                ..rx
            };
            read(regexes, bytes, value)
        })
        .flatten()
}

/// The verdict of `rx` on `value` and, on a match, its groups.
fn read(regexes: &[Regex], rx: Rx, value: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut captures = Captures::default();
    rx.matches(
        regexes,
        value,
        &mut Folds::default(),
        None,
        Some(&mut captures),
    )
    .then(|| captures.iter().map(<[u8]>::to_vec).collect())
}

/// Whether `rx` and `rx` always folding agree on `value`, groups included, also under `!@rx`.
fn agrees(regexes: &[Regex], rx: Rx, value: &[u8]) -> Result<(), String> {
    for rx in [rx, rx.negated()] {
        let (got, want) = (read(regexes, rx, value), always_folding(regexes, rx, value));
        if got != want {
            return Err(format!(
                "{:?} on {value:02x?}: {got:?}, always folding {want:?}",
                rx.reading
            ));
        }
    }
    Ok(())
}

/// The shapes of D210, each with the answer `analyse` must give. A class that takes every non-ASCII byte stands
/// directly under a `*` or a `+` in the first group, and anywhere else in the second.
const PATTERNS: [(&str, FoldWhen); 40] = [
    (".*", FoldWhen::BytesMatch),
    (".*?", FoldWhen::BytesMatch),
    ("a.+?b", FoldWhen::BytesMatch),
    ("(?m:^.*$)", FoldWhen::BytesMatch),
    (".+", FoldWhen::BytesMatch),
    (r"^a.*b$", FoldWhen::BytesMatch),
    ("[^=]+", FoldWhen::BytesMatch),
    (r"\W+", FoldWhen::BytesMatch),
    (r"^\s*[^a]+\s*$", FoldWhen::BytesMatch),
    (r"\bfoo\b.*", FoldWhen::BytesMatch),
    (r"\Bx\B[^x]*", FoldWhen::BytesMatch),
    ("(?m)^.*$", FoldWhen::BytesMatch),
    ("(.*)=(.*)", FoldWhen::BytesMatch),
    ("(?i)select.+from", FoldWhen::BytesMatch),
    ("[^a]{1,}", FoldWhen::BytesMatch),
    ("[^a]{0,}b", FoldWhen::BytesMatch),
    ("(?:[^a]|b)*c", FoldWhen::BytesMatch),
    ("(?:.+)+x", FoldWhen::BytesMatch),
    ("(?:[^a]+){2}", FoldWhen::BytesMatch),
    ("a(?:b|.*)", FoldWhen::BytesMatch),
    (r"^.$", FoldWhen::Always),
    ("^.{2}$", FoldWhen::Always),
    ("^a.{2}$", FoldWhen::Always),
    ("[^a]{1,3}", FoldWhen::Always),
    ("[^a]{2,}", FoldWhen::Always),
    ("[^a]{2}", FoldWhen::Always),
    ("a[^b]?c", FoldWhen::Always),
    (r"\W{4}", FoldWhen::Always),
    ("a.", FoldWhen::Always),
    (".??x", FoldWhen::Always),
    ("^.+.$", FoldWhen::Always),
    ("(.)=", FoldWhen::Always),
    ("([^a])*", FoldWhen::Always),
    ("(?:[^a]b)*", FoldWhen::Always),
    ("(?:[^a]|bc)*", FoldWhen::Always),
    ("(?:[^a]*b?)*c.", FoldWhen::Always),
    ("(?:.*){2}.", FoldWhen::Always),
    ("(?:.*|a)?.", FoldWhen::Always),
    ("x*.", FoldWhen::Always),
    (r"\b.", FoldWhen::Always),
];

/// Values of ASCII, valid multi-byte characters and invalid bytes, in the places a class and an anchor read.
pub(super) fn sample() -> Vec<Vec<u8>> {
    let strings = [
        "",
        "a",
        "ab",
        "b",
        "abc",
        "foo",
        "a=b",
        "=",
        "x",
        "select a from b",
        "SELECT é FROM b",
        "é",
        "éé",
        "éééé",
        "aé",
        "éa",
        "aéb",
        "aéz",
        "a€b",
        "a😀b",
        "€",
        "😀",
        "\u{a0}",
        "a\u{a0}b",
        "é=é",
        "foo é",
        "é foo",
        "éfoox",
        "xéx",
        "caf\u{e9}",
        "\né\n",
        "é\n",
        "éabc",
        "a bc",
        "ab\n",
        "ǅ",
    ];
    let mut values: Vec<Vec<u8>> = strings
        .iter()
        .map(|text| text.as_bytes().to_vec())
        .collect();
    values.extend(
        [
            &b"\x80"[..],
            b"a\x80",
            b"\x80a",
            b"a\x80b",
            b"\xc3",
            b"\xc3a",
            b"a\xe2\x82",
            b"\xe2\x82\xac\x80",
            b"\xf0\x9f\x98",
            b"\xff\xff",
            b"\xc0\x80",
            b"a\xffb\xa0",
            b"\xed\xa0\x80",
            b"\xc3\xa9\xc3",
            b"=\x80=",
            b"foo\x80",
        ]
        .map(<[u8]>::to_vec),
    );
    values
}

#[test]
fn the_shape_of_a_pattern_says_when_it_folds() {
    let mut regexes = Regexes::default();
    let mut wrong = Vec::new();
    for (pattern, when) in PATTERNS {
        let rx = intern(&mut regexes, pattern).expect("a valid pattern");
        let got = match rx.reading {
            Reading::Characters(Characters::Folded(got)) => {
                assert_eq!(rx.negated(), rx, "{pattern}: a pattern that does not retry");
                got
            }
            Reading::CharactersThenBytes(Characters::Folded(got)) => {
                // A negated `@rx` loses the retry, not the answer: it still folds always (D210).
                assert_eq!(
                    rx.negated().reading,
                    Reading::Characters(Characters::Folded(got)),
                    "{pattern}"
                );
                got
            }
            other => panic!("{pattern}: {other:?}"),
        };
        if got != when {
            wrong.push(format!("{pattern}: {got:?}, want {when:?}"));
        }
        // The retry on the bytes is the mark of a pattern that counts, which the answer is made of.
        assert_eq!(
            matches!(rx.reading, Reading::CharactersThenBytes(_)),
            got == FoldWhen::Always,
            "{pattern}"
        );
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn the_verdict_and_the_groups_are_those_of_always_folding() {
    let mut regexes = Regexes::default();
    let rxs: Vec<(&str, Rx)> = PATTERNS
        .iter()
        .map(|&(pattern, _)| (pattern, intern(&mut regexes, pattern).expect("a pattern")))
        .collect();
    let (mut matched, mut missed) = (0_usize, 0_usize);
    let mut wrong = Vec::new();
    for value in sample() {
        for &(pattern, rx) in &rxs {
            if let Err(why) = agrees(regexes.all(), rx, &value) {
                wrong.push(format!("{pattern}: {why}"));
            }
            if read(regexes.all(), rx, &value).is_some() {
                matched += 1;
            } else {
                missed += 1;
            }
        }
    }
    assert!(wrong.is_empty(), "{:#?}", wrong.get(..5.min(wrong.len())));
    assert!(
        matched > 300 && missed > 300,
        "{matched} matches, {missed} misses"
    );
}

/// For each shape that counts characters, a value the byte regex rejects and the characters match. Reading it on the
/// bytes first would answer no, so none of these may be [`FoldWhen::BytesMatch`].
#[test]
fn a_pattern_that_counts_has_a_value_only_its_copy_matches() {
    let rows: [(&str, &[u8]); 8] = [
        ("^.$", "é".as_bytes()),
        ("^.{2}$", "éé".as_bytes()),
        ("^a.{2}$", "aéz".as_bytes()),
        ("^[^a]{1,3}$", "ééé".as_bytes()),
        (r"^\W{4}$", "éééé".as_bytes()),
        ("^(?:[^a]b)*$", "éb".as_bytes()),
        ("^x*.$", "é".as_bytes()),
        (r"^\B.$", "é".as_bytes()),
    ];
    let mut regexes = Regexes::default();
    for (pattern, value) in rows {
        let rx = intern(&mut regexes, pattern).expect("a pattern");
        let by_bytes = regexes
            .get(rx.bytes)
            .is_some_and(|regex| regex.is_match(value));
        // `!@rx` reads the characters alone: no retry hides the case.
        let by_characters = read(regexes.all(), rx.negated(), value).is_some();
        assert!(
            !by_bytes && by_characters,
            "{pattern} on {value:02x?}: bytes {by_bytes}, characters {by_characters}"
        );
        assert!(
            matches!(
                rx.reading,
                Reading::CharactersThenBytes(Characters::Folded(FoldWhen::Always))
            ),
            "{pattern}: {:?}",
            rx.reading
        );
    }
}

/// D210, D148: a Unicode word boundary (`(?u:\b)`, which Go rejects and the engine accepts) tells a word character by
/// the character, and the copy's 0xFF is none, so the pattern has the regex that reads characters, never the copy, and
/// never the value first. `é` is a word character, which a copy reads as a non-word byte: it would give the opposite
/// answer for each row that has an `é` next to the boundary.
#[test]
fn a_unicode_word_boundary_is_read_as_characters() {
    let rows: [(&str, &str, bool); 10] = [
        (r"a(?u:\b).*", "aé", false),
        (r"a(?u:\b).*", "a é", true),
        (r".*(?u:\b{start})a", "éa", false),
        (r".*(?u:\b{start})a", "é a", true),
        (r"(?u:\B)x.*", "éx", true),
        (r"(?u:\B)x.*", "é x", false),
        (r".*(?u:\b{end})a", "a é", false),
        (r".*(?u:\b{start-half})x", "éx", false),
        (r"a(?u:\b{end-half}).*", "a é", true),
        (r"a(?u:\b{end-half}).*", "aé", false),
    ];
    let mut regexes = Regexes::default();
    for (pattern, value, want) in rows {
        let rx = intern(&mut regexes, pattern).expect("a pattern");
        assert!(
            matches!(
                rx.reading,
                Reading::Characters(Characters::Twin(_))
                    | Reading::CharactersThenBytes(Characters::Twin(_))
            ),
            "{pattern}: {:?}",
            rx.reading
        );
        assert_eq!(
            read(regexes.all(), rx.negated(), value.as_bytes()).is_some(),
            want,
            "{pattern} on {value:?}"
        );
    }
}

/// The key the tests read a value under.
const KEY: FoldKey = FoldKey {
    chain: None,
    value: ValueId(1),
};

/// Whether `rx` reads `value` under [`KEY`] and leaves its copy in a new `Folds`, with the verdict.
fn leaves_a_copy(regexes: &[Regex], rx: Rx, value: &[u8]) -> (bool, bool) {
    let mut folds = Folds::default();
    let verdict = rx.matches(regexes, value, &mut folds, Some(KEY), None);
    (verdict, folds.holds(Some(KEY)))
}

/// What D210 saves: a pattern that counts no character, on a value it rejects, makes no copy; a pattern that counts
/// makes it, as does one that matches, whose copy gives the verdict. `!@rx` keeps each answer.
#[test]
fn only_a_pattern_that_rejects_the_value_first_leaves_no_copy() {
    let value = "éa".as_bytes();
    let rows = [
        ("^x.*$", FoldWhen::BytesMatch, false, false),
        ("^.*a$", FoldWhen::BytesMatch, true, true),
        ("^.$", FoldWhen::Always, false, true),
        ("^.a$", FoldWhen::Always, true, true),
    ];
    let mut regexes = Regexes::default();
    for (pattern, when, verdict, copy) in rows {
        let rx = intern(&mut regexes, pattern).expect("a pattern");
        let folded = matches!(rx.reading, Reading::Characters(Characters::Folded(got)) | Reading::CharactersThenBytes(Characters::Folded(got)) if got == when);
        assert!(folded, "{pattern}: {:?}", rx.reading);
        assert_eq!(
            leaves_a_copy(regexes.all(), rx, value),
            (verdict, copy),
            "{pattern}"
        );
        // `!@rx` drops the retry on the bytes, not the choice of when to fold.
        let (_, held) = leaves_a_copy(regexes.all(), rx.negated(), value);
        assert_eq!(held, copy, "!@rx {pattern}");
    }
}

const BASES: [&str; 16] = [
    ".",
    "[^=]",
    r"\W",
    r"\S",
    "[^a-z]",
    r"[^\s]",
    "a",
    "b",
    "[a-c]",
    r"\d",
    r"\s",
    "=",
    "(?i:a)",
    "[^a]",
    "(?i:[^a])",
    "(?i:.)",
];
const QUANTS: [&str; 13] = [
    "", "*", "+", "?", "{2}", "{1,3}", "{2,}", "{0,}", "{1}", "*?", "+?", "??", "{1,3}?",
];
const ASSERTIONS: [&str; 7] = [r"\b", r"\B", "^", "$", "(?m:^)", "(?m:$)", "(?i)"];

/// Patterns made of the classes CRS uses (`.`, `[^=]`, `\W`, `\S`), ASCII ones, assertions and flags, with each
/// repetition, greedy and lazy, and with captures, groups and alternations.
pub(super) fn pattern() -> impl Strategy<Value = String> {
    let leaf = (
        prop::sample::select(&BASES[..]),
        prop::sample::select(&QUANTS[..]),
    )
        .prop_map(|(base, quant)| format!("{base}{quant}"));
    let piece =
        prop_oneof![5 => leaf, 1 => prop::sample::select(&ASSERTIONS[..]).prop_map(str::to_owned)];
    let tree = piece.prop_recursive(3, 16, 3, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 1..4).prop_map(|pieces| pieces.concat()),
            (
                prop::collection::vec(inner.clone(), 1..3),
                prop::sample::select(&QUANTS[..]),
                prop::sample::select(&["(", "(?:"][..]),
            )
                .prop_map(|(pieces, quant, open)| format!("{open}{}){quant}", pieces.concat())),
            (inner.clone(), inner).prop_map(|(one, other)| format!("(?:{one}|{other})")),
        ]
    });
    // Half of the patterns are anchored: a class that counts characters shows in a whole value.
    prop_oneof![
        tree.clone(),
        tree.prop_map(|pattern| format!("^{pattern}$"))
    ]
}

/// ASCII, valid multi-byte characters and invalid bytes.
pub(super) fn value() -> impl Strategy<Value = Vec<u8>> {
    let ascii: Vec<&'static [u8]> = vec![b"a", b"b", b" ", b"=", b"1", b"\n", b"x"];
    let characters: Vec<&'static [u8]> = vec![
        "é".as_bytes(),
        "€".as_bytes(),
        "😀".as_bytes(),
        "\u{a0}".as_bytes(),
        "ǅ".as_bytes(),
    ];
    let invalid: Vec<&'static [u8]> = vec![
        b"\x80",
        b"\xa0",
        b"\xc3",
        b"\xe2\x82",
        b"\xf0\x9f",
        b"\xff",
        b"\xc0\x80",
        b"\xed\xa0",
    ];
    prop::collection::vec(
        prop_oneof![
            4 => prop::sample::select(ascii),
            3 => prop::sample::select(characters),
            2 => prop::sample::select(invalid),
        ],
        0..10,
    )
    .prop_map(|parts| parts.concat())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4_000))]

    /// On a pattern the compiler may read on the value first, and on one it may not, the verdict and the groups are
    /// those of always folding, `!@rx` included.
    #[test]
    fn reading_the_value_first_changes_no_answer(pattern in pattern(), value in value()) {
        let mut regexes = Regexes::default();
        let Some(rx) = intern(&mut regexes, &pattern) else {
            return Ok(());
        };
        let result: TestCaseResult = agrees(regexes.all(), rx, &value)
            .map_err(|why| TestCaseError::fail(format!("{pattern}: {why}")));
        result?;
    }
}

/// Over the patterns of CRS at PL4 and the values of its regression tests, with characters and invalid bytes made of
/// them, the compiled `@rx` agrees with always folding.
#[test]
fn the_crs_patterns_read_the_value_first_as_always_folding_does() {
    let program = compile_crs(4);
    let compiled = program.compiled();
    let regexes = &compiled.tables.regexes;
    let mut rxs: Vec<Rx> = Vec::new();
    for link in compiled
        .phases
        .iter()
        .flat_map(|ops| ops.iter())
        .flat_map(|op| op.links.iter())
    {
        if let Matcher::Rx { rx, .. } = &link.matcher
            && !rxs.contains(rx)
        {
            rxs.push(*rx);
        }
    }
    let (first, always_folds) = rxs
        .iter()
        .fold((0_usize, 0_usize), |(first, always), rx| match rx.reading {
            Reading::Characters(Characters::Folded(FoldWhen::BytesMatch)) => {
                (first.saturating_add(1), always)
            }
            Reading::CharactersThenBytes(Characters::Folded(FoldWhen::Always))
            | Reading::Characters(Characters::Folded(FoldWhen::Always)) => {
                (first, always.saturating_add(1))
            }
            _ => (first, always),
        });
    assert!(
        first >= 88 && always_folds >= 65,
        "{first} read the value first, {always_folds} fold always"
    );
    // Every sixth value keeps the test to a few seconds in a debug build.
    let mut values: Vec<Vec<u8>> = super::fold::crs_sample().into_iter().step_by(6).collect();
    values.extend(sample());
    let mut wrong = Vec::new();
    for value in &values {
        for rx in &rxs {
            for rx in [*rx, rx.negated()] {
                if read(regexes, rx, value) != always_folding(regexes, rx, value) {
                    wrong.push(format!(
                        "{:?} on {:?}",
                        rx.reading,
                        String::from_utf8_lossy(value)
                    ));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{:#?}", wrong.get(..5.min(wrong.len())));
}
