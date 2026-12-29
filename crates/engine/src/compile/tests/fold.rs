// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! D203: the byte regex on the folded copy of a value reads characters as the regex D148 built for it does.

use std::collections::BTreeSet;
use std::fs;

use regex::bytes::Regex;

use super::super::ir::{Characters, FoldWhen, Matcher, Reading, RegexId, Rx};
use super::super::regexes::twin;
use super::{compile_crs, repo};
use crate::compile::ir::Site;
use crate::compile::regexes::Regexes;
use crate::operator::{Captures, Folds};

mod table;

/// The text of the values CRS's regression tests send: the `uri`, `data`, `User-Agent` and `value` lines of
/// `tests/regression/tests/*/*.yaml`, as written and percent-decoded, which gives values that are not UTF-8.
fn crs_values() -> Vec<Vec<u8>> {
    let mut texts = BTreeSet::new();
    let regression = repo("third_party/coreruleset/tests/regression/tests");
    for dir in fs::read_dir(regression)
        .expect("the tests directory")
        .flatten()
    {
        let Ok(files) = fs::read_dir(dir.path()) else {
            continue;
        };
        for file in files.flatten() {
            if file.path().extension().is_none_or(|ext| ext != "yaml") {
                continue;
            }
            let text = fs::read_to_string(file.path()).expect("a test file");
            for line in text.lines() {
                let Some((key, value)) = line.trim().split_once(": ") else {
                    continue;
                };
                if matches!(key, "uri" | "data" | "User-Agent" | "value") {
                    texts.insert(value.trim_matches(['"', '\'']).to_owned());
                }
            }
        }
    }
    let stride = texts.len().div_ceil(1_300).max(1);
    texts
        .into_iter()
        .step_by(stride)
        .flat_map(|text| {
            let decoded = percent_decode(&text);
            [text.into_bytes(), decoded]
        })
        .collect()
}

fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let decoded = (byte == b'%')
            .then(|| bytes.get(at + 1..at + 3))
            .flatten()
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());
        if let Some(decoded) = decoded {
            out.push(decoded);
            at += 3;
        } else {
            out.push(byte);
            at += 1;
        }
    }
    out
}

/// `values`, each with one to three non-ASCII characters inserted where a character starts, and sometimes a lone 0xA0.
fn with_characters(values: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let inserts = ["é", "€", "😀", "＂", "ｅ", "\u{a0}", "ß", "\u{2028}", "Ω"];
    let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % u64::try_from(n).expect("small")).expect("small")
    };
    let mut out = Vec::new();
    for base in values {
        for round in 0..2 {
            let mut value = base.clone();
            for _ in 0..=next(3) {
                let mut at = next(value.len() + 1);
                while value
                    .get(at)
                    .is_some_and(|byte| (0x80..0xC0).contains(byte))
                {
                    at += 1;
                }
                value.splice(at..at, inserts[next(inserts.len())].bytes());
            }
            if round == 1 && next(2) == 0 {
                value.insert(next(value.len() + 1), 0xA0);
            }
            out.push(value);
        }
    }
    out
}

/// The values of CRS's regression tests, as they are, with characters inserted, and with a space of each made a
/// non-ASCII character.
pub(super) fn crs_sample() -> Vec<Vec<u8>> {
    let texts = crs_values();
    let mut values = with_characters(&texts);
    values.extend(with_spaces_replaced(&texts));
    values.extend(with_spaces_replaced(&with_characters(&texts)));
    values
}

/// The values that contain a space, each with that space, the first one or all of them, made U+00A0, `é` or a lone
/// 0xA0. An attack stays whole, and its text is not ASCII.
fn with_spaces_replaced(values: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for value in values {
        let Some(first) = value.iter().position(|&byte| byte == b' ') else {
            continue;
        };
        for with in [&b"\xc2\xa0"[..], "é".as_bytes(), b"\xa0"] {
            let mut one = value.clone();
            one.splice(first..=first, with.iter().copied());
            let all = value
                .iter()
                .flat_map(|&byte| {
                    if byte == b' ' {
                        with.to_vec()
                    } else {
                        vec![byte]
                    }
                })
                .collect();
            out.extend([one, all]);
        }
    }
    out
}

/// No pattern of CRS at PL4 keeps a second regex: none names a non-ASCII character, so each one that reads characters
/// does it by folding (D203).
#[test]
fn no_crs_pattern_keeps_a_second_regex() {
    let program = compile_crs(4);
    let (mut folded, mut twinned) = (0_usize, 0_usize);
    for link in program
        .compiled()
        .phases
        .iter()
        .flat_map(|ops| ops.iter())
        .flat_map(|op| op.links.iter())
    {
        if let Matcher::Rx { rx, .. } = &link.matcher {
            match rx.reading {
                Reading::Bytes => {}
                Reading::Characters(Characters::Folded(_))
                | Reading::CharactersThenBytes(Characters::Folded(_)) => folded += 1,
                Reading::Characters(Characters::Twin(_))
                | Reading::CharactersThenBytes(Characters::Twin(_)) => twinned += 1,
            }
        }
    }
    assert_eq!((folded > 100, twinned), (true, 0));
}

/// For each pattern of CRS at PL4 that reads characters by folding and each valid UTF-8 value of the sample that is
/// not ASCII, the verdict and the groups of the byte regex on the folded copy are those of D148's regex.
///
/// The sample is the values of CRS's regression tests, with characters inserted (a fixed seed), and with a space of each
/// made a non-ASCII character, so that an attack still matches the patterns written for it: at the time of D203,
/// {VALUES} values and {MATCHES} matches, and {PATTERNS} of the {TOTAL} patterns match one at least. A value that is not
/// UTF-8 is not here, since D148's regex skips an invalid byte; `a_value_that_is_not_utf8_is_read_as_coraza_reads_it`
/// holds those.
#[test]
fn the_folded_byte_regex_reads_characters_as_d148s_regex_does() {
    let program = compile_crs(4);
    let compiled = program.compiled();
    let mut bytes: Vec<Regex> = Vec::new();
    for link in compiled
        .phases
        .iter()
        .flat_map(|ops| ops.iter())
        .flat_map(|op| op.links.iter())
    {
        if let Matcher::Rx { rx, .. } = &link.matcher
            && let Reading::Characters(Characters::Folded(_))
            | Reading::CharactersThenBytes(Characters::Folded(_)) = rx.reading
            && let Some(regex) = compiled.tables.regexes.get(rx.bytes.0)
            && !bytes.iter().any(|seen| seen.as_str() == regex.as_str())
        {
            bytes.push(regex.clone());
        }
    }
    assert!(
        bytes.len() >= 155,
        "{} patterns read characters",
        bytes.len()
    );

    let values = crs_sample();
    let valid: Vec<&Vec<u8>> = values
        .iter()
        .filter(|value| !value.is_ascii() && std::str::from_utf8(value).is_ok())
        .collect();
    let (mut matched, mut reached, mut different) = (0_usize, 0_usize, Vec::new());
    for byte in &bytes {
        let before = matched;
        let twin = twin(byte.as_str()).expect("a pattern that reads characters has a twin");
        let table = [byte.clone(), twin];
        let folded = Rx {
            bytes: RegexId(0),
            reading: Reading::Characters(Characters::Folded(FoldWhen::Always)),
        };
        let twinned = Rx {
            bytes: RegexId(0),
            reading: Reading::Characters(Characters::Twin(RegexId(1))),
        };
        for value in &valid {
            let (mut by_fold, mut by_twin) = (Captures::default(), Captures::default());
            let folds = &mut Folds::default();
            let fold = folded.matches(&table, value, folds, None, Some(&mut by_fold));
            let twin = twinned.matches(&table, value, folds, None, Some(&mut by_twin));
            matched += usize::from(twin);
            if fold != twin || (twin && by_fold.iter().ne(by_twin.iter())) {
                different.push(format!(
                    "{:.80} on {:?}: twin {twin}, fold {fold}",
                    byte.as_str(),
                    String::from_utf8_lossy(value)
                ));
            }
        }
        reached += usize::from(matched > before);
    }
    assert!(
        different.is_empty(),
        "{:#?}",
        different.get(..5.min(different.len()))
    );
    assert!(valid.len() > 10_000, "{} values", valid.len());
    assert!(
        reached >= 115 && matched > 100_000,
        "{reached} of {} patterns match a value, {matched} matches: the sample reaches the patterns",
        bytes.len()
    );
}

/// Coraza v3.9.0's answer (`table.rs`) to the patterns on values that are not UTF-8, where it reads each invalid byte as
/// U+FFFD and counts it as a character: the verdict, `!@rx` included, and every group, which the folded copy, with one
/// byte for each invalid byte, gives as well, and D148's order did not (the groups cut a character in half, and
/// `\W{4}` and `^.{3}$` gave another verdict under `!@rx`).
#[test]
fn a_value_that_is_not_utf8_is_read_as_coraza_reads_it() {
    let site = Site {
        file: "t".into(),
        line: 1,
    };
    let mut wrong = Vec::new();
    for (pattern, value, negated, want) in table::ROWS {
        let mut regexes = Regexes::default();
        let (rx, _) = regexes.intern_rx(pattern, &site).expect("a pattern");
        let rx = if *negated { rx.negated() } else { rx };
        let mut captures = Captures::default();
        let found = rx.matches(
            regexes.all(),
            value,
            &mut Folds::default(),
            None,
            Some(&mut captures),
        );
        let got: Option<Vec<&[u8]>> = found.then(|| captures.iter().collect());
        let want: Option<Vec<&[u8]>> = want.map(<[&[u8]]>::to_vec);
        if got != want {
            wrong.push(format!(
                "{pattern} {} on {value:02x?}: {got:?}, Coraza {want:?}",
                if *negated { "negated" } else { "" }
            ));
        }
    }
    assert!(wrong.is_empty(), "{:#?}", wrong.get(..5.min(wrong.len())));
    assert!(
        table::ROWS.iter().any(|row| row.3.is_some())
            && table::ROWS.iter().any(|row| row.3.is_none()),
        "the table holds matches and non-matches"
    );
}
