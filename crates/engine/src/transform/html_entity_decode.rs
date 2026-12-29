// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `htmlEntityDecode`: HTML character references become their characters.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/html_entity_decode.go:10-15`, which calls
//! `html.UnescapeString` of golang.org/x/net v0.64.0: `html/escape.go:17-52` (`replacementTable`), `:59-166`
//! (`unescapeEntity`), `:172-221` (`unescape`) and `:369-376` (`UnescapeString`); see `NOTICE` (D24). The tables are
//! in `html_entities.rs`.
//!
//! This is the text decoder (`attribute` false): a name may lack its `;` and a longest prefix that is an entity
//! without `;` decodes (`&ampfoo` is `&foo`), and the characters of the Windows-1252 range are remapped.

use super::Transformed;
use super::go::Rewriter;
use super::html_entities::{ENTITY, ENTITY2, LONGEST_ENTITY_WITHOUT_SEMICOLON};

/// What a character reference decodes to, and how many input bytes it takes.
struct Reference {
    first: char,
    second: Option<char>,
    len: usize,
}

/// `replacementTable` (`escape.go:17-52`): what `&#x80;` to `&#x9F;` stand for, as browsers read them.
const REPLACEMENT_TABLE: [char; 32] = [
    '\u{20AC}', '\u{0081}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}', '\u{2021}',
    '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{008D}', '\u{017D}', '\u{008F}',
    '\u{0090}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}', '\u{2022}', '\u{2013}', '\u{2014}',
    '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}', '\u{0153}', '\u{009D}', '\u{017E}', '\u{0178}',
];

/// Coraza's `htmlEntityDecode`: the flag is set when the value changed (`html_entity_decode.go:12-14`), a reference
/// that decodes to as many bytes as it took, `&#0` for `U+FFFD`, included.
pub(super) fn html_entity_decode(input: &[u8]) -> Transformed<'_> {
    let Some(first_amp) = input.iter().position(|&byte| byte == b'&') else {
        return Transformed::unchanged(input);
    };
    let mut rewrite = Rewriter::new(input);
    let mut src = first_amp;
    // `unescape` (`:172-221`), which copies a byte that is not an `&` as it is.
    while let Some(offset) = input
        .get(src..)
        .and_then(|rest| rest.iter().position(|&byte| byte == b'&'))
    {
        src = src.saturating_add(offset);
        let Some(reference) = input.get(src..).and_then(unescape_entity) else {
            // Not an entity: the `&` stays (:195-199).
            src = src.saturating_add(1);
            continue;
        };
        let end = src.saturating_add(reference.len);
        rewrite.replace(
            src,
            end,
            reference.first.encode_utf8(&mut [0; 4]).as_bytes(),
        );
        if let Some(second) = reference.second {
            rewrite.replace(end, end, second.encode_utf8(&mut [0; 4]).as_bytes());
        }
        src = end;
    }
    let value = rewrite.finish();
    let changed = *value != *input;
    Transformed { value, changed }
}

/// `unescapeEntity` with `attribute` false (`escape.go:59-166`). `s` starts with the `&`. `None` is Go's
/// `('&', 0, 1)`: not a reference.
fn unescape_entity(s: &[u8]) -> Option<Reference> {
    let at = |i: usize| s.get(i).copied();
    if s.len() <= 1 {
        return None;
    }
    if at(1) == Some(b'#') {
        return numeric(s);
    }

    // The longest run of letters and digits, and a `;` after it (:132-143).
    let mut i = 1_usize;
    while let Some(c) = at(i) {
        i = i.saturating_add(1);
        if c.is_ascii_alphanumeric() {
            continue;
        }
        if c != b';' {
            i = i.saturating_sub(1);
        }
        break;
    }

    let name = s.get(1..i).unwrap_or_default();
    if name.is_empty() {
        return None;
    }
    if let Some(first) = entity(name) {
        return Some(Reference {
            first,
            second: None,
            len: i,
        });
    }
    if let Some((first, second)) = entity2(name) {
        return Some(Reference {
            first,
            second: Some(second),
            len: i,
        });
    }
    // The longest prefix that is an entity without its `;` (:157-162).
    let max_len = name
        .len()
        .saturating_sub(1)
        .min(LONGEST_ENTITY_WITHOUT_SEMICOLON);
    (2..=max_len).rev().find_map(|j| {
        let first = entity(name.get(..j)?)?;
        Some(Reference {
            first,
            second: None,
            len: j.saturating_add(1),
        })
    })
}

/// The numeric references, `&#NN;` and `&#xHH;` (`escape.go:68-123`).
fn numeric(s: &[u8]) -> Option<Reference> {
    // We need at least "&#" and one more byte (:70-72).
    if s.len() <= 2 {
        return None;
    }
    let hex = matches!(s.get(2), Some(b'x' | b'X'));
    let radix: u32 = if hex { 16 } else { 10 };
    let digits_start = if hex { 3 } else { 2 };
    let mut i = digits_start;
    let mut x: u32 = 0;
    while let Some(d) = s.get(i).and_then(|&c| char::from(c).to_digit(radix)) {
        // Stops accumulating once out of range, so the value cannot overflow (:106-108).
        if x <= 0x0010_FFFF {
            x = x.saturating_mul(radix).saturating_add(d);
        }
        i = i.saturating_add(1);
    }
    // No digits matched (:112-114).
    if i == digits_start {
        return None;
    }
    if s.get(i) == Some(&b';') {
        i = i.saturating_add(1);
    }
    let first = match x {
        0x80..=0x9F => x
            .checked_sub(0x80)
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| REPLACEMENT_TABLE.get(index).copied()),
        // Invalid characters become the replacement character (:121-125).
        _ => char::from_u32(x).filter(|_| x != 0),
    }
    .unwrap_or('\u{FFFD}');
    Some(Reference {
        first,
        second: None,
        len: i,
    })
}

/// `entity[name]`: names with one code point. The name carries its `;` when it has one.
fn entity(name: &[u8]) -> Option<char> {
    ENTITY
        .binary_search_by(|(key, _)| key.as_bytes().cmp(name))
        .ok()
        .and_then(|index| ENTITY.get(index))
        .map(|&(_, ch)| ch)
}

/// `entity2[name]`: names with two code points.
fn entity2(name: &[u8]) -> Option<(char, char)> {
    ENTITY2
        .binary_search_by(|(key, _, _)| key.as_bytes().cmp(name))
        .ok()
        .and_then(|index| ENTITY2.get(index))
        .map(|&(_, first, second)| (first, second))
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    fn run(input: &str) -> (String, bool) {
        let out = html_entity_decode(input.as_bytes());
        (
            String::from_utf8(out.value.into_owned()).unwrap(),
            out.changed,
        )
    }

    /// Every name of both tables, as Coraza decodes it: whole, followed by text, cut one byte short and with an
    /// `x` after it, which reach the semicolon-less and the prefix paths of `unescapeEntity`.
    #[test]
    fn every_named_reference_matches_coraza() {
        let names = ENTITY
            .iter()
            .map(|entry| entry.0)
            .chain(ENTITY2.iter().map(|entry| entry.0));
        let mut count = 0_usize;
        for name in names {
            let mut inputs = vec![
                format!("&{name}"),
                format!("a&{name}b"),
                format!("&{name}x"),
                format!("&{name}=1"),
            ];
            if let Some(cut) = name.get(..name.len().saturating_sub(1)) {
                inputs.push(format!("&{cut}"));
            }
            for input in inputs {
                let out = html_entity_decode(input.as_bytes());
                foulwaf_oracle_client::assert_transform_parity(
                    "htmlEntityDecode",
                    input.as_bytes(),
                    &out.value,
                );
                count += 1;
            }
        }
        eprintln!("htmlEntityDecode: {count} generated references identical to Coraza");
    }

    /// Decimal and hexadecimal references, with and without `;`: every 97th code up to a little over the last code
    /// point, and every code around the surrogates, the last code point and zero.
    #[test]
    fn numeric_references_match_coraza() {
        let mut count = 0_usize;
        for code in (0..0x0011_0100_u32)
            .step_by(97)
            .chain(0xD700..0xE100)
            .chain(0x0010_FF00..0x0011_0100)
            .chain(0..0x400)
        {
            for input in [
                format!("&#{code};"),
                format!("&#x{code:X};"),
                format!("&#{code}"),
                format!("&#X{code:x}z"),
            ] {
                let out = html_entity_decode(input.as_bytes());
                foulwaf_oracle_client::assert_transform_parity(
                    "htmlEntityDecode",
                    input.as_bytes(),
                    &out.value,
                );
                count += 1;
            }
        }
        eprintln!("htmlEntityDecode: {count} generated numeric references identical to Coraza");
    }

    #[test]
    fn the_tables_are_sorted_by_byte() {
        assert!(
            ENTITY
                .windows(2)
                .all(|pair| pair[0].0.as_bytes() < pair[1].0.as_bytes())
        );
        assert!(
            ENTITY2
                .windows(2)
                .all(|pair| pair[0].0.as_bytes() < pair[1].0.as_bytes())
        );
        assert!(ENTITY.iter().all(|&(_, ch)| ch != '\0'));
    }

    #[test]
    fn named_references_decode_with_or_without_semicolon() {
        assert_eq!(run("a&lt;b&gt;&amp;&quot;"), ("a<b>&\"".to_owned(), true));
        assert_eq!(run("&lt b"), ("< b".to_owned(), true));
        assert_eq!(run("&AMP;&Eacute;"), ("&\u{c9}".to_owned(), true));
    }

    #[test]
    fn a_longest_legacy_prefix_decodes() {
        // `amp` is an entity without a semicolon; `ampfoo` is not a name.
        assert_eq!(run("&ampfoo"), ("&foo".to_owned(), true));
        assert_eq!(run("&notit;"), ("\u{ac}it;".to_owned(), true));
        assert_eq!(run("&xyz"), ("&xyz".to_owned(), false));
        // The prefix search goes from the longest prefix down to two letters (`j > 1`).
        assert_eq!(run("&ltfoo"), ("<foo".to_owned(), true));
    }

    #[test]
    fn unknown_and_partial_references_stay() {
        for input in [
            "&",
            "&&",
            "&;",
            "&unknown;",
            "&#",
            "&#x",
            "&#;",
            "&#xg",
            "a & b",
            "&#a;",
        ] {
            let (out, changed) = run(input);
            assert_eq!(out, input);
            assert!(!changed, "{input}");
        }
    }

    #[test]
    fn two_code_point_references_decode_to_both() {
        assert_eq!(run("&NotEqualTilde;"), ("\u{2242}\u{338}".to_owned(), true));
    }

    #[test]
    fn numeric_references_decode() {
        assert_eq!(run("&#65;&#x41;&#X41;&#65"), ("AAAA".to_owned(), true));
        assert_eq!(run("&#x1F600;"), ("\u{1f600}".to_owned(), true));
        assert_eq!(run("&#38;"), ("&".to_owned(), true));
    }

    #[test]
    fn numeric_references_out_of_range_become_u_fffd() {
        assert_eq!(run("&#0;").0, "\u{fffd}");
        assert_eq!(run("&#xD800;").0, "\u{fffd}");
        assert_eq!(run("&#x110000;").0, "\u{fffd}");
        // The accumulator stops at 0x10FFFF, so a long run does not wrap.
        assert_eq!(run("&#99999999999999999999;").0, "\u{fffd}");
        assert_eq!(run("&#xFFFFFFFFFFFFFFFF;").0, "\u{fffd}");
    }

    #[test]
    fn the_windows_1252_range_is_remapped() {
        assert_eq!(run("&#128;&#x9f;&#150;").0, "\u{20ac}\u{178}\u{2013}");
        // 0x0D is a no-op, 0xA0 is a plain NBSP.
        assert_eq!(run("&#13;&#160;").0, "\r\u{a0}");
    }

    #[test]
    fn the_flag_is_set_when_the_value_changed_even_to_the_same_length() {
        // `&#0` is three bytes and `U+FFFD` is three bytes.
        assert_eq!(run("&#0"), ("\u{fffd}".to_owned(), true));
        assert!(run("&#00;").1);
        // `&nGt;` is five bytes and decodes to six, so three of them and `&lt;` give as many bytes as they took
        // (`testing/engine/transformations.go:202-213`, rule 811).
        let (value, changed) = run("&lt;script>&nGt;&nGt;&nGt;");
        assert_eq!(value.len(), "&lt;script>&nGt;&nGt;&nGt;".len());
        assert_eq!(
            value,
            "<script>\u{226b}\u{20d2}\u{226b}\u{20d2}\u{226b}\u{20d2}"
        );
        assert!(changed);
    }

    #[test]
    fn an_input_without_a_reference_is_borrowed() {
        for input in [&b"plain"[..], b"a & b", b"&unknown;"] {
            assert!(matches!(html_entity_decode(input).value, Cow::Borrowed(_)));
        }
    }

    #[test]
    fn bytes_that_are_not_utf8_pass_through() {
        let out = html_entity_decode(b"\xff&lt;\x80");
        assert_eq!(out.value.as_ref(), b"\xff<\x80");
    }
}
