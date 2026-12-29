// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! D42's encoding mutations: fixed transforms of a payload, drawn from a seeded generator.
//!
//! A mutation writes the payload as text the rules decode (`%2527`, `%C0%A7`, `&#x3c;`, `\u0027`, `/**/`): what a
//! client sends so that the value the engine reads is not yet the attack, and a transformation (`t:urlDecodeUni`,
//! `t:htmlEntityDecode`, `t:jsDecode`, `t:removeComments`, `t:compressWhitespace`, ...) makes it one. A placement
//! (`place.rs`) then carries the text to the engine in its own escaping.

use std::fmt::Write as _;

/// `SplitMix64`: a deterministic generator without a dependency.
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) const fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub(crate) const fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `bound`, which is not zero.
    pub(crate) fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound).unwrap_or(u64::MAX).max(1);
        usize::try_from(self.next() % bound).unwrap_or(0)
    }

    /// True once in `one_in` draws.
    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    fn pick<'choices, T>(&mut self, from: &'choices [T]) -> Option<&'choices T> {
        from.get(self.below(from.len()))
    }
}

/// One of D42's transforms; [`Mutation::Identity`] is the payload as it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mutation {
    Identity,
    DoubleUrlEncode,
    OverlongUtf8,
    FullWidth,
    HtmlEntities,
    UnicodeEscapes,
    CaseToggle,
    SqlComments,
    Whitespace,
}

impl Mutation {
    pub(crate) const ALL: [Self; 9] = [
        Self::Identity,
        Self::DoubleUrlEncode,
        Self::OverlongUtf8,
        Self::FullWidth,
        Self::HtmlEntities,
        Self::UnicodeEscapes,
        Self::CaseToggle,
        Self::SqlComments,
        Self::Whitespace,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::DoubleUrlEncode => "double-url-encode",
            Self::OverlongUtf8 => "overlong-utf8",
            Self::FullWidth => "full-width",
            Self::HtmlEntities => "html-entities",
            Self::UnicodeEscapes => "unicode-escapes",
            Self::CaseToggle => "case-toggle",
            Self::SqlComments => "sql-comments",
            Self::Whitespace => "whitespace",
        }
    }

    /// The payload, mutated. The same generator state gives the same bytes.
    pub(crate) fn apply(self, rng: &mut Rng, input: &[u8]) -> Vec<u8> {
        match self {
            Self::Identity => input.to_vec(),
            Self::DoubleUrlEncode => double_url_encode(rng, input),
            Self::OverlongUtf8 => overlong_utf8(rng, input),
            Self::FullWidth => full_width(rng, input),
            Self::HtmlEntities => html_entities(rng, input),
            Self::UnicodeEscapes => unicode_escapes(rng, input),
            Self::CaseToggle => case_toggle(rng, input),
            Self::SqlComments => sql_comments(rng, input),
            Self::Whitespace => whitespace(rng, input),
        }
    }
}

/// A byte the transforms leave to the letters' own rules: a letter or a digit.
const fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

/// A hexadecimal digit pair of `byte`, in one case for the whole call.
fn hex(out: &mut String, upper: bool, byte: u8) {
    let _ = if upper {
        write!(out, "{byte:02X}")
    } else {
        write!(out, "{byte:02x}")
    };
}

/// `%XX` of a byte, then the `%` encoded again: `'` becomes `%2527`. Every byte but a letter or digit; a letter or digit
/// one time in four.
fn double_url_encode(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let upper = rng.chance(2);
    let mut out = String::new();
    let mut plain = Vec::new();
    for &byte in input {
        if is_word(byte) && !rng.chance(4) {
            plain.push(byte);
            continue;
        }
        out.push_str(&String::from_utf8_lossy(&std::mem::take(&mut plain)));
        out.push_str("%25");
        hex(&mut out, upper, byte);
    }
    out.push_str(&String::from_utf8_lossy(&plain));
    out.into_bytes()
}

/// An ASCII byte as its overlong UTF-8 sequence in `%XX` text: two bytes, or three one time in four. Bytes of 0x80
/// and up stay.
fn overlong_utf8(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let upper = rng.chance(2);
    let mut out = Vec::new();
    for &byte in input {
        let wanted = byte < 0x80 && (!is_word(byte) || rng.chance(4));
        if !wanted {
            out.push(byte);
            continue;
        }
        let mut text = String::new();
        if rng.chance(4) {
            for part in [0xE0, 0x80 | (byte >> 6), 0x80 | (byte & 0x3F)] {
                text.push('%');
                hex(&mut text, upper, part);
            }
        } else {
            for part in [0xC0 | (byte >> 6), 0x80 | (byte & 0x3F)] {
                text.push('%');
                hex(&mut text, upper, part);
            }
        }
        out.extend_from_slice(text.as_bytes());
    }
    out
}

/// A printable ASCII byte as its full-width form, U+FF01 to U+FF5E, and a space as U+3000; each one time in two.
fn full_width(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &byte in input {
        let wide = match byte {
            0x21..=0x7E => char::from_u32(0xFF01 + u32::from(byte) - 0x21),
            b' ' => Some('\u{3000}'),
            _ => None,
        };
        match wide {
            Some(wide) if rng.chance(2) => {
                let mut buffer = [0; 4];
                out.extend_from_slice(wide.encode_utf8(&mut buffer).as_bytes());
            }
            _ => out.push(byte),
        }
    }
    out
}

/// A character reference of the HTML special characters, in a name, decimal or hexadecimal, with leading zeros and
/// without the semicolon now and then; one letter in five.
fn html_entities(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &byte in input {
        let name = match byte {
            b'<' => Some("lt"),
            b'>' => Some("gt"),
            b'"' => Some("quot"),
            b'&' => Some("amp"),
            b'\'' => Some("apos"),
            _ => None,
        };
        let wanted =
            name.is_some() || byte == b'(' || byte == b')' || (is_word(byte) && rng.chance(5));
        if !wanted {
            out.push(byte);
            continue;
        }
        let mut text = String::from("&");
        match (name, rng.below(3)) {
            (Some(name), 0) => text.push_str(name),
            (_, 1) => {
                let _ = write!(text, "#{}{byte}", "0".repeat(rng.below(3)));
            }
            _ => {
                let _ = write!(text, "#x{}", "0".repeat(rng.below(3)));
                hex(&mut text, rng.chance(2), byte);
            }
        }
        if !rng.chance(6) {
            text.push(';');
        }
        out.extend_from_slice(text.as_bytes());
    }
    out
}

/// `\u00XX` of every ASCII byte that is not a letter or digit, and of a letter or digit one time in four.
fn unicode_escapes(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let upper = rng.chance(2);
    let mut out = Vec::new();
    for &byte in input {
        if byte < 0x80 && byte != b' ' && (!is_word(byte) || rng.chance(4)) {
            let mut text = String::from("\\u00");
            hex(&mut text, upper, byte);
            out.extend_from_slice(text.as_bytes());
        } else {
            out.push(byte);
        }
    }
    out
}

/// Each letter in upper or lower case, one time in two.
fn case_toggle(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    input
        .iter()
        .map(|&byte| {
            if !byte.is_ascii_alphabetic() {
                byte
            } else if rng.chance(2) {
                byte.to_ascii_uppercase()
            } else {
                byte.to_ascii_lowercase()
            }
        })
        .collect()
}

/// Each space as `/**/` three times in four; and `/**/` inside a letter run of four or more, one time in two.
fn sql_comments(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &byte in input {
        if byte == b' ' && !rng.chance(4) {
            out.extend_from_slice(b"/**/");
        } else {
            out.push(byte);
        }
    }
    if rng.chance(2) {
        let mut runs = Vec::new();
        let mut start = None;
        for (at, byte) in out.iter().chain(b" ").enumerate() {
            match (byte.is_ascii_alphabetic(), start) {
                (true, None) => start = Some(at),
                (false, Some(from)) => {
                    if at - from >= 4 {
                        runs.push((from, at));
                    }
                    start = None;
                }
                _ => {}
            }
        }
        if let Some(&(from, to)) = rng.pick(&runs) {
            let at = from + 1 + rng.below(to - from - 1);
            out.splice(at..at, *b"/**/");
        }
    }
    out
}

/// What a space can be: another C0 space, a no-break space, a doubled space, a `+`, and the percent-encoded forms.
const WHITESPACE: &[&[u8]] = &[
    b"\t",
    b"\n",
    b"\x0b",
    b"\x0c",
    b"\r",
    b"  ",
    b"+",
    b"%20",
    b"%09",
    b"%0a",
    b"%0b",
    b"%0c",
    b"%0d",
    b"%a0",
    b"\xc2\xa0",
];

/// Each space as another whitespace, three times in four.
fn whitespace(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for &byte in input {
        match (byte, rng.pick(WHITESPACE)) {
            (b' ', Some(space)) if !rng.chance(4) => out.extend_from_slice(space),
            _ => out.push(byte),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(mutation: Mutation, input: &[u8]) -> String {
        String::from_utf8_lossy(&mutation.apply(&mut Rng::new(7), input)).into_owned()
    }

    #[test]
    fn the_same_seed_gives_the_same_bytes() {
        for mutation in Mutation::ALL {
            let input = b"1' UNION SELECT <script>alert(1)</script>";
            assert_eq!(
                mutation.apply(&mut Rng::new(42), input),
                mutation.apply(&mut Rng::new(42), input)
            );
        }
    }

    #[test]
    fn a_special_character_is_encoded_twice() {
        let out = run(Mutation::DoubleUrlEncode, b"'");
        assert!(out.eq_ignore_ascii_case("%2527"), "{out}");
    }

    #[test]
    fn a_slash_has_an_overlong_form() {
        let out = run(Mutation::OverlongUtf8, b"/");
        assert!(
            ["%c0%af", "%e0%80%af"].contains(&out.to_ascii_lowercase().as_str()),
            "{out}"
        );
    }

    #[test]
    fn full_width_output_is_utf8_and_keeps_the_length_in_characters() {
        let out = run(Mutation::FullWidth, b"select * from t");
        assert_eq!(out.chars().count(), 15);
    }

    #[test]
    fn html_special_characters_become_references() {
        let out = run(Mutation::HtmlEntities, b"<>\"'&");
        assert_eq!(out.matches('&').count(), 5, "{out}");
    }

    #[test]
    fn a_quote_becomes_a_unicode_escape() {
        let out = run(Mutation::UnicodeEscapes, b"'");
        assert!(out.eq_ignore_ascii_case("\\u0027"), "{out}");
    }

    #[test]
    fn case_toggling_keeps_the_letters() {
        let out = run(Mutation::CaseToggle, b"UNION select 1");
        assert!(out.eq_ignore_ascii_case("union select 1"), "{out}");
    }

    #[test]
    fn sql_comments_replace_or_enter_words() {
        let out = run(Mutation::SqlComments, b"union select");
        assert!(out.contains("/**/"), "{out}");
    }

    #[test]
    fn whitespace_variants_leave_no_text_unchanged_without_a_space() {
        assert_eq!(run(Mutation::Whitespace, b"union"), "union");
    }
}
