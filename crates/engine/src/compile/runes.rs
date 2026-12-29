// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which `@rx` patterns read characters, and the regex that reads them (D148).
//!
//! Go compiles an `@rx` pattern in Unicode mode and reads a value's characters, so `.` or `[^=]` takes one whole
//! character where the byte regex (D8) takes one byte. Coraza reads bytes instead when the pattern names a byte of
//! 0x80 or above (`coraza v3.9.0:internal/operators/rx.go:149-154`), and retries a pattern that counts characters on
//! the bytes of a value that is not ASCII (`rx.go:169`, `:234-240`). This module answers those two questions for a
//! pattern, and builds the regex that reads characters from the byte regex's syntax tree.
//!
//! Ported from Coraza v3.9.0 (behaviour only, D24): `matchesArbitraryBytes` (`internal/operators/rx.go:317-370`) as
//! [`names_a_high_byte`], `countsMultibyte` (`internal/operators/rx_bytes.go:14-48`) as [`counts_characters`], and
//! their test tables. Compile-time code: it allocates freely, it is not the request path (D51).

use regex_syntax::hir::{
    Capture, Class, ClassBytes, ClassUnicode, ClassUnicodeRange, Hir, HirKind, Literal, Repetition,
};

/// Whether `pattern` names a byte of 0x80 or above with an escape, `\xHH`, `\x{HH}` or `\ooo`, which sends it to
/// Coraza's byte matcher (`rx.go:149-154`).
///
/// The scan is Go's, quirks included (`rx.go:320-370`): a backslash that starts no byte escape is passed over alone,
/// so the second backslash of `\\x80` starts one; a braced escape of more than two digits is a code point and is
/// skipped whole. Go also answers yes when the pattern, its escapes decoded, is not UTF-8; a `&str` with only ASCII
/// escapes decoded always is.
pub(super) fn names_a_high_byte(pattern: &str) -> bool {
    let mut rest = pattern.as_bytes();
    while let Some(at) = rest.iter().position(|&byte| byte == b'\\') {
        let Some(escape) = rest.get(at..) else {
            break;
        };
        let skip = match byte_escape(escape) {
            Escape::High => return true,
            Escape::Other(length) => length,
        };
        rest = escape.get(skip..).unwrap_or_default();
    }
    false
}

/// What the scan of [`names_a_high_byte`] reads at a backslash.
enum Escape {
    /// A byte escape that names a byte of 0x80 or above.
    High,
    /// Anything else, and how many bytes to pass over.
    Other(usize),
}

/// Reads the escape `escape` starts with as `rx.go:328-366` does with `strconv.UnquoteChar`; every byte escape spans
/// at least four bytes.
fn byte_escape(escape: &[u8]) -> Escape {
    let byte = |value: u32, length| {
        if value >= 0x80 {
            Escape::High
        } else {
            Escape::Other(length)
        }
    };
    match escape {
        // `rx.go:342-353`: `\x{HH}`, read as `\xHH`; more than two digits are a code point, skipped whole. Go skips
        // fewer than two one byte at a time, which comes to the same: `\x{` and at most one byte before `}` hold no
        // escape; nor does Go's `len(sub) >= 6` change the answer, as a shorter braced escape has at most one digit.
        [b'\\', b'x', b'{', digits @ ..] => {
            let Some(end) = digits.iter().position(|&b| b == b'}') else {
                return Escape::Other(1);
            };
            match digits.get(..end) {
                Some(&[high, low]) => hex(high, low)
                    .map_or(Escape::Other(1), |value| byte(value, end.saturating_add(4))),
                _ => Escape::Other(end.saturating_add(4)),
            }
        }
        [b'\\', b'x', high, low, ..] => {
            hex(*high, *low).map_or(Escape::Other(1), |value| byte(value, 4))
        }
        // Octal, at most `\377`.
        [
            b'\\',
            first @ b'0'..=b'7',
            second @ b'0'..=b'7',
            third @ b'0'..=b'7',
            ..,
        ] => {
            let value = [first, second, third]
                .iter()
                .filter_map(|&&digit| char::from(digit).to_digit(8))
                .fold(0_u32, |value, digit| {
                    value.saturating_mul(8).saturating_add(digit)
                });
            if value > 0xFF {
                Escape::Other(1)
            } else {
                byte(value, 4)
            }
        }
        _ => Escape::Other(1),
    }
}

/// The value of two hex digits.
fn hex(high: u8, low: u8) -> Option<u32> {
    let digit = |byte: u8| char::from(byte).to_digit(16);
    Some(digit(high)?.saturating_mul(16).saturating_add(digit(low)?))
}

/// What [`analyse`] answers about a pattern.
pub(super) struct Analysis {
    /// The pattern counts characters: a class that takes every non-ASCII byte (`.`, `[^=]`, `\W`) stands outside a `*`
    /// or `+` loop, and the pattern names no non-ASCII character (`rx_bytes.go:14-48`). Coraza retries such a pattern
    /// on the bytes when the characters do not match.
    pub(super) counts: bool,
    /// The pattern names a non-ASCII character, in a literal (`\x{2019}` is one, though ASCII text) or in a class that
    /// takes some non-ASCII bytes, or has a Unicode class that takes every character (`(?u:.)`) or a Unicode word
    /// boundary (`(?u:\b)`, `(?u:\B)`, `(?u:\b{start})`, which tell a word character from the rest by the character),
    /// which the byte regex reads as UTF-8. A folded copy of the value, with one 0xFF per character, cannot be read as
    /// characters then.
    pub(super) names_a_character: bool,
}

/// Reads `hir`, a pattern parsed in byte mode.
///
/// Go walks its own parse tree, and the byte-mode tree differs from it where neither CRS v4.32.0 nor Coraza's tests
/// go: `x{0,}` and `x{1,}` read here as `*` and `+`, and a class in `x{1}` as the class alone. An alternation of
/// single characters, which Go's parser merges into one class (`regexp/syntax` `parse.go`, `factor`), takes the loop
/// it stands in.
pub(super) fn analyse(hir: &Hir) -> Analysis {
    let mut found = Found::default();
    walk(hir, false, &mut found);
    Analysis {
        counts: found.counted && !found.named,
        names_a_character: found.named
            || found.unicode
            || hir.properties().look_set().contains_word_unicode(),
    }
}

/// What [`walk`] has seen so far.
#[derive(Default)]
struct Found {
    /// A class that takes every non-ASCII byte, outside a loop.
    counted: bool,
    /// A non-ASCII character, in a literal or a class that takes some non-ASCII bytes.
    named: bool,
    /// A Unicode class that takes every character: the byte-mode parser builds one only from a `(?u:` group.
    unicode: bool,
}

/// `rx_bytes.go:24-45`: a node's children stand in a loop when the node is `*` or `+`.
fn walk(hir: &Hir, in_loop: bool, found: &mut Found) {
    match hir.kind() {
        HirKind::Class(class) => match width(class) {
            Width::Ascii => {}
            Width::Every => {
                found.counted |= !in_loop;
                found.unicode |= matches!(class, Class::Unicode(_));
            }
            Width::Some => found.named = true,
        },
        HirKind::Literal(Literal(bytes)) => found.named |= !bytes.is_ascii(),
        HirKind::Repetition(repetition) => walk(
            &repetition.sub,
            repetition.max.is_none() && repetition.min <= 1,
            found,
        ),
        HirKind::Capture(capture) => walk(&capture.sub, false, found),
        HirKind::Concat(subs) => {
            for sub in subs {
                walk(sub, false, found);
            }
        }
        HirKind::Alternation(subs) => {
            let merged = in_loop && subs.iter().all(single_character);
            for sub in subs {
                walk(sub, merged, found);
            }
        }
        HirKind::Empty | HirKind::Look(_) => {}
    }
}

/// Whether `hir` takes exactly one character: what Go's parser merges into a class.
fn single_character(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Class(_) => true,
        HirKind::Literal(Literal(bytes)) => {
            std::str::from_utf8(bytes).is_ok_and(|text| text.chars().count() == 1)
        }
        _ => false,
    }
}

/// Which non-ASCII bytes or characters a class takes.
#[derive(PartialEq, Eq)]
enum Width {
    Ascii,
    /// Every non-ASCII byte; for Go, a class that reaches `unicode.MaxRune` (`rx_bytes.go:31`).
    Every,
    /// Some only.
    Some,
}

fn width(class: &Class) -> Width {
    match class {
        Class::Bytes(class) => {
            let mut missing = high_bytes();
            missing.difference(class);
            if missing.ranges().is_empty() {
                Width::Every
            } else if class.is_ascii() {
                Width::Ascii
            } else {
                Width::Some
            }
        }
        // Only a `(?u:` group builds one in byte mode; read as Go reads its classes.
        Class::Unicode(class) => match class.ranges().last() {
            Some(last) if last.end() == char::MAX => Width::Every,
            _ if class.is_ascii() => Width::Ascii,
            _ => Width::Some,
        },
    }
}

/// The bytes 0x80 to 0xFF.
fn high_bytes() -> ClassBytes {
    ClassBytes::new([regex_syntax::hir::ClassBytesRange::new(0x80, 0xFF)])
}

/// The tree of the regex that reads characters, from `hir`, a pattern parsed in byte mode: each class that takes
/// every non-ASCII byte takes, instead, its ASCII part or one non-ASCII character, as Go's class does. Everything else
/// is kept: ASCII classes, the ASCII case folding (Coraza's too, `coraza v3.9.0:internal/operators/rx_fold.go:14-16`,
/// `rx.go:135`), `\b` (ASCII in Go too), literals and captures.
///
/// `None` when no class takes a non-ASCII byte: the byte regex then reads characters as it reads bytes.
pub(super) fn characters(hir: &Hir) -> Option<Hir> {
    match hir.kind() {
        HirKind::Class(class) if width(class) == Width::Every => {
            Some(Hir::class(Class::Unicode(ascii_or_any(class))))
        }
        HirKind::Repetition(repetition) => characters(&repetition.sub).map(|sub| {
            Hir::repetition(Repetition {
                min: repetition.min,
                max: repetition.max,
                greedy: repetition.greedy,
                sub: Box::new(sub),
            })
        }),
        HirKind::Capture(capture) => characters(&capture.sub).map(|sub| {
            Hir::capture(Capture {
                index: capture.index,
                name: capture.name.clone(),
                sub: Box::new(sub),
            })
        }),
        HirKind::Concat(subs) => all_characters(subs).map(Hir::concat),
        HirKind::Alternation(subs) => all_characters(subs).map(Hir::alternation),
        HirKind::Class(_) | HirKind::Empty | HirKind::Literal(_) | HirKind::Look(_) => None,
    }
}

/// [`characters`] of each of `subs`, or `None` when none of them changes.
fn all_characters(subs: &[Hir]) -> Option<Vec<Hir>> {
    let widened: Vec<Option<Hir>> = subs.iter().map(characters).collect();
    if widened.iter().all(Option::is_none) {
        return None;
    }
    Some(
        widened
            .into_iter()
            .zip(subs)
            .map(|(widened, sub)| widened.unwrap_or_else(|| sub.clone()))
            .collect(),
    )
}

/// The ASCII part of `class`, and every non-ASCII character.
fn ascii_or_any(class: &Class) -> ClassUnicode {
    let mut ranges: Vec<ClassUnicodeRange> = match class {
        Class::Bytes(class) => class
            .ranges()
            .iter()
            .filter(|range| range.start().is_ascii())
            .map(|range| {
                ClassUnicodeRange::new(char::from(range.start()), char::from(range.end().min(0x7F)))
            })
            .collect(),
        Class::Unicode(class) => class
            .ranges()
            .iter()
            .filter(|range| range.start().is_ascii())
            .map(|range| ClassUnicodeRange::new(range.start(), range.end().min('\u{7F}')))
            .collect(),
    };
    ranges.push(ClassUnicodeRange::new('\u{80}', char::MAX));
    ClassUnicode::new(ranges)
}

#[cfg(test)]
mod tests;
