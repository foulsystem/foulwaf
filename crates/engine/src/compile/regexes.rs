//! The regex table: every pattern of the program compiled once, eagerly, in byte mode (D8, D122).
//!
//! `@rx` patterns compile as `(?s)` over bytes with Unicode off, as Coraza does (`coraza v3.9.0:internal/operators/rx.go:137-147`
//! for the flags, `multilineregex_default.go:10` for the default, D122): `^` and `$` match only at the ends of the value.
//! `\x{HH}` is rewritten to `\xHH` first: the `regex` crate rejects the braced form in byte mode and Go accepts it (`docs/research/regex.md`); `\s` and `\S` become Go's sets, which lack the vertical tab (D67). Selector patterns (`ARGS:/^id_/`) compile without `s` and `m`, as
//! Coraza compiles them (`coraza 4e7f9751:internal/corazawaf/rule.go:606-640`), and ignore case where the keys they
//! match are lowercased (D7).
//!
//! Compile-time code: it allocates freely, it is not the request path (D51).

use std::borrow::Cow;
use std::collections::HashMap;

use regex::bytes::{Regex, RegexBuilder};

use super::ir::{RegexId, Site};
use crate::program::CompileError;

/// How a pattern is compiled; part of the table's key, because the same text compiles to different automata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Flavor {
    /// An `@rx` operand: `(?s)`.
    Operator,
    /// A selector pattern: plain, and case-insensitive when its collection's keys are lowercased.
    Selector { case_insensitive: bool },
}

/// The deduplicated regexes of a program, in the order they were first needed.
#[derive(Debug, Default)]
pub(crate) struct Regexes {
    compiled: Vec<Regex>,
    index: HashMap<(String, Flavor), RegexId>,
}

impl Regexes {
    /// Returns the id of `pattern`'s compiled form, compiling it the first time.
    ///
    /// # Errors
    ///
    /// [`CompileError::Invalid`] at `site` when the `regex` crate rejects the pattern.
    pub(crate) fn intern(
        &mut self,
        pattern: &str,
        flavor: Flavor,
        site: &Site,
    ) -> Result<RegexId, CompileError> {
        let key = (pattern.to_owned(), flavor);
        if let Some(&id) = self.index.get(&key) {
            return Ok(id);
        }
        let regex = build(pattern, flavor).map_err(|error| CompileError::Invalid {
            reason: format!("regex {pattern:?}: {error}"),
            file: site.file.to_string(),
            line: site.line,
        })?;
        let id = RegexId(self.compiled.len());
        self.compiled.push(regex);
        self.index.insert(key, id);
        Ok(id)
    }

    /// The compiled regex `id` names.
    pub(crate) fn get(&self, id: RegexId) -> Option<&Regex> {
        self.compiled.get(id.0)
    }

    /// How many `@rx` operands and how many selector patterns the table holds: the numbers of [`Stats`](super::Stats).
    pub(crate) fn counts(&self) -> (usize, usize) {
        let operators = self
            .index
            .keys()
            .filter(|(_, flavor)| matches!(flavor, Flavor::Operator))
            .count();
        (operators, self.index.len().saturating_sub(operators))
    }

    /// The compiled regexes, `RegexId` indexing them.
    pub(crate) fn into_boxed(self) -> Box<[Regex]> {
        self.compiled.into_boxed_slice()
    }
}

/// Compiles one pattern the way its `flavor` says.
///
/// # Errors
///
/// The `regex` crate's error when it rejects the pattern, or its compiled form exceeds the crate's size limit.
pub(crate) fn build(pattern: &str, flavor: Flavor) -> Result<Regex, regex::Error> {
    let source = rewrite_escapes(pattern);
    let mut builder = RegexBuilder::new(&source);
    builder.unicode(false);
    match flavor {
        Flavor::Operator => {
            builder.dot_matches_new_line(true);
        }
        Flavor::Selector { case_insensitive } => {
            builder.case_insensitive(case_insensitive);
        }
    }
    builder.build()
}

/// What Go's `\s` and `\S` are (`regexp/syntax` `perl_groups.go`: `\s` is `[\t\n\f\r ]`). The `regex` crate's ASCII `\s` also holds
/// the vertical tab, so a rule that tests `\s` would match `\x0b` here and not in Coraza (D67). A nested class is valid
/// in a class (`[\s\S]`, `[^\s/]`). The space is `\x20`, not a literal one, which a `(?x)` flag would drop.
const GO_SPACE: &str = r"[\t\n\f\r\x20]";
const GO_NOT_SPACE: &str = r"[^\t\n\f\r\x20]";

/// Rewrites `\x{H}` and `\x{HH}` to `\xHH`, and `\s`, `\S` to Go's sets, leaving every other escape, and a braced form of
/// more digits, alone.
///
/// An escaped backslash is read as a pair, so `\\x{41}` stays a backslash followed by the text `x{41}`.
fn rewrite_escapes(pattern: &str) -> Cow<'_, str> {
    if !pattern.contains("\\x{") && !pattern.contains("\\s") && !pattern.contains("\\S") {
        return Cow::Borrowed(pattern);
    }
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while let Some(at) = rest.find('\\') {
        let Some((before, escape)) = rest.split_at_checked(at) else {
            break;
        };
        out.push_str(before);
        let after = escape.strip_prefix('\\').unwrap_or(escape);
        if let Some((digits, tail)) = after
            .strip_prefix("x{")
            .and_then(|braced| braced.split_once('}'))
            .filter(|(digits, _)| {
                (1..=2).contains(&digits.len()) && digits.chars().all(|c| c.is_ascii_hexdigit())
            })
        {
            out.push_str("\\x");
            if digits.len() == 1 {
                out.push('0');
            }
            out.push_str(digits);
            rest = tail;
            continue;
        }
        // Go's `\s` is `[\t\n\f\r ]`, without the vertical tab the regex crate's ASCII `\s` has (D67).
        if let Some(tail) = after.strip_prefix('s') {
            out.push_str(GO_SPACE);
            rest = tail;
            continue;
        }
        if let Some(tail) = after.strip_prefix('S') {
            out.push_str(GO_NOT_SPACE);
            rest = tail;
            continue;
        }
        // Not a rewritten escape: copy the backslash and the character it escapes, so `\\` is consumed as a pair.
        out.push('\\');
        let mut chars = after.chars();
        if let Some(escaped) = chars.next() {
            out.push(escaped);
        }
        rest = chars.as_str();
    }
    out.push_str(rest);
    Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn braced_hex_is_rewritten_to_byte_form() {
        assert_eq!(rewrite_escapes(r"[\x{0A}\x{d}]"), r"[\x0A\x0d]");
        assert_eq!(rewrite_escapes(r"\x{9}x"), r"\x09x");
    }

    #[test]
    fn escaped_backslash_before_a_brace_is_not_a_hex_escape() {
        assert_eq!(rewrite_escapes(r"\\x{41}"), r"\\x{41}");
        assert_eq!(rewrite_escapes(r"\\\x{41}"), r"\\\x41");
    }

    #[test]
    fn perl_space_is_go_space_without_the_vertical_tab() {
        assert_eq!(
            rewrite_escapes(r"a\sb\S"),
            r"a[\t\n\f\r\x20]b[^\t\n\f\r\x20]"
        );
        assert_eq!(rewrite_escapes(r"\\s"), r"\\s");
        let regex = build(r"a\sb", Flavor::Operator).expect("compiles");
        assert!(regex.is_match(b"a\tb") && regex.is_match(b"a b") && regex.is_match(b"a\x0cb"));
        assert!(!regex.is_match(b"a\x0bb"), "Go's \\s has no vertical tab");
        let not_space = build(r"^\S$", Flavor::Operator).expect("compiles");
        assert!(
            not_space.is_match(b"\x0b"),
            "a vertical tab is not a space, so `\\S` matches it"
        );
        assert!(!not_space.is_match(b" ") && !not_space.is_match(b"\t"));
        let class = build(r"[^\s/]+$", Flavor::Operator).expect("compiles");
        assert!(class.is_match(b"\x0b"), "a vertical tab is not a space");
        let both = build(r"^[\s\S]$", Flavor::Operator).expect("compiles");
        assert!(both.is_match(b"\x0b") && both.is_match(b" "));
    }

    #[test]
    fn patterns_without_the_braced_form_are_borrowed() {
        assert!(matches!(rewrite_escapes(r"a\x41\d+"), Cow::Borrowed(_)));
    }

    #[test]
    fn more_than_two_digits_is_left_alone() {
        assert_eq!(rewrite_escapes(r"\x{100}"), r"\x{100}");
    }

    #[test]
    fn operator_flavor_is_dot_all_and_bytes() {
        let regex = build(r"^b.c$", Flavor::Operator).expect("compiles");
        assert!(regex.is_match(b"b\nc"), "dot matches a newline");
        assert!(
            regex.is_match(b"b\xffc"),
            "a byte that is not UTF-8 is a byte"
        );
        assert!(
            !build(r"^b$", Flavor::Operator)
                .expect("compiles")
                .is_match(b"ab")
        );
    }

    /// D122: no multi-line mode, as `coraza v3.9.0:internal/operators/rx.go:137-147` compiles by default.
    #[test]
    fn caret_and_dollar_match_only_at_the_ends_of_the_value() {
        let regex = build(r"^[0-9]+$", Flavor::Operator).expect("compiles");
        assert!(regex.is_match(b"123"));
        for value in [&b"123\nabc"[..], b"abc\n123", b"123\n", b"\n123"] {
            assert!(!regex.is_match(value), "{value:?}");
        }
        let per_line = build(r"(?m)^[0-9]+$", Flavor::Operator).expect("compiles");
        assert!(
            per_line.is_match(b"abc\n123"),
            "a `(?m)` in the pattern restores per-line anchors"
        );
    }

    #[test]
    fn selector_flavor_has_no_dot_all_and_may_ignore_case() {
        let regex = build(
            "^id.x$",
            Flavor::Selector {
                case_insensitive: true,
            },
        )
        .expect("compiles");
        assert!(regex.is_match(b"IDAX"));
        assert!(!regex.is_match(b"id\nx"));
        assert!(
            !build(
                "^id$",
                Flavor::Selector {
                    case_insensitive: false
                }
            )
            .expect("compiles")
            .is_match(b"ID")
        );
    }

    #[test]
    fn equal_patterns_share_an_id_and_flavors_do_not() {
        let site = Site {
            file: "t".into(),
            line: 1,
        };
        let mut regexes = Regexes::default();
        let a = regexes
            .intern("a+", Flavor::Operator, &site)
            .expect("compiles");
        let b = regexes
            .intern("a+", Flavor::Operator, &site)
            .expect("compiles");
        let c = regexes
            .intern(
                "a+",
                Flavor::Selector {
                    case_insensitive: false,
                },
                &site,
            )
            .expect("compiles");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(regexes.counts(), (1, 1));
    }

    #[test]
    fn a_bad_pattern_is_an_error_naming_its_place() {
        let site = Site {
            file: "bad.conf".into(),
            line: 7,
        };
        let error = Regexes::default()
            .intern("(", Flavor::Operator, &site)
            .expect_err("unbalanced");
        assert!(
            matches!(&error, CompileError::Invalid { file, line: 7, .. } if file == "bad.conf"),
            "{error}"
        );
    }
}
