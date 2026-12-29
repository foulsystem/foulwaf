// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The regex table: every pattern of the program compiled once, eagerly, in byte mode (D8, D122).
//!
//! `@rx` patterns compile as `(?s)` over bytes with Unicode off, as Coraza does (`coraza v3.9.0:internal/operators/rx.go:137-147`
//! for the flags, `multilineregex_default.go:10` for the default, D122): `^` and `$` match only at the ends of the value.
//! `\x{HH}` is rewritten to `\xHH` first: the `regex` crate rejects the braced form in byte mode and Go accepts it
//! (`docs/research/regex.md`). An `@rx` `\s` holds the vertical tab, as PCRE's and the `regex` crate's do
//! (`coraza v3.9.0:internal/operators/rx_space.go:11-14`, D129). Selector patterns (`ARGS:/^id_/`), of a rule or of a
//! `ctl`, compile as `(?s)` too, keep Go's `\s` and `\S`, which lack the vertical tab, and ignore case where the keys
//! they match are lowercased and the pattern holds a capital (`coraza v3.9.0:internal/corazawaf/rule.go:695-710`,
//! `:788-793`, `internal/actions/ctl.go:437-439`, D7, D129).
//!
//! An `@rx` pattern that has a class taking every non-ASCII byte (`.`, `[^=]`, `\W`) reads characters by running its
//! byte regex on a folded copy of the value (`operator/fold.rs`, D203). One whose syntax tree also names a non-ASCII
//! character (`é`, `\x{2019}`) or has a Unicode class (`(?u:.)`) gets a second regex, which reads characters, built
//! from the byte regex's syntax tree (`runes.rs`, D148); the table holds both. CRS has no such pattern.
//!
//! Compile-time code: it allocates freely, it is not the request path (D51).

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use regex::bytes::{Regex, RegexBuilder};
use regex_syntax::ParserBuilder;
use regex_syntax::hir::Hir;

use super::ir::{Characters, FoldWhen, Reading, RegexId, Rx, Site};
use super::needs::needs;
use super::runes;
use crate::operator::ByteSet;
use crate::program::CompileError;
use crate::transform::to_lower;

/// How a pattern is compiled; part of the table's key, because the same text compiles to different automata.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Flavor {
    /// An `@rx` operand: `(?s)`, PCRE's `\s`.
    Operator,
    /// A selector pattern: `(?s)`, Go's `\s`, and case-insensitive when [`folds_case`] says so.
    Selector { case_insensitive: bool },
}

/// The deduplicated regexes of a program, in the order they were first needed.
#[derive(Debug, Default)]
pub(crate) struct Regexes {
    compiled: Vec<Regex>,
    index: HashMap<(String, Flavor), RegexId>,
    /// The reading of each `@rx` operand and what its matches need (D265), by its byte regex.
    operands: HashMap<RegexId, (Reading, Arc<[ByteSet]>)>,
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

    /// The `@rx` operand `pattern`: its byte regex, how it reads characters (D148, D203), and the sets of bytes its
    /// matches need (D265), compiled the first time. A pattern that names a non-ASCII character gets the regex that
    /// reads them.
    ///
    /// # Errors
    ///
    /// [`CompileError::Invalid`] at `site` when the `regex` crate rejects the pattern, or the regex that reads its
    /// characters, which only a pattern that names a non-ASCII character has.
    pub(crate) fn intern_rx(
        &mut self,
        pattern: &str,
        site: &Site,
    ) -> Result<(Rx, Arc<[ByteSet]>), CompileError> {
        let bytes = self.intern(pattern, Flavor::Operator, site)?;
        if let Some((reading, needs)) = self.operands.get(&bytes) {
            return Ok((
                Rx {
                    bytes,
                    reading: *reading,
                },
                Arc::clone(needs),
            ));
        }
        let invalid = |reason: String| CompileError::Invalid {
            reason,
            file: site.file.to_string(),
            line: site.line,
        };
        let hir = parse(pattern);
        let reading = match hir.as_ref().and_then(|hir| tree(pattern, hir)) {
            Some(tree) => {
                let characters = if tree.names_a_character {
                    let twin = Regex::new(&tree.characters.to_string()).map_err(|error| {
                        invalid(format!("regex {pattern:?}, read as characters: {error}"))
                    })?;
                    let id = RegexId(self.compiled.len());
                    self.compiled.push(twin);
                    Characters::Twin(id)
                } else {
                    // A pattern that names no non-ASCII character counts characters exactly when a class that takes
                    // every non-ASCII byte stands outside a `*` or a `+` (`runes::analyse`): only the others can
                    // be read on the value first (D210).
                    Characters::Folded(if tree.counts {
                        FoldWhen::Always
                    } else {
                        FoldWhen::BytesMatch
                    })
                };
                if tree.counts {
                    Reading::CharactersThenBytes(characters)
                } else {
                    Reading::Characters(characters)
                }
            }
            None => Reading::Bytes,
        };
        let needs: Arc<[ByteSet]> = hir.as_ref().map_or_else(Vec::new, needs).into();
        self.operands.insert(bytes, (reading, Arc::clone(&needs)));
        Ok((Rx { bytes, reading }, needs))
    }

    /// The compiled regex `id` names.
    pub(crate) fn get(&self, id: RegexId) -> Option<&Regex> {
        self.compiled.get(id.0)
    }

    /// Every compiled regex, `RegexId` indexing them.
    pub(crate) fn all(&self) -> &[Regex] {
        &self.compiled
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

    /// How many `@rx` operands read characters, and how many of those retry on the bytes: the numbers of
    /// [`Stats`](super::Stats).
    pub(crate) fn characters(&self) -> (usize, usize) {
        self.operands.values().fold(
            (0, 0),
            |(characters, retried), (reading, _)| match reading {
                Reading::Bytes => (characters, retried),
                Reading::Characters(_) => (characters.saturating_add(1), retried),
                Reading::CharactersThenBytes(_) => {
                    (characters.saturating_add(1), retried.saturating_add(1))
                }
            },
        )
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
    let selector = matches!(flavor, Flavor::Selector { .. });
    let source = rewrite_escapes(pattern, selector);
    let mut builder = RegexBuilder::new(&source);
    builder.unicode(false).dot_matches_new_line(true);
    if let Flavor::Selector { case_insensitive } = flavor {
        builder.case_insensitive(case_insensitive);
    }
    builder.build()
}

/// The regex that reads the characters of `pattern`, whether or not the pattern needs one: what D148 built for every
/// such pattern, and what the differential test of D203 compares the folded byte regex with.
#[cfg(test)]
pub(crate) fn twin(pattern: &str) -> Option<Regex> {
    Regex::new(&tree(pattern, &parse(pattern)?)?.characters.to_string()).ok()
}

/// What an `@rx` pattern that reads characters reads them with (D148).
struct Tree {
    /// The syntax tree of the regex that reads characters.
    characters: Hir,
    /// Whether the pattern counts characters, so Coraza retries it on the bytes.
    counts: bool,
    /// Whether the syntax tree, not the text, names a non-ASCII character or has a Unicode class: the pattern then
    /// cannot read characters on the folded copy of a value.
    names_a_character: bool,
}

/// The tree of `pattern`'s regex that reads characters, or `None` when the byte regex reads them as Coraza does: the
/// pattern names a byte of 0x80 or above, so Coraza reads bytes (`coraza v3.9.0:internal/operators/rx.go:149-154`),
/// or no class of it takes a non-ASCII byte.
fn tree(pattern: &str, hir: &Hir) -> Option<Tree> {
    if runes::names_a_high_byte(pattern) {
        return None;
    }
    let analysis = runes::analyse(hir);
    Some(Tree {
        characters: runes::characters(hir)?,
        counts: analysis.counts,
        names_a_character: analysis.names_a_character,
    })
}

/// The syntax tree of an `@rx` operand, in the byte regex's own syntax: what [`build`] gives `RegexBuilder` for it.
/// `None` when the parser rejects the pattern: [`build`] rejects it too.
fn parse(pattern: &str) -> Option<Hir> {
    ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .dot_matches_new_line(true)
        .build()
        .parse(&rewrite_escapes(pattern, false))
        .ok()
}

/// Whether a selector pattern ignores case: only when Go's `strings.ToLower` changes it ([`to_lower`]), as Coraza
/// adds `(?i)` only then (`coraza v3.9.0:internal/corazawaf/rule.go:695-701`), so `/\x41/` never matches a folded
/// key. Every key the engine selects by pattern is folded: `XML`, whose keys keep their case, takes no pattern (D2).
pub(crate) fn folds_case(pattern: &str) -> bool {
    matches!(to_lower(pattern), Cow::Owned(_))
}

/// What Go's `\s` and `\S` are (`regexp/syntax` `perl_groups.go`: `\s` is `[\t\n\f\r ]`), which a selector keeps
/// (D67). The `regex` crate's ASCII `\s` also holds the vertical tab, as an `@rx` one does (D129). A nested class is
/// valid in a class (`[\s\S]`, `[^\s/]`). The space is `\x20`, not a literal one, which a `(?x)` flag would drop.
const GO_SPACE: &str = r"[\t\n\f\r\x20]";
const GO_NOT_SPACE: &str = r"[^\t\n\f\r\x20]";

/// Rewrites `\x{H}` and `\x{HH}` to `\xHH`, and, when `go_space`, `\s`, `\S` to Go's sets, leaving every other escape,
/// and a braced form of more digits, alone.
///
/// An escaped backslash is read as a pair, so `\\x{41}` stays a backslash followed by the text `x{41}`.
fn rewrite_escapes(pattern: &str, go_space: bool) -> Cow<'_, str> {
    let spaces = go_space && (pattern.contains("\\s") || pattern.contains("\\S"));
    if !pattern.contains("\\x{") && !spaces {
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
        if let Some(tail) = after.strip_prefix('s').filter(|_| go_space) {
            out.push_str(GO_SPACE);
            rest = tail;
            continue;
        }
        if let Some(tail) = after.strip_prefix('S').filter(|_| go_space) {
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
        assert_eq!(rewrite_escapes(r"[\x{0A}\x{d}]", false), r"[\x0A\x0d]");
        assert_eq!(rewrite_escapes(r"\x{9}x", true), r"\x09x");
    }

    #[test]
    fn escaped_backslash_before_a_brace_is_not_a_hex_escape() {
        assert_eq!(rewrite_escapes(r"\\x{41}", true), r"\\x{41}");
        assert_eq!(rewrite_escapes(r"\\\x{41}", true), r"\\\x41");
    }

    const PLAIN: Flavor = Flavor::Selector {
        case_insensitive: false,
    };

    /// D67: a selector's `\s` is Go's, without the vertical tab.
    #[test]
    fn selector_space_is_go_space_without_the_vertical_tab() {
        assert_eq!(
            rewrite_escapes(r"a\sb\S", true),
            r"a[\t\n\f\r\x20]b[^\t\n\f\r\x20]"
        );
        assert_eq!(rewrite_escapes(r"\\s", true), r"\\s");
        let regex = build(r"a\sb", PLAIN).expect("compiles");
        assert!(regex.is_match(b"a\tb") && regex.is_match(b"a b") && regex.is_match(b"a\x0cb"));
        assert!(!regex.is_match(b"a\x0bb"), "Go's \\s has no vertical tab");
        let not_space = build(r"^\S$", PLAIN).expect("compiles");
        assert!(
            not_space.is_match(b"\x0b"),
            "a vertical tab is not a space, so `\\S` matches it"
        );
        assert!(!not_space.is_match(b" ") && !not_space.is_match(b"\t"));
        let class = build(r"[^\s/]+$", PLAIN).expect("compiles");
        assert!(class.is_match(b"\x0b"), "a vertical tab is not a space");
        let both = build(r"^[\s\S]$", PLAIN).expect("compiles");
        assert!(both.is_match(b"\x0b") && both.is_match(b" "));
    }

    /// D129, `coraza v3.9.0:internal/operators/rx_space.go:11-14`: an `@rx` `\s` is PCRE's, with the vertical tab.
    #[test]
    fn operator_space_holds_the_vertical_tab() {
        assert!(matches!(
            rewrite_escapes(r"a\sb\S", false),
            Cow::Borrowed(_)
        ));
        assert_eq!(rewrite_escapes(r"\s\x{9}", false), r"\s\x09");
        let regex = build(r"^a\sb$", Flavor::Operator).expect("compiles");
        assert!(regex.is_match(b"a\x0bb") && regex.is_match(b"a\tb") && regex.is_match(b"a b"));
        let not_space = build(r"^\S$", Flavor::Operator).expect("compiles");
        assert!(!not_space.is_match(b"\x0b") && not_space.is_match(b"a"));
        let class = build(r"^[^\s/]$", Flavor::Operator).expect("compiles");
        assert!(!class.is_match(b"\x0b") && class.is_match(b"a"));
    }

    #[test]
    fn patterns_without_the_braced_form_are_borrowed() {
        assert!(matches!(
            rewrite_escapes(r"a\x41\d+", true),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn more_than_two_digits_is_left_alone() {
        assert_eq!(rewrite_escapes(r"\x{100}", true), r"\x{100}");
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

    /// D129: `coraza v3.9.0:internal/corazawaf/rule.go:788-793` compiles a selector as `(?s)`.
    #[test]
    fn selector_flavor_is_dot_all_and_may_ignore_case() {
        let regex = build(
            "^id.x$",
            Flavor::Selector {
                case_insensitive: true,
            },
        )
        .expect("compiles");
        assert!(regex.is_match(b"IDAX"));
        assert!(regex.is_match(b"id\nx"), "dot matches a newline");
        assert!(!build("^id$", PLAIN).expect("compiles").is_match(b"ID"));
    }

    /// D129: `coraza v3.9.0:internal/corazawaf/rule.go:695-701` adds `(?i)` only to a pattern with a capital.
    #[test]
    fn a_selector_folds_case_when_it_holds_a_capital() {
        assert!(folds_case("^ID_"));
        assert!(folds_case("^id_É"));
        assert!(!folds_case(r"^\x41"), "an escaped capital is not one");
        assert!(!folds_case("^id_"));
        assert!(folds_case("\u{1c5}"), "a title-case letter lowers");
        assert!(!folds_case("\u{1c89}"), "Go's tables do not lower U+1C89");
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
