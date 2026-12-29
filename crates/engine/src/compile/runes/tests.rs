// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The two predicates on Coraza's own tables (ported, D24: `coraza v3.9.0:internal/operators/rx_bytes_test.go` and
//! `rx_byte_escape_test.go`), and the tree of the regex that reads characters.

use regex::bytes::Regex;
use regex_syntax::ParserBuilder;

use super::*;

/// What `compile/regexes.rs` parses an `@rx` pattern with.
fn parse(pattern: &str) -> Option<Hir> {
    ParserBuilder::new()
        .unicode(false)
        .utf8(false)
        .dot_matches_new_line(true)
        .build()
        .parse(pattern)
        .ok()
}

fn counts(pattern: &str) -> bool {
    parse(pattern).is_some_and(|hir| analyse(&hir).counts)
}

/// The regex that reads `pattern`'s characters, compiled as `compile/regexes.rs` compiles it.
fn twin(pattern: &str) -> Option<Regex> {
    let tree = characters(&parse(pattern).expect("a valid pattern"))?;
    Some(Regex::new(&tree.to_string()).expect("the tree compiles"))
}

/// `rx_bytes_test.go:63-80`, `TestCountsMultibyte`.
#[test]
fn coraza_counts_multibyte() {
    let rows = [
        (r"^RIFF.{4}WEBP", true),
        (r"^RIFF....WEBP", true),
        (r"[^<>]{1,64}", true),
        (r"\W{4}", true),
        (r"a.b", true),
        (r"hello.*world", false),
        (r#""[^"]+""#, false),
        (r"^abc$", false),
        (r"^é.{4}x", false),
        (r"(", false),
    ];
    for (pattern, want) in rows {
        assert_eq!(counts(pattern), want, "{pattern:?}");
    }
}

/// `rx_bytes_test.go:24-44`: a class in `?` or a capture counts; one in `*` or `+`, or under them through a capture,
/// does not; a non-ASCII character anywhere, in a literal, cancels it.
#[test]
fn a_class_counts_outside_star_and_plus() {
    assert!(counts(r"a.?b"));
    assert!(counts(r"(.)"));
    assert!(counts(r"(?:.){2,}"));
    assert!(!counts(r"a.+?b"));
    assert!(!counts(r"[^=]*"));
    assert!(
        counts(r"(.)*"),
        "the capture is a node of its own, as in Go"
    );
    assert!(!counts(r"(?:.)*"), "a non-capturing group is none");
    assert!(!counts(r"é.?"));
    assert!(!counts(r"\w{4}"), "an ASCII class takes no non-ASCII byte");
}

/// Go's parser merges an alternation of single characters into one class (`regexp/syntax` `parse.go`), which then
/// stands in the loop; with a longer alternative the class stands in the alternation, outside the loop.
#[test]
fn an_alternation_of_single_characters_stands_in_its_loop() {
    assert!(!counts(r"(?:a|.)*"));
    assert!(!counts(r"(?:é|[^b])+"));
    assert!(counts(r"(?:ab|.)*"));
}

/// A `(?u)` group, which the byte-mode parser takes and Go's rejects, holds classes of characters; they read as Go's
/// would: one reaching the last character counts, an ASCII one is passed over, another names a non-ASCII character.
#[test]
fn a_class_of_characters_reads_as_gos() {
    assert!(counts(r"(?u:.)"));
    assert!(counts(r".(?u:[a-z])"));
    assert!(!counts(r".(?u:[à-é])"));
}

/// The byte-mode tree loses what Go's keeps of `{0,}`, `{1,}` and `{1}` (module documentation); neither CRS v4.32.0
/// nor Coraza's tests write them on a class that takes a non-ASCII byte.
#[test]
fn the_tree_reads_counted_loops_as_star_and_plus() {
    assert!(!counts(r".{0,}x"), "Go counts it");
    assert!(!counts(r"(?:.{1})*"), "Go counts it");
}

/// `rx_byte_escape_test.go:53-70` and `:72-118`, `TestMatchesArbitraryBytesOctal` and `TestMatchesArbitraryBytes`.
#[test]
fn coraza_matches_arbitrary_bytes() {
    let rows = [
        (r"\342\200\250", true),
        (r"\377", true),
        (r"\101", false),
        (r"\0", false),
        (r"\x{00e9}", false),
        (r"\x{1F600}", false),
        (r"hello", false),
        (r"", false),
        (r"\d+\s*\w", false),
        (r"\xac\xed", true),
        (r"\x41\x42", false),
        (r"\x{ac}\x{ed}", true),
        (r"\x{41}\x{42}", false),
        (r"\x{a}", false),
        (r"\x{80}", true),
        (r"\x{BC}\x{BE}", true),
        (r"\x{00e9}", false),
        (r"\xbc[^\x{be}>]", true),
        (r"\x{bc}[^\xbe>]", true),
        (r"\x{bc}[^>\x{be}]*[>\x{be}]|<[^\x{be}]*\x{be}", true),
        (
            r"\x{bc}[\s\x0b]*/[\s\x0b]*[^>\x{be}]*[>\x{be}]|<[\s\x0b]*/[\s\x0b]*[^\x{be}]*\x{be}",
            true,
        ),
        (r"test\", false),
        (r"test\x", false),
        (r"\x{bc", false),
        (r"\x{}", false),
        (r"foo\x{ff}bar", true),
        (r"\n\t\r", false),
    ];
    for (pattern, want) in rows {
        assert_eq!(names_a_high_byte(pattern), want, "{pattern:?}");
    }
}

/// `rx.go:333-336`: the scan passes over a backslash that starts no byte escape alone, so the second backslash of an
/// escaped one starts an escape.
#[test]
fn the_scan_keeps_gos_quirks() {
    assert!(names_a_high_byte(r"\\x80"));
    assert!(names_a_high_byte(r"\x80\x41"));
    assert!(!names_a_high_byte(r"\x7f\x41"));
    assert!(
        !names_a_high_byte(r"\x{123}\x41"),
        "a code point is skipped whole"
    );
    assert!(names_a_high_byte(r"\x{123}\x{80}"));
    assert!(
        !names_a_high_byte(r"\x{1\x80}"),
        "more than two bytes before the brace are skipped whole"
    );
    assert!(!names_a_high_byte(r"\400 "), "above \\377 is no byte");
}

#[test]
fn a_class_of_every_non_ascii_byte_takes_one_character() {
    let dot = twin(r"^a.b$").expect("a twin");
    assert!(dot.is_match("aéb".as_bytes()));
    assert!(dot.is_match("a€b".as_bytes()));
    assert!(dot.is_match(b"a\nb"), "(?s) is kept");
    assert!(!dot.is_match(b"a\xc3\xa9\xc3\xa9b"));
    assert!(!dot.is_match(b"a\xffb"), "an invalid byte is no character");
}

/// The ASCII part of the class is kept, and every non-ASCII character added: `\W` takes `-` and `é`, not `a`.
#[test]
fn a_negated_class_keeps_its_ascii_part() {
    let not_word = twin(r"^\W$").expect("a twin");
    assert!(not_word.is_match(b"-"));
    assert!(not_word.is_match("é".as_bytes()));
    assert!(!not_word.is_match(b"a"));
    let not_equals = twin(r"^[^=]{2}$").expect("a twin");
    assert!(not_equals.is_match("aé".as_bytes()));
    assert!(!not_equals.is_match("a=".as_bytes()));
}

/// ASCII case folding, `\b` and `\w` stay ASCII, as Go's do once Coraza folded the pattern (`rx_fold.go:14-16`).
#[test]
fn folding_and_word_boundaries_stay_ascii() {
    let folded = twin(r"(?i)^k.$").expect("a twin");
    assert!(folded.is_match("Ké".as_bytes()));
    assert!(
        !folded.is_match("\u{212a}é".as_bytes()),
        "the Kelvin sign does not fold to k"
    );
    let bounded = twin(r"\bé?.\b").expect("a twin");
    assert!(
        !bounded.is_match("éé".as_bytes()),
        "no ASCII word character, no boundary"
    );
}

#[test]
fn a_pattern_without_a_wide_class_has_no_twin() {
    assert!(twin(r"^\w+$").is_none());
    assert!(twin(r"(?i)select\s+from").is_none());
    assert!(twin("é").is_none());
    assert!(twin(r"[a-z]\d").is_none());
}

#[test]
fn captures_are_kept() {
    let tree = twin(r"^(a)(.)(?P<rest>[^b]*)$").expect("a twin");
    let found = tree.captures("aéc€".as_bytes()).expect("a match");
    assert_eq!(found.get(2).map(|m| m.as_bytes()), Some("é".as_bytes()));
    assert_eq!(
        found.name("rest").map(|m| m.as_bytes()),
        Some("c€".as_bytes())
    );
    assert_eq!(found.len(), 4);
}

/// A pattern that names a character, by an escape (ASCII text) or a literal, or has a Unicode class of every character,
/// cannot be read on a folded copy, where each character is one 0xFF.
#[test]
fn a_pattern_names_a_character_in_its_tree_not_its_text() {
    let names = |pattern: &str| parse(pattern).is_some_and(|hir| analyse(&hir).names_a_character);
    assert!(names(r"^\x{00e9}.$"), "an escape names é");
    assert!(names(r"^\x{2019}.*x$"));
    assert!(names(r"\x{FF02}."));
    assert!(names("é."), "a literal");
    assert!(names(r"[\xe9-\xfc]."), "a class of some high bytes");
    assert!(names("(?u:[é-ü])."), "a Unicode class of some characters");
    assert!(names(r"(?u:.)x"), "a Unicode class of every character");
    assert!(names(r"a(?u:\b).*"), "a Unicode word boundary");
    assert!(names(r"(?u:\B)x"));
    assert!(names(r"(?u:\b{start})a"));
    assert!(names(r"(?u:\b{end-half})a"));
    assert!(!names(r"\ba\B."), "an ASCII boundary names none");
    assert!(!names(r"^.\x41\x{41}$"), "an ASCII escape names none");
    assert!(!names(r"^\W{4}$"));
    assert!(!names(r"^[^=]+\x7f$"));
}
