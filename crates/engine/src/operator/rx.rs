// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `@rx` on the regexes the compiler built (D8, D54, D148, D203).
//!
//! The regexes are `regex::bytes`, compiled once at load with `(?s)` and `\x{HH}` rewritten (`compile/regexes.rs`,
//! D122); case-insensitivity comes only from a `(?i)` in the pattern, and folds ASCII only, as Coraza's does
//! (`coraza v3.9.0:internal/operators/rx_fold.go:14-16`, `rx.go:135`). This module only runs them. Coraza's `@rx`
//! (`coraza v3.9.0:internal/operators/rx.go:209-273`) matches, and, when the rule captures, hands the groups to the
//! transaction.
//!
//! Go reads characters: a pattern with a class that takes every non-ASCII byte (`.`, `[^=]`, `\W`) reads a value that
//! is not ASCII as characters ([`Rx::matches`], D148). The byte regex does it on a folded copy of the value, one
//! byte per character (`fold.rs`, D203); a pattern that names a non-ASCII character has a regex of its own for that.
//! The parity is exact on ASCII, on valid UTF-8 and, for a pattern read on the folded copy, on a value that is not
//! valid UTF-8, where the copy has one byte for each invalid byte, as Go reads one U+FFFD. A pattern that names a
//! non-ASCII character reads such a value with its regex of characters, which skips the invalid bytes, after the byte
//! regex (D148).
//!
//! Not ported: Coraza's exact-match bypass. With `SecRxPreFilter On` only (`rx.go:171-181`; off by default,
//! `internal/corazawaf/rxprefilter_default.go:11`, and set `Off` by `coraza.conf-recommended:22`), a pattern that is
//! a bare `^literal$` is compared as a string (`rx.go:216-232`); it writes `TX:0` as the regex would, so only the
//! work differs. D46 ignores the directive; D56.

use regex::bytes::Regex;

use super::captures::Captures;
use super::fold::{self, FoldKey, Folds};
use crate::compile::ir::{Characters, FoldWhen, Reading, Rx};

impl Rx {
    /// Whether the operand matches `value`, reading it as Coraza does (`coraza v3.9.0:internal/operators/rx.go:234-240`,
    /// D148). `regexes` is the program's table. With `captures`, a match fills them with the bytes of `value`, as
    /// Coraza hands back the original bytes of a match it found on them (`rx.go:261-263`).
    ///
    /// - An ASCII value, or any value of a pattern that reads bytes: the byte regex, which reads it as Go does.
    /// - A value that is not UTF-8, and a pattern that names a non-ASCII character: the byte regex, then the regex of
    ///   characters (D148). That one skips an invalid byte where Go reads U+FFFD, which the byte regex reads.
    /// - Otherwise the characters first, the value UTF-8 or not, as the folded copy has one byte for each invalid byte
    ///   as Go has one rune; when they do not match, the byte regex if the pattern counts characters, as Coraza
    ///   retries it on the bytes (`rx.go:169`, `:237-239`; a negated `@rx` does not, [`Rx::negated`]).
    ///
    /// A pattern with no class that counts characters ([`FoldWhen::BytesMatch`], D210) reads `value` with the byte
    /// regex first and makes the copy only when that matches: no match on the value means none on the copy.
    ///
    /// The characters are read by the byte regex on the folded copy of `value`, which `folds` keeps for `key`, the
    /// value's identity, so that each `@rx` that reads the value takes the copy the first one made (D203); a value
    /// with no `key` is folded into a buffer the next one overwrites. The groups of a match on the copy are mapped
    /// back to `value` ([`fold::unfold`]). A pattern that names a non-ASCII character reads them with its own regex
    /// instead (D148).
    ///
    /// The cost on an ASCII value is the scan [`<[u8]>::is_ascii`] makes; on another value, the first time, the fold,
    /// which allocates what `folds` has not grown to hold (`fold.rs`), and for a [`FoldWhen::BytesMatch`] pattern one
    /// pass of the byte regex on the value before it.
    pub(crate) fn matches(
        &self,
        regexes: &[Regex],
        value: &[u8],
        folds: &mut Folds,
        key: Option<FoldKey>,
        mut captures: Option<&mut Captures>,
    ) -> bool {
        let bytes = |captures| {
            regexes
                .get(self.bytes.0)
                .is_some_and(|regex| matches(regex, value, captures))
        };
        let (characters, retried) = match self.reading {
            Reading::Bytes => return bytes(captures),
            Reading::Characters(characters) => (characters, false),
            Reading::CharactersThenBytes(characters) => (characters, true),
        };
        if value.is_ascii() {
            return bytes(captures);
        }
        let twinned = matches!(characters, Characters::Twin(_));
        let mut characters = |captures| match characters {
            // D210: `BytesMatch` is for a pattern with no class that counts characters, so a value its byte regex
            // rejects has a copy it rejects too. `Always` holds, whatever the reading, each pattern that counts, which
            // `Rx::negated` keeps.
            Characters::Folded(when) => regexes.get(self.bytes.0).is_some_and(|regex| {
                (when == FoldWhen::Always || regex.is_match(value))
                    && matches_folded(regex, value, folds.of(key, value), captures)
            }),
            Characters::Twin(twin) => regexes
                .get(twin.0)
                .is_some_and(|regex| matches(regex, value, captures)),
        };
        // The twin reads a value that is not UTF-8 without its invalid bytes, so the byte regex goes first (D148).
        if twinned && std::str::from_utf8(value).is_err() {
            return bytes(captures.as_deref_mut()) || characters(captures);
        }
        characters(captures.as_deref_mut()) || (retried && bytes(captures))
    }
}

/// Whether `regex` matches `value`. With `captures`, a match also fills them; no match leaves them alone.
///
/// Capturing allocates the regex's slot table, so a capturing link searches without it first, and only a value it
/// matches pays for the table and a second search (D119).
pub(crate) fn matches(regex: &Regex, value: &[u8], captures: Option<&mut Captures>) -> bool {
    search(regex, value, value, |offset| offset, captures)
}

/// Whether `regex` matches `folded`, the folded copy of `value`; the groups are those of `value` ([`matches`]).
fn matches_folded(
    regex: &Regex,
    value: &[u8],
    folded: &[u8],
    captures: Option<&mut Captures>,
) -> bool {
    search(
        regex,
        folded,
        value,
        |offset| fold::unfold(value, offset),
        captures,
    )
}

/// [`matches`] on `haystack`, whose offsets `in_value` maps to those of `value`, which the groups slice.
fn search(
    regex: &Regex,
    haystack: &[u8],
    value: &[u8],
    in_value: impl Fn(usize) -> usize,
    captures: Option<&mut Captures>,
) -> bool {
    let Some(captures) = captures else {
        return regex.is_match(haystack);
    };
    let found = regex
        .is_match(haystack)
        .then(|| {
            let mut locations = regex.capture_locations();
            regex
                .captures_read(&mut locations, haystack)
                .map(|_| locations)
        })
        .flatten();
    let Some(locations) = found else {
        return false;
    };
    captures.fill(value, locations.len(), |index| {
        locations
            .get(index)
            .map(|(start, end)| (in_value(start), in_value(end)))
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::ir::Site;
    use crate::compile::regexes::Regexes;
    use crate::transform::ValueId;

    /// `pattern` as the compiler builds the operand of an `@rx`, or of a `!@rx` when `negated`.
    fn compile(pattern: &str, negated: bool) -> (Regexes, Rx) {
        let site = Site {
            file: "t".into(),
            line: 1,
        };
        let mut regexes = Regexes::default();
        let (rx, _) = regexes.intern_rx(pattern, &site).expect("a valid pattern");
        (regexes, if negated { rx.negated() } else { rx })
    }

    /// Whether the operator, before any `!`, matches `value`.
    fn run_as(pattern: &str, value: &[u8], negated: bool) -> bool {
        let (regexes, rx) = compile(pattern, negated);
        rx.matches(regexes.all(), value, &mut Folds::default(), None, None)
    }

    fn run(pattern: &str, value: &[u8]) -> bool {
        run_as(pattern, value, false)
    }

    fn groups(pattern: &str, value: &[u8]) -> Option<Vec<Vec<u8>>> {
        let (regexes, rx) = compile(pattern, false);
        let mut captures = Captures::default();
        rx.matches(
            regexes.all(),
            value,
            &mut Folds::default(),
            None,
            Some(&mut captures),
        )
        .then(|| captures.iter().map(<[u8]>::to_vec).collect())
    }

    /// The `SpiderLabs` rows of `coraza v3.9.0:internal/operators/testdata/rx.json`: (value, pattern, expected).
    #[test]
    fn coraza_testdata() {
        let rows: [(&str, &str, bool); 18] = [
            ("qqtestqq", "test", true),
            ("", "", true),
            ("", "TestCase2", false),
            ("TestCase", "", true),
            ("abcdefghi", "abc", true),
            ("abcdefghi", "def", true),
            ("abcdefghi", "ghi", true),
            ("abcdefghi", "ghij", false),
            (
                "SELECT pg_sleep(10);",
                r"(?i:(sleep\((\s*?)(\d*?)(\s*?)\)|benchmark\((.*?)\,(.*?)\)))",
                true,
            ),
            ("abcdef", "(abc)(def)", true),
            ("a2b1", "(a|b|1|2)(a|b|1|2)", true),
            ("abc\ndef", "abc\ndef", true),
            ("a\nb\nc\n", "[a-z]\n", true),
            ("abkjgdsgk", "[a-z]*", true),
            ("", "([a-z]*)", true),
            ("aaa0bbb", "[a-z]*", true),
            ("aaa00bbb", "[a-z]*", true),
            ("ac", "(a)(b?)(c)", true),
        ];
        for (value, pattern, want) in rows {
            assert_eq!(
                run(pattern, value.as_bytes()),
                want,
                "{pattern:?} on {value:?}"
            );
            assert_eq!(
                groups(pattern, value.as_bytes()).is_some(),
                want,
                "{pattern:?} on {value:?}, capturing"
            );
        }
    }

    /// `rx_test.go:23-42`: the pattern and the value are bytes, UTF-8 or not.
    #[test]
    fn utf8_patterns_match_their_bytes() {
        assert!(run("ハロー", "ハローワールド".as_bytes()));
        assert!(!run("ハロー", "グッバイワールド".as_bytes()));
    }

    /// D203: a pattern that names a character by an escape, which is ASCII text, or by a Unicode class, keeps its regex
    /// of characters: the folded copy has lost the character. Coraza v3.9.0's `newRX` matches the first three rows;
    /// it rejects `(?u:`, which the engine accepts.
    #[test]
    fn a_pattern_that_names_a_character_by_escape_is_read_as_characters() {
        assert!(run(r"^\x{00e9}.$", "éa".as_bytes()));
        assert!(run(r"^\x{2019}.*x$", "’ x".as_bytes()));
        assert!(run(r"\x{FF02}.", "＂a".as_bytes()));
        assert!(run("(?u:.)x", "éx".as_bytes()));
        assert!(!run(r"^\x{00e9}.$", "èa".as_bytes()));
    }

    /// D148: a `.` takes one character, as Go's does. 942330's branch ``^(?:.?["'`]$`` matches a quote after a
    /// full-width one (U+FF02, three bytes), what `urlDecodeUni` makes of 942330-1's `%EF%BC%82%27`.
    #[test]
    fn a_dot_takes_one_character_of_a_multi_byte_character() {
        let pattern = r#"^(?:.?["'`]$)"#;
        assert!(run(pattern, b"\"'"));
        assert!(run(pattern, "＂'".as_bytes()));
        assert!(!run(pattern, "＂＂'".as_bytes()));
        assert!(
            run(pattern, b"\xff'"),
            "Go reads U+FFFD, the bytes read the byte"
        );
    }

    /// D148: 932237's counted repeat spans four full-width letters, 12 bytes, as it spans four characters in Go; the
    /// first input that showed it is 944130-210, a full-width `java.io.PipedReader` in the path.
    #[test]
    fn a_counted_repeat_counts_characters() {
        let pattern = r"(?i)\bpip[^\s\x0b]{1,10}\b";
        assert!(run(pattern, "java.io.PipｅｄＲｅader".as_bytes()));
        assert!(!run(
            pattern,
            "java.io.PipｅｄＲｅａｄｅｒｓｓｓ!".as_bytes()
        ));
        assert!(
            !run(pattern, b"java.io.PipedReaderXYZ!"),
            "eleven ASCII letters"
        );
    }

    /// `rx.go:234-240`: when the characters do not match, a pattern that counts them is retried on the bytes, each
    /// one character; `rule.go:873-875`: not under `!@rx`, which takes the characters alone.
    #[test]
    fn a_pattern_that_counts_characters_is_retried_on_the_bytes_unless_negated() {
        let pattern = r"^.{4}$";
        assert!(run(pattern, "éééé".as_bytes()));
        assert!(run(pattern, "éé".as_bytes()), "four bytes");
        assert!(run_as(pattern, "éééé".as_bytes(), true));
        assert!(!run_as(pattern, "éé".as_bytes(), true));
        assert!(
            run_as(pattern, b"abcd", true),
            "an ASCII value reads the same either way"
        );
    }

    /// `rx_bytes.go:14-48`: a pattern naming a non-ASCII character counts none, so Coraza reads only characters.
    #[test]
    fn a_pattern_naming_a_non_ascii_character_reads_characters_only() {
        assert!(run("^é.$", "éé".as_bytes()));
        assert!(!run("^é.{2}$", "éé".as_bytes()), "two bytes, one character");
    }

    /// `rx.go:243-263`: the groups of a match on characters, or of the retry on bytes, are the value's own bytes.
    #[test]
    fn captures_of_a_non_ascii_value_are_its_bytes() {
        assert_eq!(
            groups("^(.)(.)$", "é€".as_bytes()),
            Some(vec![
                "é€".as_bytes().to_vec(),
                "é".as_bytes().to_vec(),
                "€".as_bytes().to_vec()
            ])
        );
        assert_eq!(
            groups("^(.{2})$", "é".as_bytes()),
            Some(vec!["é".as_bytes().to_vec(), "é".as_bytes().to_vec()])
        );
    }

    /// D203: a value that is not UTF-8 is read as characters first, where Go reads each invalid byte as U+FFFD and the
    /// folded copy has one byte for it. `^..$` on `é` and an invalid byte is two characters, and matches as in Coraza
    /// (D148 did not). `^.{3}$` is three bytes: it matches, by the retry on the bytes; under `!@rx` there is none and
    /// the two characters do not match, so the negated rule fires, as in Coraza (D148 read the bytes first and it did
    /// not). The test that pinned the bytes-first order here changed with D203.
    #[test]
    fn a_value_that_is_not_utf8_is_read_as_characters_first() {
        assert!(run("^.{2}$", b"a\xff"));
        assert!(run("^..$", b"\xc3\xa9\xff"));
        assert!(run("^.{3}$", b"\xc3\xa9\xff"), "the retry on the bytes");
        assert!(run_as("^.$", b"\xff", true));
        assert!(
            !run_as("^.{3}$", b"\xc3\xa9\xff", true),
            "two characters, and no retry under `!@rx`"
        );
        assert!(
            run("a.b", b"\xffa\xe2\x82\xacb"),
            "the characters, past the invalid byte"
        );
    }

    /// D148: a pattern that names a non-ASCII character reads a value that is not UTF-8 with the byte regex first,
    /// which reads an invalid byte as Go reads U+FFFD; its regex of characters would stop `.*` at the 0xA0.
    #[test]
    fn a_pattern_naming_a_character_reads_a_value_that_is_not_utf8_by_its_bytes_first() {
        assert_eq!(
            groups("é(.*)", b"\xc3\xa9\xa0x"),
            Some(vec![b"\xc3\xa9\xa0x".to_vec(), b"\xa0x".to_vec()])
        );
    }

    /// 942570's `.*` takes the rest of `exec`, a lone 0xA0 included, and its chained rule finds `xp_cmdshell` in the
    /// group, as in Coraza (942190-24 with its space made `%a0`): the 0xA0 is one character of the folded copy.
    #[test]
    fn the_groups_of_a_value_that_is_not_utf8_cross_its_invalid_bytes() {
        assert_eq!(
            groups(
                r"(?i)(?:\bselect|exec).*",
                b" exec\xa0master..xp_cmdshell\n"
            ),
            Some(vec![b"exec\xa0master..xp_cmdshell\n".to_vec()])
        );
    }

    /// D203: each `@rx` that reads a value as characters takes the folded copy of it the first made, and a value
    /// with no key is folded over the last one.
    #[test]
    fn a_key_shares_the_fold_and_no_key_overwrites_it() {
        let (regexes, rx) = compile("^(.)(.)$", false);
        let mut folds = Folds::default();
        let key = Some(FoldKey {
            chain: None,
            value: ValueId(1),
        });
        let mut captures = Captures::default();
        let first = "é€".as_bytes();
        assert!(rx.matches(regexes.all(), first, &mut folds, key, Some(&mut captures)));
        assert_eq!(captures.iter().last(), Some("€".as_bytes()));
        // The key names the value: a second read takes the fold it made, whatever bytes the caller passes with it.
        assert!(rx.matches(regexes.all(), first, &mut folds, key, None));
        assert!(rx.matches(regexes.all(), "€é".as_bytes(), &mut folds, None, None));
        assert!(rx.matches(regexes.all(), "é€".as_bytes(), &mut folds, None, None));
        assert!(!rx.matches(regexes.all(), "é€é".as_bytes(), &mut folds, None, None));
    }

    /// `rx_test.go:43-52`: raw byte escapes, which Coraza sends to `binaryregexp`.
    #[test]
    fn byte_escapes_match_raw_bytes() {
        let pattern = r"\xac\xed\x00\x05";
        assert!(run(pattern, b"\xac\xed\x00\x05t\x00\x04test"));
        assert!(!run(pattern, b"\xac\xed\x00t\x00\x04test"));
    }

    /// `rx_test.go:53-99`: the braced form of CRS 4.25+, alone, mixed, and in CRS 941310's pattern.
    #[test]
    fn braced_byte_escapes_match_raw_bytes() {
        let braced = r"\x{ac}\x{ed}\x{00}\x{05}";
        assert!(run(braced, b"\xac\xed\x00\x05t\x00\x04test"));
        assert!(!run(braced, b"\xac\xed\x00t\x00\x04test"));
        let mixed = r"\x{bc}[^\x{be}>]*[\x{be}>]";
        assert!(run(mixed, b"\xbcfoo\xbe"));
        assert!(!run(mixed, b"no binary bytes here"));
        let crs = r"\x{bc}[^>\x{be}]*[>\x{be}]|<[^\x{be}]*\x{be}";
        assert!(run(crs, b"\xbctest\xbe"));
        assert!(run(crs, b"<test\xbe"));
        assert!(!run(crs, b"clean input"));
        assert!(run(r"\xac\x{ed}", b"\xac\xed"));
    }

    /// `coraza v3.9.0:internal/operators/rx_no_multiline_test.go:52-96`: `(?s)` is on, `(?m)` only when the pattern
    /// writes it, `(?i)` is the pattern's own, and `$` matches at the very end only.
    #[test]
    fn flags_are_dotall_unless_the_pattern_says_more() {
        assert!(run("hello.*world", b"hello\nworld"));
        assert!(!run("^hello.*world", b"test\nhello\nworld"));
        assert!(run("(?m)^hello.*world", b"test\nhello\nworld"));
        assert!(run("(?s)hello.*world", b"hello\nworld"));
        assert!(run("(?i)hello.*world", b"testHELLO\nworld"));
        assert!(!run("123$", b"123\n"));
        assert!(run("123$", b"test123"));
        assert!(!run("^hello", b"HELLO"));
    }

    #[test]
    fn groups_zero_to_n_are_the_match_and_its_parentheses() {
        assert_eq!(
            groups("som(.*)ta", b"somedata"),
            Some(vec![b"somedata".to_vec(), b"eda".to_vec()])
        );
        assert_eq!(groups("som(.*)ta", b"notdata"), None);
    }

    /// `rx.json`: `(a)(b?)(c)` on `ac`: the group that did not take part is empty, `rx.go:164-169`.
    #[test]
    fn a_group_that_did_not_take_part_is_empty() {
        assert_eq!(
            groups("(a)(b?)(c)", b"ac"),
            Some(vec![
                b"ac".to_vec(),
                b"a".to_vec(),
                Vec::new(),
                b"c".to_vec()
            ])
        );
        assert_eq!(
            groups("(a)|(b)", b"b"),
            Some(vec![b"b".to_vec(), Vec::new(), b"b".to_vec()])
        );
    }

    /// `rx.go:258-260`, `8fae0d03`: groups 0 to 9 are handed out, 10 and above are not.
    #[test]
    fn at_most_ten_groups_are_handed_out() {
        let found = groups("(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)", b"abcdefghij").expect("a match");
        assert_eq!(found.len(), 10);
        assert_eq!(found.first().map(Vec::as_slice), Some(&b"abcdefghij"[..]));
        assert_eq!(found.last().map(Vec::as_slice), Some(&b"i"[..]));
    }

    #[test]
    fn captures_are_the_first_leftmost_match() {
        assert_eq!(
            groups(r"^/api/v(\d+)/(\w+)", b"/api/v3/users/x"),
            Some(vec![
                b"/api/v3/users".to_vec(),
                b"3".to_vec(),
                b"users".to_vec()
            ])
        );
        assert_eq!(
            groups(r"(\d)", b"a1b2"),
            Some(vec![b"1".to_vec(), b"1".to_vec()])
        );
    }

    #[test]
    fn captures_may_be_non_utf8() {
        assert_eq!(
            groups(r"(\x{bc}[^\x{be}]*)\x{be}", b"\xbcab\xbe"),
            Some(vec![b"\xbcab\xbe".to_vec(), b"\xbcab".to_vec()])
        );
    }
}
