//! `@rx` on the regexes the compiler built (D8, D54, D148).
//!
//! The regexes are `regex::bytes`, compiled once at load with `(?s)` and `\x{HH}` rewritten (`compile/regexes.rs`,
//! D122); case-insensitivity comes only from a `(?i)` in the pattern, and folds ASCII only, as Coraza's does
//! (`coraza v3.9.0:internal/operators/rx_fold.go:14-16`, `rx.go:135`). This module only runs them. Coraza's `@rx`
//! (`coraza v3.9.0:internal/operators/rx.go:209-273`) matches, and, when the rule captures, hands the groups to the
//! transaction.
//!
//! Go reads characters: a pattern with a class that takes every non-ASCII byte (`.`, `[^=]`, `\W`) also has a regex
//! that reads them, and a value that is not ASCII goes to it first ([`Rx::matches`], D148). The parity is exact on
//! ASCII and on valid UTF-8. A value that is not valid UTF-8, which Go reads with each invalid byte as U+FFFD, is read
//! by both regexes, without a copy; D148 gives the rare patterns where that differs from Coraza.
//!
//! Not ported: Coraza's exact-match bypass. With `SecRxPreFilter On` only (`rx.go:171-181`; off by default,
//! `internal/corazawaf/rxprefilter_default.go:11`, and set `Off` by `coraza.conf-recommended:22`), a pattern that is
//! a bare `^literal$` is compared as a string (`rx.go:216-232`); it writes `TX:0` as the regex would, so only the
//! work differs. D46 ignores the directive; D56.

use regex::bytes::Regex;

use super::captures::Captures;
use crate::compile::ir::{Reading, Rx};

impl Rx {
    /// Whether the operand matches `value`, reading it as Coraza does (`coraza v3.9.0:internal/operators/rx.go:234-240`,
    /// D148). `regexes` is the program's table. With `captures`, a match fills them with the bytes of `value`, as
    /// Coraza hands back the original bytes of a match it found on them (`rx.go:261-263`).
    ///
    /// - An ASCII value, or any value of a pattern that reads bytes: the byte regex, which reads it as Go does.
    /// - A value that is not UTF-8: the byte regex, then the regex that reads characters. Every class of the byte
    ///   regex takes all the bytes from 0x80 to 0xFF or none, as Go's takes U+FFFD, which it reads for an invalid
    ///   byte, or not; so the bytes read a value with no valid multi-byte character as Go does, groups included, and
    ///   the characters add what Go's runes see past such a character.
    /// - Otherwise the regex that reads characters first; when it does not match, the byte regex if the pattern
    ///   counts characters, as Coraza retries it on the bytes (`rx.go:169`, `:237-239`; a negated `@rx` does not,
    ///   [`Rx::negated`]).
    ///
    /// The only cost on an ASCII value is the scan [`<[u8]>::is_ascii`] makes, on another value a UTF-8 check.
    /// Neither allocates.
    pub(crate) fn matches<'v>(
        &self,
        regexes: &[Regex],
        value: &'v [u8],
        mut captures: Option<&mut Captures<'v>>,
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
        let characters = |captures| {
            regexes
                .get(characters.0)
                .is_some_and(|regex| matches(regex, value, captures))
        };
        if std::str::from_utf8(value).is_err() {
            return bytes(captures.as_deref_mut()) || characters(captures);
        }
        characters(captures.as_deref_mut()) || (retried && bytes(captures))
    }
}

/// Whether `regex` matches `value`. With `captures`, a match also fills them; no match leaves them alone.
///
/// Capturing allocates the regex's slot table, so a capturing link searches without it first, and only a value it
/// matches pays for the table and a second search (D119).
pub(crate) fn matches<'v>(
    regex: &Regex,
    value: &'v [u8],
    captures: Option<&mut Captures<'v>>,
) -> bool {
    let Some(captures) = captures else {
        return regex.is_match(value);
    };
    let found = regex
        .is_match(value)
        .then(|| {
            let mut locations = regex.capture_locations();
            regex
                .captures_read(&mut locations, value)
                .map(|_| locations)
        })
        .flatten();
    let Some(locations) = found else {
        return false;
    };
    captures.fill(value, locations.len(), |index| locations.get(index));
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::ir::Site;
    use crate::compile::regexes::Regexes;

    /// `pattern` as the compiler builds the operand of an `@rx`, or of a `!@rx` when `negated`.
    fn compile(pattern: &str, negated: bool) -> (Regexes, Rx) {
        let site = Site {
            file: "t".into(),
            line: 1,
        };
        let mut regexes = Regexes::default();
        let rx = regexes.intern_rx(pattern, &site).expect("a valid pattern");
        (regexes, if negated { rx.negated() } else { rx })
    }

    /// Whether the operator, before any `!`, matches `value`.
    fn run_as(pattern: &str, value: &[u8], negated: bool) -> bool {
        let (regexes, rx) = compile(pattern, negated);
        rx.matches(regexes.all(), value, None)
    }

    fn run(pattern: &str, value: &[u8]) -> bool {
        run_as(pattern, value, false)
    }

    fn groups(pattern: &str, value: &[u8]) -> Option<Vec<Vec<u8>>> {
        let (regexes, rx) = compile(pattern, false);
        let mut captures = Captures::default();
        rx.matches(regexes.all(), value, Some(&mut captures))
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

    /// D148: a value that is not UTF-8 is read by both regexes, where Go reads each invalid byte as U+FFFD. The engine
    /// matches less: `^..$` on `é` and an invalid byte is two characters in Go; neither regex matches it. Under
    /// `!@rx`, the bytes match `^.{3}$` where Go's two characters do not, so the negated rule does not fire.
    #[test]
    fn a_value_that_is_not_utf8_is_read_by_both_regexes() {
        assert!(run("^.{2}$", b"a\xff"));
        assert!(!run("^..$", b"\xc3\xa9\xff"));
        assert!(run_as("^.$", b"\xff", true));
        assert!(run_as("^.{3}$", b"\xc3\xa9\xff", true));
        assert!(
            run("a.b", b"\xffa\xe2\x82\xacb"),
            "the characters, past the invalid byte"
        );
    }

    /// D148: the bytes read an invalid byte as Go reads U+FFFD, so they come first on a value that is not UTF-8:
    /// 942570's `.*` takes the rest of `exec`, a lone 0xA0 included, and its chained rule finds `xp_cmdshell` in the
    /// group, as in Coraza (942190-24 with its space made `%a0`). The characters would stop at the 0xA0.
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
