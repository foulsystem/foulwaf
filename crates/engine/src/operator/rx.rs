//! `@rx` on a regex the compiler built (D8, D54).
//!
//! The regex is `regex::bytes`, compiled once at load with `(?s)` and `\x{HH}` rewritten (`compile/regexes.rs`, D122);
//! case-insensitivity comes only from a `(?i)` in the pattern. This module only runs it. Coraza's `@rx`
//! (`coraza 4e7f9751:internal/operators/rx.go:131-176`) matches, and, when the rule captures, hands the groups to the
//! transaction.
//!
//! Not ported: Coraza's exact-match bypass. With `SecRxPreFilter On` only (`rx.go:101-114`; off by default,
//! `rxprefilter_default.go:11`, and set `Off` by `coraza.conf-recommended:18`), a pattern that is a bare `^literal$`
//! is compared as a string and returns before the capture branch (`rx.go:139-147`, before `:149`), so such a rule
//! never writes `TX:0`. The profile is `Off` and D46 ignores the directive, so ours always captures there; D56.

use regex::bytes::Regex;

use super::captures::{Captures, MAX_GROUPS};

/// Whether `regex` matches `value`. With `captures`, a match also fills them; no match clears them.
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
        captures.clear();
        return false;
    };
    captures.fill(value, locations.len().min(MAX_GROUPS), |index| {
        locations.get(index)
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::regexes::{Flavor, build};

    fn rx(pattern: &str) -> Regex {
        build(pattern, Flavor::Operator).expect("a valid pattern")
    }

    fn run(pattern: &str, value: &[u8]) -> bool {
        matches(&rx(pattern), value, None)
    }

    fn groups(pattern: &str, value: &[u8]) -> Option<Vec<Vec<u8>>> {
        let mut captures = Captures::default();
        matches(&rx(pattern), value, Some(&mut captures))
            .then(|| captures.iter().map(<[u8]>::to_vec).collect())
    }

    /// The `SpiderLabs` rows of `coraza 4e7f9751:internal/operators/testdata/rx.json`: (value, pattern, expected).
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

    /// `rx.go:160-163`: group 9 and above are not handed out; 0 to 8 are.
    #[test]
    fn at_most_nine_groups_are_handed_out() {
        let found = groups("(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)", b"abcdefghij").expect("a match");
        assert_eq!(found.len(), 9);
        assert_eq!(found.first().map(Vec::as_slice), Some(&b"abcdefghij"[..]));
        assert_eq!(found.last().map(Vec::as_slice), Some(&b"h"[..]));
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
    fn a_failed_match_clears_the_captures() {
        let regex = rx("(a)");
        let mut captures = Captures::default();
        assert!(matches(&regex, b"a", Some(&mut captures)));
        assert_eq!(captures.len(), 2);
        assert!(!matches(&regex, b"b", Some(&mut captures)));
        assert!(captures.is_empty());
    }

    #[test]
    fn captures_may_be_non_utf8() {
        assert_eq!(
            groups(r"(\x{bc}[^\x{be}]*)\x{be}", b"\xbcab\xbe"),
            Some(vec![b"\xbcab\xbe".to_vec(), b"\xbcab".to_vec()])
        );
    }
}
