//! `@pm` and `@pmFromFile` on an Aho-Corasick automaton built at load (D61).
//!
//! Both operators are one matcher over a set of phrases: Coraza's `pm` struct is shared by `@pm`
//! (`coraza v3.9.0:internal/operators/pm.go:37-72`) and `@pmFromFile` (`pm_from_file.go:40-83`). They differ only
//! in where the phrases come from, which [`PhraseSet::from_operand`] and [`PhraseSet::from_file`] reproduce.
//!
//! Matching follows `petar-dambovaliev/aho-corasick` as Coraza configures it (`pm.go:50-55`): ASCII case-insensitive,
//! leftmost-longest, a phrase may match anywhere (`MatchOnlyWholeWords: false`). The automaton folds the case of the
//! value as it reads it, so nothing is copied (D7, D51). A phrase is matched as written, and also lower-cased when
//! it holds a non-ASCII letter (`pmPatterns`, `pm.go:76-86`; `549b16dd`).
//!
//! Not ported: the `minLen` shortcut (`pm.go:67-72`, `:92-103`), which only skips an automaton run that cannot match.
//! Not ported: the Snort `|41 42|` hex notation (`hex_content.go`, `bf0d8268`), which CRS does not use (D2): no CRS
//! operand or data file line holds a well-formed hex part, so Coraza leaves every one as written, as this does.
//!
//! The semantics and the test rows are ported from Coraza's `internal/operators/`; see `NOTICE` (D24).

use aho_corasick::{AhoCorasick, BuildError, MatchKind};

use super::captures::Captures;
use crate::transform::to_lower;

/// The phrases of one `@pm` or `@pmFromFile`, compiled.
#[derive(Debug)]
pub(crate) struct PhraseSet(AhoCorasick);

/// What separates `@pm` phrases and what `@pmFromFile` trims from a line: ASCII white space, the vertical tab
/// included (`isPMSpace`, `hex_content.go:82-84`; `TrimASCIISpace`, `internal/strings/strings.go:164-166`).
const fn is_ascii_space(byte: u8) -> bool {
    byte == b' ' || matches!(byte, b'\t'..=b'\r')
}

impl PhraseSet {
    /// The phrases of an `@pm` operand: split on runs of ASCII white space, so no phrase is empty
    /// (`pmDict`, `pm.go:63-65`, `strings.FieldsFunc` at `hex_content.go:20`).
    ///
    /// # Errors
    ///
    /// [`BuildError`] when the automaton exceeds the crate's size limits.
    pub(crate) fn from_operand(operand: &str) -> Result<Self, BuildError> {
        Self::build(
            operand
                .as_bytes()
                .split(|byte| is_ascii_space(*byte))
                .filter(|phrase| !phrase.is_empty()),
        )
    }

    /// The phrases of a `@pmFromFile` file: one per line, each trimmed of ASCII white space, blank lines and lines
    /// starting with `#` skipped (`pm_from_file.go:49-63`). Lines are bytes: one that is not UTF-8 is matched as
    /// written. Go's scanner reads the whole file as one buffer (`:50`), so no line is too long.
    ///
    /// # Errors
    ///
    /// [`BuildError`] when the automaton exceeds the crate's size limits.
    pub(crate) fn from_file(bytes: &[u8]) -> Result<Self, BuildError> {
        Self::build(
            bytes
                .split(|byte| *byte == b'\n')
                .map(trim_ascii_space)
                .filter(|line| line.first().is_some_and(|first| *first != b'#')),
        )
    }

    /// `pmPatterns` (`pm.go:76-86`): each phrase as written, then its lower-cased form when that differs, the
    /// phrase is not ASCII, and it is UTF-8 (`strings.ToLower` would turn an invalid byte into U+FFFD, a phrase nobody
    /// wrote). The fold is Go's ([`to_lower`], with Go's case tables), not Rust's.
    fn build<'p>(phrases: impl IntoIterator<Item = &'p [u8]>) -> Result<Self, BuildError> {
        let mut patterns: Vec<Vec<u8>> = Vec::new();
        for phrase in phrases {
            patterns.push(phrase.to_vec());
            if let Ok(text) = std::str::from_utf8(phrase)
                && !text.is_ascii()
            {
                let lower = to_lower(text);
                if lower != text {
                    patterns.push(lower.into_bytes());
                }
            }
        }
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostLongest)
            .build(patterns)
            .map(Self)
    }

    /// Whether any phrase occurs in `value`.
    ///
    /// With `captures`, a match also sets `TX:0` to the first match as it is written in the value, not the phrase,
    /// and leaves `TX:1` to `TX:9` as they were (`pmEvaluate`, `pm.go:105-113`; `549b16dd`). No match clears them.
    pub(crate) fn matches<'v>(&self, value: &'v [u8], captures: Option<&mut Captures<'v>>) -> bool {
        let Some(captures) = captures else {
            return self.0.is_match(value);
        };
        let Some(found) = self.0.find(value) else {
            captures.clear();
            return false;
        };
        captures.fill(value, 1, |index| {
            (index == 0).then_some((found.start(), found.end()))
        });
        true
    }
}

/// `TrimASCIISpace` (`internal/strings/strings.go:164-166`).
fn trim_ascii_space(line: &[u8]) -> &[u8] {
    let start = line.iter().position(|byte| !is_ascii_space(*byte));
    let end = line.iter().rposition(|byte| !is_ascii_space(*byte));
    match (start, end) {
        (Some(start), Some(end)) => line.get(start..=end).unwrap_or_default(),
        _ => &[],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pm(operand: &str) -> PhraseSet {
        PhraseSet::from_operand(operand).expect("builds")
    }

    fn file(text: &str) -> PhraseSet {
        PhraseSet::from_file(text.as_bytes()).expect("builds")
    }

    fn found(set: &PhraseSet, value: &str) -> Vec<String> {
        let mut captures = Captures::default();
        if !set.matches(value.as_bytes(), Some(&mut captures)) {
            assert!(!set.matches(value.as_bytes(), None), "{value:?}");
            return Vec::new();
        }
        assert!(set.matches(value.as_bytes(), None), "{value:?}");
        captures
            .iter()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .collect()
    }

    /// `coraza 4e7f9751:internal/operators/testdata/pm.json`: (operand, value, expected).
    #[test]
    fn coraza_testdata_pm() {
        let rows = [
            ("TestCase", "", false),
            ("abc", "abcdefghi", true),
            ("def", "abcdefghi", true),
            ("ghi", "abcdefghi", true),
            ("ghij", "abcdefghi", false),
            ("abc def ghi", "abcxxxyyy", true),
            ("abc def ghi", "xxxabcyyy", true),
            ("abc def ghi", "xxxyyyabc", true),
            ("abc def ghi", "defxxxyyy", true),
            ("abc def ghi", "xxxdefyyy", true),
            ("abc def ghi", "xxxyyydef", true),
            ("abc def ghi", "ghixxxyyy", true),
            ("abc def ghi", "xxxghiyyy", true),
            ("abc def ghi", "xxxyyyghi", true),
        ];
        for (operand, value, want) in rows {
            assert_eq!(
                !found(&pm(operand), value).is_empty(),
                want,
                "{operand:?} on {value:?}"
            );
        }
        let many: Vec<String> = (0..1000).map(|n| format!("{n:03}")).collect();
        assert!(pm(&many.join(" ")).matches(b"xxxyyy999", None));
    }

    /// `testdata/pmFromFile.json` over `testdata/op/pmFromFile-01.dat`: `abc`, `def`, `ghi`, `xxx yyy zzz`, the last
    /// being one phrase with spaces in it.
    #[test]
    fn coraza_testdata_pm_from_file() {
        let set = file("abc\ndef\nghi\nxxx yyy zzz\n");
        let rows = [
            ("xxxyyyzzz", false),
            ("defxxxyyy", true),
            ("xxxdefyyy", true),
            ("xxxyyydef", true),
            ("xxx yyy zzz", true),
            ("xxx yyy", false),
        ];
        for (value, want) in rows {
            assert_eq!(!found(&set, value).is_empty(), want, "{value:?}");
        }
    }

    /// `pm_test.go:44-77`: the shortest phrase sets `minLen`, and no input shorter than it matches.
    #[test]
    fn short_values_do_not_match() {
        let set = pm("attack injection exploit");
        assert!(!set.matches(b"abc", None));
        assert!(set.matches(b"an attack here", None));
        assert!(!set.matches(b"abcdef", None));
        let set = pm("a longpattern");
        assert!(!set.matches(b"", None));
        assert!(set.matches(b"a", None));
    }

    /// `pm.go:50-51`: `AsciiCaseInsensitive`, on both sides.
    #[test]
    fn ascii_case_is_ignored_on_both_sides() {
        assert!(pm("WebZIP").matches(b"agent webzip/1", None));
        assert!(pm("webzip").matches(b"agent WEBZIP/1", None));
        assert!(file("WebZIP\n").matches(b"WEBZIP", None));
    }

    /// `coraza v3.9.0:internal/operators/pm_case_folding_test.go:13-35`: a phrase matches as written, and a non-ASCII
    /// one also in its lower-cased form; an invalid one only as written.
    #[test]
    fn a_phrase_matches_as_written_and_lower_cased() {
        let rows = [
            ("Админ", "x Админ x", true),
            ("Админ", "x админ x", true),
            ("админ", "x Админ x", false),
            ("Ⱥ", "Ⱥ", true),
            ("Select", "x sELECT x", true),
            ("select", "x SELECT x", true),
        ];
        for (phrase, value, want) in rows {
            assert_eq!(
                pm(phrase).matches(value.as_bytes(), None),
                want,
                "{phrase:?} on {value:?}"
            );
        }
    }

    /// `pm_case_folding_test.go:37-48`, and its `caf\xe9` rows (`:22-23`), which only a file can hold here.
    #[test]
    fn a_file_phrase_matches_as_written_and_lower_cased() {
        let set =
            PhraseSet::from_file(b"\xd0\x90\xd0\xb4\xd0\xbc\xd0\xb8\xd0\xbd\ncaf\xe9\nSelect\n")
                .expect("builds");
        for (value, want) in [
            ("x Админ x".as_bytes(), true),
            ("x админ x".as_bytes(), true),
            (b"x caf\xe9 x", true),
            ("x caf\u{fffd} x".as_bytes(), false),
            (b"x sELECT x", true),
            (b"x other x", false),
        ] {
            assert_eq!(set.matches(value, None), want, "{value:?}");
        }
    }

    /// `coraza v3.9.0:internal/operators/pm_whitespace_test.go:13-42`: runs of ASCII white space separate phrases,
    /// so none is empty, and an operand of white space alone matches nothing.
    #[test]
    fn white_space_runs_separate_phrases() {
        let rows = [
            ("get head post", "delete", false),
            ("get head post", "HEAD", true),
            ("get  head post", "delete", false),
            ("get  head post", "xhead", true),
            ("get   head", "xyz", false),
            ("xp_cmdshell\tsp_oacreate", "exec xp_cmdshell", true),
            ("xp_cmdshell\tsp_oacreate", "x sp_oacreate", true),
            ("xp_cmdshell\tsp_oacreate", "xyz", false),
            ("foo\nbar", "a bar", true),
            ("foo \t\r\n bar", "zzz", false),
            ("attack\tx", "x", true),
            ("a\u{b}b", "xb", true),
        ];
        for (operand, value, want) in rows {
            assert_eq!(
                pm(operand).matches(value.as_bytes(), None),
                want,
                "{operand:?} on {value:?}"
            );
        }
        assert!(!pm("").matches(b"zzz", None));
        assert!(!pm(" \t").matches(b"", None));
    }

    /// `pm_from_file.go:49-63`: lines trimmed of ASCII white space (the vertical tab too), no blank lines, no `#`
    /// comments, CRLF read as LF; a file with no phrase matches nothing.
    #[test]
    fn file_lines_are_trimmed_and_comments_skipped() {
        let set = file("# comment\r\n\r\n  Foo Bar \t\u{b}\r\n   \n#x\nbaz");
        assert!(set.matches(b"a foo bar b", None));
        assert!(set.matches(b"BAZ", None));
        assert!(!set.matches(b"foo", None));
        assert!(!set.matches(b"comment", None));
        assert!(!file("# only\n\n").matches(b"anything", None));
        assert!(!file("").matches(b"", None));
        assert!(file("\u{b}x\u{b}\n").matches(b"x", None));
    }

    /// `pm_from_file.go:56-58`: the comment test is on the trimmed line's first byte, so an indented `#` comments
    /// and a `#` inside a phrase does not.
    #[test]
    fn a_hash_comments_only_at_the_start_of_the_trimmed_line() {
        assert!(file("a#b\n").matches(b"xa#b", None));
        assert!(!file("  #x\n").matches(b"#x", None));
    }

    /// `pm.go:105-113`, `549b16dd`: `TX:0` is the first match as written in the value, leftmost-longest; nothing
    /// else is captured, so `TX:1` to `TX:9` keep what an earlier `@rx` wrote.
    #[test]
    fn only_the_first_match_is_captured() {
        assert_eq!(found(&pm("aa"), "aaaa"), ["aa"]);
        assert_eq!(found(&pm("a ab abc"), "xAbcabc"), ["Abc"]);
        assert_eq!(found(&pm("ab b"), "ABAB"), ["AB"]);
        assert_eq!(found(&pm("ab bcd"), "abcd"), ["ab"]);
        assert_eq!(found(&pm("zzz"), "abc"), Vec::<String>::new());
    }

    #[test]
    fn no_match_clears_the_captures() {
        let set = pm("abc");
        let mut captures = Captures::default();
        assert!(set.matches(b"xabc", Some(&mut captures)));
        assert!(!captures.is_empty());
        assert!(!set.matches(b"xyz", Some(&mut captures)));
        assert!(captures.is_empty());
    }
}
