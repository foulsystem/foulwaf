//! `@pm` and `@pmFromFile` on an Aho-Corasick automaton built at load (D61).
//!
//! Both operators are one matcher over a set of phrases: Coraza's `pm` struct is shared by `@pm`
//! (`coraza 4e7f9751:internal/operators/pm.go:34-59`) and `@pmFromFile` (`pm_from_file.go:36-73`). They differ only
//! in where the phrases come from, which [`PhraseSet::from_operand`] and [`PhraseSet::from_file`] reproduce.
//!
//! Matching follows `petar-dambovaliev/aho-corasick` as Coraza configures it (`pm.go:48-53`): ASCII case-insensitive,
//! leftmost-longest, a phrase may match anywhere (`MatchOnlyWholeWords: false`). The automaton folds the case of the
//! value as it reads it, so nothing is copied (D7, D51).
//!
//! Not ported: the `minLen` shortcut (`pm.go:61-64`, `:72-85`), which only skips an automaton run that cannot match.
//! Not ported: the Snort `|41 42|` hex syntax, which Coraza leaves a `TODO` (`pm.go:59`), and CRS does not use.
//!
//! The semantics and the test rows are ported from Coraza's `internal/operators/`; see `NOTICE` (D24).

use aho_corasick::{AhoCorasick, BuildError, MatchKind};

use super::captures::{CAPACITY, Captures};
use crate::transform::Transformation;

/// The phrases of one `@pm` or `@pmFromFile`, compiled.
#[derive(Debug)]
pub(crate) struct PhraseSet(AhoCorasick);

impl PhraseSet {
    /// The phrases of an `@pm` operand: the operand lower-cased and split on every single space
    /// (`pm.go:47-48`: `strings.ToLower`, then `strings.Split(data, " ")`), so two spaces in a row make an empty
    /// phrase, which matches every value, as in Coraza. The fold is Go's `strings.ToLower` (D55's `lowercase`,
    /// the one `t:lowercase` uses), not Rust's.
    ///
    /// # Errors
    ///
    /// [`BuildError`] when the automaton exceeds the crate's size limits.
    pub(crate) fn from_operand(operand: &str) -> Result<Self, BuildError> {
        let lowered = Transformation::Lowercase.apply(operand.as_bytes());
        Self::build(lowered.value.split(|&byte| byte == b' '))
    }

    /// The phrases of a `@pmFromFile` file: one per line, each trimmed and lower-cased, blank lines and lines
    /// starting with `#` skipped (`pm_from_file.go:46-58`: `bufio.Scanner` lines, `strings.TrimSpace`). Bytes that
    /// are not UTF-8 become U+FFFD, as `strings.ToLower` makes them; the fold is Go's (D55's `lowercase`). Go's
    /// scanner also stops at a line over 64 KiB, silently; this keeps going.
    ///
    /// # Errors
    ///
    /// [`BuildError`] when the automaton exceeds the crate's size limits.
    pub(crate) fn from_file(bytes: &[u8]) -> Result<Self, BuildError> {
        let text = String::from_utf8_lossy(bytes);
        Self::build(
            text.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .map(|line| {
                    Transformation::Lowercase
                        .apply(line.as_bytes())
                        .value
                        .into_owned()
                }),
        )
    }

    fn build<P: AsRef<[u8]>>(phrases: impl IntoIterator<Item = P>) -> Result<Self, BuildError> {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .match_kind(MatchKind::LeftmostLongest)
            .build(phrases)
            .map(Self)
    }

    /// Whether any phrase occurs in `value`.
    ///
    /// With `captures`, a match also fills them with the matches in order, at most [`CAPACITY`] (10): `TX:0` is the
    /// first match as it is written in the value, not the phrase (`pm.go:87-110`). Coraza resumes each search one
    /// byte after the start of the previous match (`aho-corasick@463d218d4745/ahocorasick.go:35`, `f.pos =
    /// result.end - result.len + 1`), so matches can overlap, and so do these. No match clears them.
    pub(crate) fn matches<'v>(&self, value: &'v [u8], captures: Option<&mut Captures<'v>>) -> bool {
        let Some(captures) = captures else {
            return self.0.is_match(value);
        };
        let mut spans = [None; CAPACITY];
        let mut count = 0_usize;
        let mut from = 0_usize;
        for slot in &mut spans {
            let Some(found) = value.get(from..).and_then(|rest| self.0.find(rest)) else {
                break;
            };
            let start = from.saturating_add(found.start());
            *slot = Some((start, from.saturating_add(found.end())));
            count = count.saturating_add(1);
            from = start.saturating_add(1);
        }
        if count == 0 {
            captures.clear();
            return false;
        }
        captures.fill(value, count, |index| spans.get(index).copied().flatten());
        true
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

    /// `pm.go:49`: `AsciiCaseInsensitive`, on both sides; the phrase is lower-cased too (`pm.go:47`, `:57`).
    #[test]
    fn ascii_case_is_ignored_on_both_sides() {
        assert!(pm("WebZIP").matches(b"agent webzip/1", None));
        assert!(pm("webzip").matches(b"agent WEBZIP/1", None));
        assert!(file("WebZIP\n").matches(b"WEBZIP", None));
    }

    /// `strings.ToLower` is Unicode, the automaton's folding is ASCII: an upper-case phrase outside ASCII matches
    /// only the lower-case value, as in Coraza (checked against the Go library).
    #[test]
    fn folding_beyond_ascii_is_one_sided() {
        assert!(pm("É").matches("é".as_bytes(), None));
        assert!(!pm("É").matches("É".as_bytes(), None));
    }

    /// `pm.go:47-48`: a single space splits, so a double space leaves an empty phrase, which matches anything,
    /// the empty value included (checked against the Go library: one empty match at 0).
    #[test]
    fn a_double_space_makes_an_empty_phrase() {
        assert!(pm("abc  def").matches(b"zzz", None));
        assert!(pm("abc  def").matches(b"", None));
        assert!(pm("").matches(b"zzz", None));
    }

    /// `pm_from_file.go:46-58`: trimmed lines, no blank lines, no `#` comments, CRLF read as LF; a file with no
    /// phrase matches nothing.
    #[test]
    fn file_lines_are_trimmed_and_comments_skipped() {
        let set = file("# comment\r\n\r\n  Foo Bar \t\r\n   \n#x\nbaz");
        assert!(set.matches(b"a foo bar b", None));
        assert!(set.matches(b"BAZ", None));
        assert!(!set.matches(b"foo", None));
        assert!(!set.matches(b"comment", None));
        assert!(!file("# only\n\n").matches(b"anything", None));
        assert!(!file("").matches(b"", None));
    }

    /// `pm_from_file.go:54-56`: the comment test is on the trimmed line's first byte, so an indented `#` comments
    /// and a `#` inside a phrase does not.
    #[test]
    fn a_hash_comments_only_at_the_start_of_the_trimmed_line() {
        assert!(file("a#b\n").matches(b"xa#b", None));
        assert!(!file("  #x\n").matches(b"#x", None));
    }

    /// Bytes that are not UTF-8 in a file read as U+FFFD, as `strings.ToLower` leaves them.
    #[test]
    fn invalid_utf8_in_a_file_is_replaced() {
        let set = PhraseSet::from_file(b"a\xffb\n").expect("builds");
        assert!(set.matches("a\u{fffd}b".as_bytes(), None));
        assert!(!set.matches(b"a\xffb", None));
    }

    /// `pm.go:87-110`, `TX:0` first: the matches as written in the value, leftmost-longest at each step, the
    /// next search one byte after the start of the previous match. Every row was run through the Go library.
    #[test]
    fn captures_follow_the_go_iteration() {
        assert_eq!(found(&pm("aa"), "aaaa"), ["aa", "aa", "aa"]);
        assert_eq!(found(&pm("a ab abc"), "xAbcabc"), ["Abc", "abc"]);
        assert_eq!(found(&pm("ab b"), "ABAB"), ["AB", "B", "AB", "B"]);
        assert_eq!(found(&pm("ab bcd"), "abcd"), ["ab", "bcd"]);
        assert_eq!(found(&pm("zzz"), "abc"), Vec::<String>::new());
    }

    /// `pm.go:103-105`: it stops after ten, writing `TX:0` to `TX:9`.
    #[test]
    fn captures_stop_at_ten() {
        let got = found(&pm("a"), "aaaaaaaaaaaaaaaa");
        assert_eq!(got.len(), 10);
        assert!(got.iter().all(|capture| capture == "a"));
    }

    /// The empty phrase matches at every offset, and the search ends past the last byte (`ahocorasick.go:25`).
    #[test]
    fn an_empty_phrase_captures_each_offset_once() {
        assert_eq!(found(&pm(""), "abc"), ["", "", "", ""]);
        assert_eq!(found(&pm(""), ""), [""]);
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
