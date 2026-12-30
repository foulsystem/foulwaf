// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `@detectSQLi` and `@detectXSS`, on `barbacane-libinjection` behind a two-function seam (D11).
//!
//! Both operators take no operand. Coraza's twins:
//!
//! - `@detectSQLi` (`coraza v3.9.0:internal/operators/detect_sqli.go:64-70`): `libinjection.IsSQLi` of the value with
//!   its costliest words cut ([`cut_costly_words`]); on a match it also does `tx.CaptureField(0, fingerprint)`, which
//!   writes `TX:0` when the rule has `capture` (`internal/corazawaf/transaction.go:538-548`). [`detect_sqli`] returns
//!   the fingerprint for that.
//! - `@detectXSS` (`detect_xss.go:40-47`): `libinjection.IsXSS(value)`; on a match it captures the value to `TX:0`.
//!
//! Coraza calls `corazawaf/libinjection-go` v0.3.7, a Go port of libinjection; the Rust crate ports the C library
//! v4.0.3. Both ports are checked against that C library (`crates/engine/tests/libinjection.rs`, D22).
//!
//! The crate does not allocate for the verdict of `@detectXSS`; `@detectSQLi` allocates inside the crate for its
//! token state, which D11 records as the cost of using it (D51).

use std::borrow::Cow;
use std::cmp::Reverse;

use libinjectionrs::{detect_sqli as crate_sqli, detect_xss as crate_xss};

/// The `SQLi` fingerprint of a match: at most 8 bytes of ASCII token codes, the string libinjection NUL-terminates
/// (`libinjection_sqli.h`, `char fingerprint[8]`) and Coraza writes to `TX:0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint([u8; 8]);

impl Fingerprint {
    /// The fingerprint without the NULs that pad it to 8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        let end = self
            .0
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(self.0.len());
        self.0.get(..end).unwrap_or_default()
    }
}

/// The fingerprint of `input` when libinjection takes it for SQL injection, `None` when it does not.
#[must_use]
pub fn detect_sqli(input: &[u8]) -> Option<Fingerprint> {
    if is_one_token(input) {
        return None;
    }
    let result = crate_sqli(input);
    if !result.is_injection() {
        return None;
    }
    let fingerprint = result.fingerprint?;
    <[u8; 8]>::try_from(fingerprint.as_bytes())
        .ok()
        .map(Fingerprint)
}

/// Whether `input` is a word of ASCII letters, digits and `_` that no digit starts, digits alone, or empty.
///
/// libinjection makes at most one token of it, and the only fingerprint of one token that is an injection is `X`, which
/// needs a `/*` or a `{` (D268). Digits before a letter are left to it: `1union` is two tokens.
fn is_one_token(input: &[u8]) -> bool {
    if input.first().is_some_and(u8::is_ascii_digit) {
        input.iter().all(u8::is_ascii_digit)
    } else {
        input
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }
}

/// The cost of a value's bare words past which [`cut_costly_words`] cuts them (`sqliMaxValueCost`).
const MAX_VALUE_COST: usize = 1 << 20;
/// The cost of a bare word past which it may be cut (`sqliMaxWordCost`).
const MAX_WORD_COST: usize = 4096;
/// The bytes a cut word keeps (`sqliKeptWord`).
const KEPT_WORD: usize = 64;

/// Whether `byte` ends a bare word in libinjection (`sqliWordEnd`).
fn ends_word(byte: u8) -> bool {
    b" []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r\"\xa0\0".contains(&byte)
}

/// A bare word whose cost passes [`MAX_WORD_COST`].
struct CostlyWord {
    start: usize,
    end: usize,
    cost: usize,
    /// The cost of the word once cut to [`KEPT_WORD`] bytes.
    kept_cost: usize,
    cut: bool,
}

/// The value `@detectSQLi` hands to libinjection, as `coraza v3.9.0:internal/operators/detect_sqli.go:72-138`
/// (`cutCostlyWords`; `f1058316`) builds it.
///
/// libinjection rescans the rest of a bare word after every keyword in it that ends in `.` or a backquote, so its time
/// grows with the length of the word times the number of those delimiters: 256 KiB of `DIV.` takes minutes, in the C
/// library as in Go's port. A word's cost is that product. A value whose words cost [`MAX_VALUE_COST`] in all is
/// inspected as written, borrowed. Past that, the words that cost more than [`MAX_WORD_COST`] are cut to their first
/// [`KEPT_WORD`] bytes, costliest first, until the value fits; a cut word that leaves an odd number of backquotes
/// where the whole word had an even one, or the reverse, gets one more, so libinjection is in the same quoting state
/// after it.
pub(crate) fn cut_costly_words(value: &[u8]) -> Cow<'_, [u8]> {
    let is_delimiter = |byte: &&u8| matches!(byte, b'.' | b'`');
    // The words are no longer than the value and share its delimiters, so their cost in all is at most this one, as if
    // the value were one word (D265).
    let bound = value
        .iter()
        .filter(is_delimiter)
        .count()
        .saturating_mul(value.len());
    if bound <= MAX_VALUE_COST {
        return Cow::Borrowed(value);
    }
    let mut costly = Vec::new();
    let mut total: usize = 0;
    let mut start: usize = 0;
    for word in value.split(|&byte| ends_word(byte)) {
        let end = start.saturating_add(word.len());
        let cost = word
            .iter()
            .filter(is_delimiter)
            .count()
            .saturating_mul(word.len());
        total = total.saturating_add(cost);
        if cost > MAX_WORD_COST {
            let kept = word.iter().take(KEPT_WORD).filter(is_delimiter).count();
            costly.push(CostlyWord {
                start,
                end,
                cost,
                kept_cost: kept.saturating_mul(KEPT_WORD),
                cut: false,
            });
        }
        start = end.saturating_add(1);
    }
    if total <= MAX_VALUE_COST {
        return Cow::Borrowed(value);
    }
    let mut by_cost: Vec<&mut CostlyWord> = costly.iter_mut().collect();
    by_cost.sort_by_key(|word| Reverse(word.cost));
    for word in by_cost {
        if total <= MAX_VALUE_COST {
            break;
        }
        word.cut = true;
        total = total.saturating_sub(word.cost.saturating_sub(word.kept_cost));
    }
    let mut out = Vec::with_capacity(value.len());
    let mut last = 0;
    for word in costly.iter().filter(|word| word.cut) {
        let kept_end = word.start.saturating_add(KEPT_WORD);
        out.extend_from_slice(value.get(last..kept_end).unwrap_or_default());
        let odd_backquotes =
            |part: &[u8]| part.iter().fold(false, |odd, &byte| odd ^ (byte == b'`'));
        let kept = value.get(word.start..kept_end).unwrap_or_default();
        let whole = value.get(word.start..word.end).unwrap_or_default();
        if odd_backquotes(kept) != odd_backquotes(whole) {
            out.push(b'`');
        }
        last = word.end;
    }
    out.extend_from_slice(value.get(last..).unwrap_or_default());
    Cow::Owned(out)
}

/// Whether libinjection takes `input` for cross-site scripting.
#[must_use]
pub fn detect_xss(input: &[u8]) -> bool {
    crate_xss(input).is_injection()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Two inputs whose fingerprints the differential against C v4.0.3 confirms (`tests/libinjection.rs`).
    #[test]
    fn sqli_returns_the_fingerprint() {
        for (input, fingerprint) in [
            (&b"1' or 1=1--"[..], &b"s&1c"[..]),
            (b"1 UNION SELECT 1,2,3--", b"1UE1c"),
        ] {
            let found = detect_sqli(input).expect("injection");
            assert_eq!(found.as_bytes(), fingerprint, "{input:?}");
        }
    }

    /// The bytes of a word.
    const WORD: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";

    /// Whether `is_one_token` takes `input`; what it takes is one token at most for the crate, not `X`, and no injection.
    fn taken(input: &[u8]) -> bool {
        let taken = is_one_token(input);
        if taken {
            let result = crate_sqli(input);
            let shown = input.escape_ascii();
            assert!(!result.is_injection(), "{shown}");
            let fingerprint = result
                .fingerprint
                .expect("the crate gives it on a miss too");
            assert!(
                matches!(fingerprint.as_bytes(), [first, 0, ..] if *first != b'X'),
                "{shown}: {fingerprint:?}"
            );
        }
        taken
    }

    /// Every value of `len` bytes of `alphabet`.
    fn values(alphabet: &[u8], len: u32) -> impl Iterator<Item = Vec<u8>> {
        (0..alphabet.len().pow(len)).map(move |mut index| {
            (0..len)
                .map(|_| {
                    let byte = alphabet[index % alphabet.len()];
                    index /= alphabet.len();
                    byte
                })
                .collect()
        })
    }

    /// All values of up to two bytes, all of three bytes of a word, and those of four of the letters that start a string or
    /// a number's prefix, exponent or suffix.
    #[test]
    fn a_short_value_of_one_token_is_no_injection_for_the_crate() {
        let any: Vec<u8> = (0..=u8::MAX).collect();
        assert!(taken(b""));
        let count = |alphabet: &[u8], len| values(alphabet, len).filter(|v| taken(v)).count();
        assert_eq!(count(&any, 1), 63);
        assert_eq!(count(&any, 2), 53 * 63 + 100);
        assert_eq!(count(WORD, 3), 53 * 63 * 63 + 1000);
        assert_eq!(count(b"benquxdf01_", 4), 9 * 11 * 11 * 11 + 16);
    }

    /// Every word of the crate's table, as it is, in lower case, and with a letter, a digit or `_` before or after it.
    #[test]
    fn a_keyword_alone_is_no_injection_for_the_crate() {
        let mut words = 0_usize;
        for keyword in libinjectionrs::sqli::sqli_data::SQL_KEYWORDS {
            let word = keyword.word.as_bytes();
            if !taken(word) {
                continue;
            }
            words += 1;
            assert!(taken(&word.to_ascii_lowercase()));
            for &byte in b"aX0_" {
                taken(&[word, &[byte]].concat());
                taken(&[&[byte], word].concat());
            }
        }
        assert!(words > 800, "{words}");
    }

    proptest! {
        /// Words of any length, of keywords and other bytes of a word.
        #[test]
        fn a_word_is_no_injection_for_the_crate(
            parts in proptest::collection::vec(
                prop_oneof![
                    proptest::sample::select(vec!["select", "UNION", "or", "1", "0x", "e", "_", "null", "sleep"])
                        .prop_map(|word| word.as_bytes().to_vec()),
                    proptest::collection::vec(proptest::sample::select(WORD), 1..40),
                ],
                0..6,
            ),
        ) {
            let word = parts.concat();
            let digits = word.iter().all(u8::is_ascii_digit);
            let starts_with_a_digit = word.first().is_some_and(u8::is_ascii_digit);
            prop_assert_eq!(taken(&word), digits || !starts_with_a_digit);
        }
    }

    #[test]
    fn plain_text_is_neither() {
        for input in [&b""[..], b"hello world", b"a=1&b=2", b"O'Brien"] {
            assert_eq!(detect_sqli(input), None, "{input:?}");
            assert!(!detect_xss(input), "{input:?}");
        }
    }

    /// `coraza v3.9.0:internal/operators/detect_sqli_test.go:35-69` (`TestSQLiLongValues`): long values are inspected
    /// whole, and a costly word no longer takes minutes.
    #[test]
    fn sqli_long_values_follow_coraza() {
        let rows = [
            ("' or 1=1-- ".to_owned() + &"a ".repeat(100_000), true),
            (
                "a ".repeat(50_000) + "' or 1=1-- " + &"a ".repeat(50_000),
                true,
            ),
            ("a ".repeat(100_000) + "' or 1=1-- ", true),
            ("1' OR ".to_owned() + &" ".repeat(20_000) + "'1'='1", true),
            ("hello world ".repeat(100_000), false),
            ("DIV.".repeat(256 * 1024), false),
            ("int``.".repeat(170 * 1024), false),
            (
                "`".to_owned() + &"a.".repeat(1000) + "`#1 union select 1,2--",
                true,
            ),
            (SHORT_COSTLY.to_owned(), true),
            (SHORT_COSTLY.to_owned() + &"a.".repeat(730), true),
        ];
        for (value, want) in rows {
            let cut = cut_costly_words(value.as_bytes());
            // Before libinjection, which takes minutes on a costly value: a broken cut fails here, at once.
            assert!(rescan_cost(&cut) <= MAX_VALUE_COST, "{:?}", value.get(..80));
            let found = detect_sqli(&cut).is_some();
            assert_eq!(found, want, "{:?}", value.get(..80));
        }
    }

    /// What libinjection's rescans of `value` cost, counted apart from [`cut_costly_words`]: its bare words (split at
    /// `sqliWordEnd`'s bytes, `detect_sqli.go:56-62`), each its length times its `.` and backquotes.
    fn rescan_cost(value: &[u8]) -> usize {
        value
            .split(|byte| b" []{}<>:\\?=@!#~+-*/&|^%(),';\t\n\x0b\x0c\r\"\xa0\0".contains(byte))
            .map(|word| {
                word.iter()
                    .filter(|&&byte| byte == b'.' || byte == b'`')
                    .count()
                    .saturating_mul(word.len())
            })
            .fold(0, usize::saturating_add)
    }

    /// A value with a word dense in delimiters, short enough to be inspected as written (`detect_sqli_test.go:52`).
    const SHORT_COSTLY: &str = "1 and from`.1..from..1..1..1..1..1..1..1..1..1..1..1..1..1...1..1..tables.if.into.1..1..1..true`from.as`1..1..1..1..1..1..1..1..1..1..1..1..1..1..1..1e1`.1..1..utf8 ";

    /// A word of 1,024 dots costs 1,024 times its length, the budget exactly: kept whole. One more dot and it is cut to
    /// 64 bytes.
    #[test]
    fn a_value_at_the_budget_is_kept_whole() {
        let at_budget = ".".repeat(1024);
        assert!(matches!(
            cut_costly_words(at_budget.as_bytes()),
            Cow::Borrowed(_)
        ));
        let over = ".".repeat(1025);
        assert_eq!(
            *cut_costly_words(over.as_bytes()),
            *".".repeat(64).as_bytes()
        );
        let backquotes = "`".repeat(1025);
        assert!(matches!(
            cut_costly_words(backquotes.as_bytes()),
            Cow::Owned(_)
        ));
    }

    /// A word that costs 4,096 exactly is not past the word budget (`detect_sqli.go:95`: `>`), so it is never cut, even
    /// when the value is over its own budget: 257 words of 32 dots and 96 letters (cost 32 × 128, 1,052,672 in all) are
    /// kept as written.
    #[test]
    fn a_word_at_the_word_budget_is_never_cut() {
        let word = ".".repeat(32) + &"a".repeat(96);
        let value = vec![word.as_str(); 257].join(" ");
        assert_eq!(*cut_costly_words(value.as_bytes()), *value.as_bytes());
    }

    /// The costliest word is cut first, and the cutting stops once the value is within budget, which may be exactly at
    /// it; the words around keep their place.
    #[test]
    fn cutting_stops_at_the_budget() {
        let costliest = "a".repeat(64) + &".".repeat(1984);
        let at_budget = ".".repeat(1024);
        let value = format!("x {costliest} {at_budget} y");
        let want = format!("x {} {at_budget} y", "a".repeat(64));
        assert_eq!(*cut_costly_words(value.as_bytes()), *want.as_bytes());
    }

    /// A cut word keeps the parity of its backquotes, so libinjection reads what follows in the same quoting state;
    /// one that keeps it gets no extra backquote.
    #[test]
    fn a_cut_word_keeps_its_backquote_parity() {
        let odd = "`".to_owned() + &"a.".repeat(1000) + "`";
        let want = "`".to_owned() + &"a.".repeat(31) + "a`";
        assert_eq!(*cut_costly_words(odd.as_bytes()), *want.as_bytes());
        let even = "``".to_owned() + &"a.".repeat(1000);
        let want = "``".to_owned() + &"a.".repeat(31);
        assert_eq!(*cut_costly_words(even.as_bytes()), *want.as_bytes());
    }

    #[test]
    fn xss_is_a_verdict() {
        assert!(detect_xss(b"<script>alert(1)</script>"));
        assert!(detect_xss(b"\" onmouseover=\"alert(1)"));
        assert!(!detect_xss(b"1 < 2 and 3 > 2"));
    }
}
