//! The score skip list (D34 check 3, D67): the differences from Coraza that are known and accepted, each with its cause.
//!
//! A difference is a [`Gap`]: the rules one side logged and the other did not. It is explained when
//!
//! 1. every one of those rules is named by an entry whose [`When`] holds for the request, on the side that logged it;
//! 2. the score difference is exactly what those rules score (an entry names each rule with its anomaly score), so
//!    an explained rule never hides another difference in the same request; and
//! 3. when the interruptions differ, each one follows from its side's score and the blocking threshold.
//!
//! A rule that no entry names, or a request an entry's condition excludes, fails the test: the list never says "this
//! rule may differ", only "this rule may differ for this reason".

use foulwaf_engine::transform::Transformation;

use crate::place::Request;
use crate::xss;
use crate::{Answer, Gap};

/// The anomaly score a rule adds (`tx.*_anomaly_score` of `crs-setup.conf.example`).
const CRITICAL: i64 = 5;
const WARNING: i64 = 3;

/// The inbound blocking threshold of the profile (`tx.inbound_anomaly_score_threshold`, CRS default).
const THRESHOLD: i64 = 5;

/// When an entry applies.
#[derive(Clone, Copy, Debug)]
pub(crate) enum When {
    /// For every request: the engine lacks something that the rule needs.
    Always,
    /// The request holds a multi-byte UTF-8 character, in any of the forms the matrix writes it (raw, percent-encoded
    /// once to three times, `\uXXXX`, `%uXXXX`, `&#N;`). D8: Go's regexes read runes where ours read bytes.
    NonAscii,
    /// The request holds `xmlns`, `xlink` or `on` and a letter that starts a name: the inputs on which C libinjection
    /// says XSS and its Go port does not (D62, [`xss::ours_only`]).
    XssNamePrefix,
    /// The request holds a NUL: the inputs on which the Go port says XSS and C libinjection does not (D62,
    /// [`xss::theirs_only`]).
    XssNulInName,
}

/// A rule an entry names, with the anomaly score it adds.
pub(crate) type Scored = (u32, i64);

pub(crate) struct Skip {
    pub(crate) name: &'static str,
    /// The rules this entry lets only the engine log.
    pub(crate) only_ours: &'static [Scored],
    /// The rules this entry lets only Coraza log.
    pub(crate) only_theirs: &'static [Scored],
    pub(crate) when: When,
    /// Whether a rule of this entry adds its score once per matching variable and logs once: its `setvar` sits in the
    /// link of a chain that holds the variables (920240, 920250), so a request with two matching variables scores the
    /// rule twice and logs it once.
    pub(crate) per_match: bool,
    /// The cause, with the decision or the note that records it, and the first input that showed it.
    pub(crate) reason: &'static str,
}

/// The entries. Every one names a decision or a `docs/TODECIDE.md` item.
const SKIPS: &[Skip] = &[
    Skip {
        name: "deferred-validate-url-encoding",
        only_ours: &[],
        only_theirs: &[(920_240, WARNING)],
        when: When::Always,
        per_match: true,
        reason: "`@validateUrlEncoding` is deferred (`Matcher::Deferred` matches nothing), so 920240 never logs here; \
                 docs/TODECIDE.md. First: 920240-1, `x=new %w20$`",
    },
    Skip {
        name: "deferred-validate-utf8-encoding",
        only_ours: &[],
        only_theirs: &[(920_250, WARNING)],
        when: When::Always,
        per_match: true,
        reason: "`@validateUtf8Encoding` is deferred, so 920250 never logs here; docs/TODECIDE.md. First: 920250-1, \
                 `GET /?param=%c0%af`",
    },
    Skip {
        name: "byte-regexes-read-bytes",
        only_ours: &[
            (941_340, CRITICAL),
            (942_330, CRITICAL),
            (942_370, CRITICAL),
            (942_460, WARNING),
        ],
        only_theirs: &[(932_237, CRITICAL), (942_400, CRITICAL)],
        when: When::NonAscii,
        per_match: false,
        reason: "D8: the regexes are bytes with Unicode off, Go's read runes. `\\W{4}` (942460) counts the three bytes of \
                 U+2019 where Go counts one, and a negated class (`[^a-z0-9~_:' ]` of 941340, `[^\\s\\x0b0-9A-Z_a-z]` of \
                 942330 and 942370) takes one byte of a multi-byte character where Go takes it whole, so the engine \
                 matches more; and a counted repeat (`'[^=]{1,10}'` of 942400, `pip[^\\s\\x0b]{1,10}\\b` of 932237) spans fewer characters than Go's, so Coraza matches more. First: 932125-5, `payload=C%E2%80%99est+simple...`; 942400 first: 942120-22 in full-width form; 932237 first: 944130-210, a full-width `java.io.PipedReader` in the path (`pip` and four full-width letters take 12 bytes, 4 runes)",
    },
    Skip {
        name: "c-xss-name-prefix",
        only_ours: &[(941_100, CRITICAL), (941_101, CRITICAL)],
        only_theirs: &[],
        when: When::XssNamePrefix,
        per_match: false,
        reason: "D62: C libinjection takes an attribute name that starts with `xmlns`, `xlink` or `on` and a letter as \
                 black (`xmlns:x=` is XSS for C and for us); Coraza's libinjection-go compares the whole name; the \
                 engine follows C. First: 941130-5, `<acp xmlns:xi=...>`",
    },
    Skip {
        name: "go-xss-nul-in-name",
        only_ours: &[],
        only_theirs: &[(941_100, CRITICAL), (941_101, CRITICAL)],
        when: When::XssNulInName,
        per_match: false,
        reason: "D62: libinjection-go removes the NULs of an attribute name before it compares, C keeps them, so a name \
                 a NUL cuts (`onerr\\0or`) is black for Coraza only; the engine follows C",
    },
];

/// The reason of the entry called `name`.
pub(crate) fn reason(name: &str) -> Option<&'static str> {
    SKIPS
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| entry.reason)
}

/// The entries that together explain the difference between `ours` and `theirs`, as one name; `None` when a rule of
/// it is not covered, or when it is covered and the score or the interruption differ by more than the rules say.
pub(crate) fn explain(
    gap: &Gap,
    ours: &Answer,
    theirs: &Answer,
    request: &Request,
) -> Option<String> {
    if gap.only_ours.is_empty() && gap.only_theirs.is_empty() {
        return None;
    }
    let views = Views::of(request);
    let mut used: Vec<&'static str> = Vec::new();
    // What the rules score once each, and the scores of those that score once per matching variable.
    let mut scored: i64 = 0;
    let mut per_match: Vec<i64> = Vec::new();
    let mut per_match_side: Option<bool> = None;
    let sides = [(&gap.only_ours, true), (&gap.only_theirs, false)];
    for (rules, from_ours) in sides {
        for rule in rules {
            let (entry, score) = SKIPS.iter().find_map(|entry| {
                let named = if from_ours {
                    entry.only_ours
                } else {
                    entry.only_theirs
                };
                let (_, score) = named.iter().find(|(id, _)| id == rule)?;
                views.holds(entry.when).then_some((entry, *score))
            })?;
            if entry.per_match {
                if per_match_side.is_some_and(|side| side != from_ours) {
                    return None;
                }
                per_match_side = Some(from_ours);
                per_match.push(score);
            } else if from_ours {
                scored = scored.saturating_add(score);
            } else {
                scored = scored.saturating_sub(score);
            }
            if !used.contains(&entry.name) {
                used.push(entry.name);
            }
        }
    }
    // What is left of the score difference is the per-match rules' share, on their side.
    let left = ours
        .score
        .saturating_sub(theirs.score)
        .saturating_sub(scored);
    let share = if per_match_side == Some(false) {
        left.saturating_neg()
    } else {
        left
    };
    if !sums_to_each_at_least_once(&per_match, share) {
        return None;
    }
    let follows = |answer: &Answer| answer.interruption.is_some() == (answer.score >= THRESHOLD);
    if gap.interruption && !(follows(ours) && follows(theirs)) {
        return None;
    }
    used.sort_unstable();
    Some(used.join(" + "))
}

/// Whether `total` is a sum of the `scores`, each taken once or more (an empty list sums to zero only).
fn sums_to_each_at_least_once(scores: &[i64], total: i64) -> bool {
    let once: i64 = scores.iter().sum();
    let Ok(rest) = usize::try_from(total.saturating_sub(once)) else {
        return false;
    };
    let coins: Vec<usize> = scores
        .iter()
        .filter_map(|score| usize::try_from(*score).ok())
        .filter(|score| *score > 0)
        .collect();
    // `reachable[n]`: some coins sum to `n`.
    let mut reachable = vec![true];
    for n in 1..=rest {
        let found = coins.iter().any(|coin| {
            n.checked_sub(*coin)
                .and_then(|before| reachable.get(before))
                .copied()
                .unwrap_or(false)
        });
        reachable.push(found);
    }
    reachable.last().copied().unwrap_or(false)
}

/// The chain of 941100 and 941101, which show libinjection what a request says in full-width or escaped letters.
const XSS_CHAIN: [Transformation; 6] = [
    Transformation::Utf8ToUnicode,
    Transformation::UrlDecodeUni,
    Transformation::HtmlEntityDecode,
    Transformation::JsDecode,
    Transformation::CssDecode,
    Transformation::RemoveNulls,
];

/// The text of a request in the forms its encodings hide: raw, then percent-decoded up to three times; and each of
/// those through `XSS_CHAIN`. The header names are left out: the matrix's are fixed, and `Connection` and
/// `Content-Type` hold `on` and a letter.
struct Views {
    plain: Vec<Vec<u8>>,
    chained: Vec<Vec<u8>>,
}

impl Views {
    fn of(request: &Request) -> Self {
        let mut raw = request.uri.clone();
        for (_, value) in &request.headers {
            raw.push(b'\n');
            raw.extend_from_slice(value);
        }
        raw.push(b'\n');
        raw.extend_from_slice(&request.body);
        let mut views = vec![raw];
        for _ in 0..3 {
            let next = percent_decode(views.last().map_or(&[][..], Vec::as_slice));
            if views.last() == Some(&next) {
                break;
            }
            views.push(next);
        }
        // A JSON body writes a backslash as two, so the text a rule sees holds the `\uXXXX` that `jsDecode` reads.
        let json = views.iter().map(|view| unescape_backslashes(view));
        let chained = views
            .iter()
            .cloned()
            .chain(json)
            .map(|view| {
                XSS_CHAIN
                    .iter()
                    .fold(view, |text, step| step.apply(&text).value.into_owned())
            })
            .collect();
        Self {
            plain: views,
            chained,
        }
    }

    fn holds(&self, when: When) -> bool {
        match when {
            When::Always => true,
            When::NonAscii => self.plain.iter().any(|view| non_ascii(view)),
            When::XssNamePrefix => self
                .plain
                .iter()
                .chain(&self.chained)
                .any(|view| xss::ours_only(view)),
            When::XssNulInName => self.plain.iter().any(|view| xss::theirs_only(view)),
        }
    }
}

/// `view` with each pair of backslashes made one.
fn unescape_backslashes(view: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(view.len());
    let mut at = 0;
    while let Some(&byte) = view.get(at) {
        out.push(byte);
        let pair = byte == b'\\' && view.get(at.saturating_add(1)) == Some(&b'\\');
        at = at.saturating_add(if pair { 2 } else { 1 });
    }
    out
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut at = 0;
    while let Some(&byte) = input.get(at) {
        let pair = input
            .get(at.saturating_add(1)..at.saturating_add(3))
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        if let (b'%', Some(decoded)) = (byte, pair) {
            out.push(decoded);
            at = at.saturating_add(3);
        } else {
            out.push(byte);
            at = at.saturating_add(1);
        }
    }
    out
}

/// A byte of 0x80 or more, or an escape that writes a code point of 0x80 or more.
fn non_ascii(view: &[u8]) -> bool {
    if view.iter().any(|byte| *byte >= 0x80) {
        return true;
    }
    view.windows(2).enumerate().any(|(at, pair)| {
        let rest = view.get(at.saturating_add(2)..).unwrap_or_default();
        let value = match pair {
            // `\uXXXX` of JSON and `%uXXXX` of `urlDecodeUni`.
            [b'\\' | b'%', b'u' | b'U'] => hex(rest, 4),
            // `&#N;` and `&#xH;`.
            [b'&', b'#'] => match rest.first() {
                Some(b'x' | b'X') => hex(rest.get(1..).unwrap_or_default(), 6),
                _ => decimal(rest),
            },
            _ => None,
        };
        value.is_some_and(|value| value >= 0x80)
    })
}

/// The value of up to `max` leading hex digits, `None` for none.
fn hex(text: &[u8], max: usize) -> Option<u32> {
    let digits: Vec<u32> = text
        .iter()
        .take(max)
        .map_while(|byte| char::from(*byte).to_digit(16))
        .collect();
    if digits.is_empty() {
        return None;
    }
    Some(
        digits
            .iter()
            .fold(0_u32, |acc, d| acc.saturating_mul(16).saturating_add(*d)),
    )
}

fn decimal(text: &[u8]) -> Option<u32> {
    let digits: Vec<u32> = text
        .iter()
        .take(8)
        .map_while(|byte| char::from(*byte).to_digit(10))
        .collect();
    if digits.is_empty() {
        return None;
    }
    Some(
        digits
            .iter()
            .fold(0_u32, |acc, d| acc.saturating_mul(10).saturating_add(*d)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(score: i64, interrupted: bool) -> Answer {
        Answer {
            score,
            matched: Vec::new(),
            interruption: interrupted.then_some((949_110, 403)),
        }
    }

    fn gap(only_ours: &[u32], only_theirs: &[u32], interruption: bool) -> Gap {
        Gap {
            only_ours: only_ours.to_vec(),
            only_theirs: only_theirs.to_vec(),
            score: true,
            interruption,
        }
    }

    fn request(uri: &[u8]) -> Request {
        Request {
            method: b"GET".to_vec(),
            uri: uri.to_vec(),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    #[test]
    fn a_rule_is_explained_when_the_score_follows() {
        let found = explain(
            &gap(&[], &[920_250], false),
            &answer(0, false),
            &answer(3, false),
            &request(b"/"),
        );
        assert_eq!(found.as_deref(), Some("deferred-validate-utf8-encoding"));
    }

    #[test]
    fn an_explained_rule_does_not_hide_another_score_difference() {
        let found = explain(
            &gap(&[], &[920_250], false),
            &answer(0, false),
            &answer(4, false),
            &request(b"/"),
        );
        assert_eq!(found, None);
    }

    #[test]
    fn a_per_match_rule_scores_once_per_variable() {
        let twice = explain(
            &gap(&[], &[920_250], false),
            &answer(0, false),
            &answer(6, false),
            &request(b"/"),
        );
        assert!(twice.is_some());
        let none = explain(
            &gap(&[], &[920_250], false),
            &answer(3, false),
            &answer(3, false),
            &request(b"/"),
        );
        assert_eq!(none, None, "the rule has to score at least once");
    }

    #[test]
    fn an_interruption_has_to_follow_the_score() {
        let wrong = explain(
            &gap(&[941_100], &[], true),
            &answer(5, false),
            &answer(0, false),
            &request(b"/?q=<a%20onerror=x>"),
        );
        assert_eq!(wrong, None);
        let right = explain(
            &gap(&[941_100], &[], true),
            &answer(5, true),
            &answer(0, false),
            &request(b"/?q=<a%20onerror=x>"),
        );
        assert!(right.is_some());
    }

    #[test]
    fn an_xss_entry_needs_its_own_direction() {
        // `onerror` is in the request, but the rule is Coraza-only and the request holds no NUL.
        let found = explain(
            &gap(&[], &[941_100], false),
            &answer(0, false),
            &answer(5, true),
            &request(b"/?q=<a%20onerror=x>"),
        );
        assert_eq!(found, None);
    }

    #[test]
    fn a_word_that_ends_in_on_is_no_attribute_name() {
        let found = explain(
            &gap(&[941_100], &[], false),
            &answer(5, true),
            &answer(0, false),
            &request(b"/?q=union+select+information"),
        );
        assert_eq!(found, None);
    }

    #[test]
    fn a_json_body_doubles_the_backslash_of_an_escape() {
        let mut json = request(b"/");
        json.body = br#"{\"q\":\"\\u0078mlns:x\"}"#.to_vec();
        let found = explain(
            &gap(&[941_100], &[], false),
            &answer(5, true),
            &answer(0, false),
            &json,
        );
        assert!(found.is_some());
    }

    #[test]
    fn full_width_letters_are_seen_as_the_rule_sees_them() {
        // `xmlns` with a full-width `m` (U+FF4D).
        let found = explain(
            &gap(&[941_100], &[], false),
            &answer(5, true),
            &answer(0, false),
            &request(b"/?q=x%EF%BD%8Dlns:x"),
        );
        assert!(found.is_some());
    }
}
