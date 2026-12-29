// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The recorded answers, hostile decisions, and the borders of the caps (D28).

use std::fs;
use std::path::Path;

use super::*;

pub(crate) fn read(body: &str) -> Answer {
    Answer::read(body.as_bytes(), MinPrefix::default()).expect("an answer")
}

/// The id, the range, the seconds left and the origin of each ban.
fn bans<'answer>(answer: &'answer Answer) -> Vec<(u64, Cidr, u64, &'answer str)> {
    let ban = |ban: &'answer Ban| (ban.id, ban.range, ban.left.as_secs(), &*ban.origin);
    answer.bans.iter().map(ban).collect()
}

fn ignored(answer: &Answer) -> Vec<(&str, &str, u64)> {
    let ignored = answer.ignored.iter();
    ignored
        .map(|((kind, scope), &count)| (&**kind, &**scope, count))
        .collect()
}

/// The answer to a pull whose `new` is `decision` alone.
fn one(decision: &str) -> Answer {
    read(&format!(r#"{{"new": [{decision}], "deleted": []}}"#))
}

const HOUR: u64 = 3600;

/// The bans each step sends, with the time left at the most: a recording is a few seconds late.
const ADDED: [(u64, &str, u64, &str); 10] = [
    (1, "192.0.2.1", 4 * HOUR, "cscli"),
    (5, "192.0.2.0/24", 4 * HOUR, "cscli"),
    (6, "2001:db8::1", 4 * HOUR, "cscli"),
    (7, "2001:db8:1::/48", 4 * HOUR, "cscli"),
    (8, "192.0.2.3", 4 * HOUR, "cscli"),
    (9, "192.0.2.10", HOUR, "cscli"),
    (10, "192.0.2.10", 24 * HOUR, "cscli-import"),
    (11, "192.0.2.20", HOUR, "cscli"),
    (12, "192.0.2.20", 8 * HOUR, "cscli"),
    (13, "192.0.2.30", 5, "cscli"),
];

/// Checks that the bans of `answer` are those of [`ADDED`] with the ids `added`.
fn are_bans_of(answer: &Answer, added: &[u64], path: &str) {
    let bans = bans(answer);
    assert_eq!(bans.len(), added.len(), "{path}");
    for (&id, &(sent, range, left, origin)) in added.iter().zip(&bans) {
        let (_, value, most, of) = ADDED
            .into_iter()
            .find(|&(known, ..)| known == id)
            .expect("an id of the recording");
        assert_eq!(
            (sent, Some(range), origin),
            (id, Cidr::parse(value), of),
            "{path}"
        );
        assert!(
            (most.saturating_sub(20)..=most).contains(&left),
            "{path}: {left}"
        );
    }
}

#[test]
fn every_recorded_answer_is_read() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let captcha: &[_] = &[("captcha", "Ip", 1)];
    let mut versions = 0;
    for version in fs::read_dir(fixtures).expect("the fixtures") {
        let version = version.expect("a fixture").path();
        if !version.is_dir() {
            continue;
        }
        versions += 1;
        for step in fs::read_dir(&version).expect("the steps") {
            let step = step.expect("a step").path();
            let name = step
                .file_name()
                .and_then(|name| name.to_str())
                .expect("a name");
            // The headers, the wire form, the transcripts, and what was sent.
            let Some(name) = name
                .strip_suffix(".json")
                .filter(|name| !name.ends_with(".request"))
            else {
                continue;
            };
            let read = Answer::read(fs::File::open(&step).expect("a body"), MinPrefix::default());
            let path = step.display();
            let (added, ended, skipped): (&[u64], &[u64], &[_]) = match name {
                "01-startup-empty"
                | "01-startup-empty-nodedup"
                | "02-delta-empty"
                | "06-delta-nothing"
                | "11-delta-delete-longest"
                | "14-delta-after-expired"
                | "19-delta-after-startup" => (&[], &[], &[]),
                "03-delta-add" => (&[1], &[], &[]),
                "04-delta-delete" | "05a-delta-delete-again" | "05b-delta-delete-lookback" => {
                    (&[], &[1], &[])
                }
                "07-delta-kinds" => (&[5, 6, 7, 8], &[2], captcha),
                "08-startup-all-scopes" => (
                    &[5, 6, 7, 8],
                    &[2, 3, 4, 1],
                    &[
                        ("ban", "AS", 1),
                        ("ban", "Country", 1),
                        ("captcha", "Ip", 1),
                    ],
                ),
                "09-delta-two-origins" => (&[10], &[], &[]),
                "09-delta-two-origins-nodedup" => (&[5, 6, 7, 8, 9, 10], &[2, 1], captcha),
                "10-delta-short-long" => (&[12], &[], &[]),
                "10-delta-short-long-nodedup" => (&[11, 12], &[], &[]),
                "11-delta-delete-longest-nodedup" => (&[], &[12], &[]),
                "12-delta-expiring-add" => (&[13], &[], &[]),
                "13-delta-expired" => (&[], &[13], &[]),
                "15-startup-decisions" | "17-startup-gzip" => {
                    (&[5, 6, 7, 8, 10, 11], &[2, 1, 13], captcha)
                }
                "18-head" | "26-post-stream" | "30-usage-metrics" => {
                    assert!(matches!(read, Err(Error::Cut)), "{path}: {read:?}");
                    continue;
                }
                "20-decisions-ip" | "21-decisions-none" => {
                    assert!(
                        matches!(read, Err(Error::NotAStream { .. })),
                        "{path}: {read:?}"
                    );
                    continue;
                }
                // 200 and an empty document from v1.7.8 on.
                "25-stream-bad-filter" if read.is_ok() => (&[], &[], &[]),
                "22-decisions-bad-ip"
                | "23-wrong-key"
                | "24-no-key"
                | "25-stream-bad-filter"
                | "31-usage-metrics-empty"
                | "32-usage-metrics-invalid"
                | "33-usage-metrics-two"
                | "34-usage-metrics-not-json"
                | "35-usage-metrics-wrong-key" => {
                    assert!(matches!(read, Err(Error::NoList)), "{path}: {read:?}");
                    continue;
                }
                _ => panic!("{path} is a step this test does not know"),
            };
            let answer = read.unwrap_or_else(|error| panic!("{path}: {error}"));
            are_bans_of(&answer, added, &path.to_string());
            // The two lists come in either order.
            let sorted = |ids: &[u64]| {
                let mut ids = ids.to_vec();
                ids.sort_unstable();
                ids
            };
            assert_eq!(sorted(&answer.ended), sorted(ended), "{path}");
            assert_eq!(ignored(&answer), skipped, "{path}");
        }
    }
    assert_eq!(versions, 6);
}

#[test]
fn an_absent_or_null_list_is_empty() {
    for body in [
        r#"{"new": null, "deleted": null}"#,
        r#"{"new": null}"#,
        r#"{"deleted": []}"#,
        r#" {"later": {"new": [1]}, "deleted": [], "x": [[]]} "#,
    ] {
        let answer = read(body);
        assert!(answer.bans.is_empty() && answer.ended.is_empty(), "{body}");
        assert_eq!(ignored(&answer), [], "{body}");
    }
}

#[test]
fn a_type_and_a_scope_are_read_in_any_case() {
    for (kind, scope, value) in [
        ("ban", "Ip", "192.0.2.1"),
        ("BAN", "ip", "192.0.2.1"),
        ("Ban", "IP", "192.0.2.1/32"),
        ("ban", "range", "192.0.2.1/32"),
        // As the LAPI reads a value, whatever its scope.
        ("ban", "RANGE", "192.0.2.1"),
        ("ban", "Ip", "::ffff:192.0.2.1"),
        ("ban", "Range", "::ffff:192.0.2.1/128"),
    ] {
        let answer = one(&format!(
            r#"{{"id": 1, "type": "{kind}", "scope": "{scope}", "value": "{value}", "duration": "1h"}}"#
        ));
        let range = Cidr::parse("192.0.2.1").expect("an address");
        assert_eq!(
            bans(&answer),
            [(1, range, HOUR, "")],
            "{kind} {scope} {value}"
        );
        assert_eq!(ignored(&answer), []);
    }
}

#[test]
fn a_decision_that_is_no_ban_to_hold_is_skipped_counted_and_ends_its_id() {
    for (decision, kind, scope) in [
        (
            r#""type":"captcha","scope":"Ip","value":"192.0.2.1","duration":"1h""#,
            "captcha",
            "Ip",
        ),
        (
            r#""type":"ban","scope":"country","value":"FR","duration":"1h""#,
            "ban",
            "country",
        ),
        (
            r#""type":"ban","scope":"AS","value":"192.0.2.1","duration":"1h""#,
            "ban",
            "AS",
        ),
        (
            r#""type":"ban","scope":"IP","value":"FR","duration":"1h""#,
            "ban",
            "Ip",
        ),
        (
            r#""type":"ban","scope":"Ip","value":"192.0.2.1/33","duration":"1h""#,
            "ban",
            "Ip",
        ),
        (
            r#""type":"ban","scope":"Ip","value":" 192.0.2.1","duration":"1h""#,
            "ban",
            "Ip",
        ),
        (
            r#""type":"ban","scope":"Ip","value":7,"duration":"1h""#,
            "ban",
            "Ip",
        ),
        (
            r#""type":"ban","scope":"Ip","value":null,"duration":"1h""#,
            "ban",
            "Ip",
        ),
        (r#""type":"ban","scope":"Ip","duration":"1h""#, "ban", "Ip"),
        (
            r#""type":"ban","scope":"Ip","value":"192.0.2.1","duration":"1d""#,
            "ban",
            "Ip",
        ),
        (
            r#""type":"ban","scope":"Ip","value":"192.0.2.1","duration":3600"#,
            "ban",
            "Ip",
        ),
        (
            r#""type":"ban","scope":"Ip","value":"192.0.2.1""#,
            "ban",
            "Ip",
        ),
        (
            r#""scope":"Ip","value":"192.0.2.1","duration":"1h""#,
            "",
            "Ip",
        ),
        (
            r#""type":true,"scope":{"a":[1]},"value":"192.0.2.1","duration":"1h""#,
            "",
            "",
        ),
        (
            r#""type":["ban"],"scope":-1.5,"value":"192.0.2.1","duration":"1h""#,
            "",
            "",
        ),
    ] {
        let answer = one(&format!(r#"{{"id": 7, {decision}}}"#));
        assert_eq!(bans(&answer), [], "{decision}");
        assert_eq!(answer.ended, [7], "{decision}");
        assert_eq!(ignored(&answer), [(kind, scope, 1)], "{decision}");
    }
}

#[test]
fn a_decision_without_an_id_is_skipped_and_counted() {
    for id in [
        "",
        r#""id":null,"#,
        r#""id":"1","#,
        r#""id":-1,"#,
        r#""id":1.5,"#,
    ] {
        let decision =
            format!(r#"{{{id}"type":"ban","scope":"Ip","value":"192.0.2.1","duration":"1h"}}"#);
        for list in ["new", "deleted"] {
            let answer = read(&format!(r#"{{"{list}": [{decision}]}}"#));
            assert!(
                answer.bans.is_empty() && answer.ended.is_empty(),
                "{list} {id}"
            );
            assert_eq!(ignored(&answer), [("ban", "Ip", 1)], "{list} {id}");
        }
    }
}

#[test]
fn an_item_that_is_no_object_is_skipped_and_counted() {
    let answer = read(r#"{"new": [null, 1, -1, 1.5, true, "ban", [[1], {}], {}], "deleted": [0]}"#);
    assert!(answer.bans.is_empty() && answer.ended.is_empty());
    assert_eq!(ignored(&answer), [("", "", 9)]);
}

#[test]
fn a_deletion_needs_its_id_alone() {
    let answer = read(r#"{"deleted": [{"id": 3}, {"id": 4, "type": "captcha", "value": 0}]}"#);
    assert_eq!(answer.ended, [3, 4]);
    assert_eq!(ignored(&answer), []);
}

#[test]
fn a_ban_that_is_over_is_not_held_and_not_counted_as_skipped() {
    for duration in ["0s", "-1s", "-9223372036854775808ns"] {
        let answer = one(&format!(
            r#"{{"id":7,"type":"ban","scope":"Ip","value":"192.0.2.1","duration":"{duration}"}}"#
        ));
        assert_eq!(bans(&answer), [], "{duration}");
        assert_eq!(
            (&*answer.ended, ignored(&answer)),
            (&[7][..], vec![]),
            "{duration}"
        );
    }
}

#[test]
fn a_range_broader_than_the_list_takes_is_skipped_and_counted() {
    for (range, taken) in [
        ("10.0.0.0/8", true),
        ("10.0.0.0/7", false),
        ("2001:db8::/29", true),
        ("2001:db8::/28", false),
        ("::/0", false),
        // A range of IPv4, so under its cap.
        ("::ffff:10.0.0.0/104", true),
        ("::ffff:10.0.0.0/103", false),
    ] {
        let answer = one(&format!(
            r#"{{"id":7,"type":"ban","scope":"Range","value":"{range}","duration":"1h"}}"#
        ));
        assert_eq!(answer.bans.len(), usize::from(taken), "{range}");
        assert_eq!(ignored(&answer).len(), usize::from(!taken), "{range}");
    }
}

#[test]
fn a_text_that_is_kept_is_cut_at_a_character() {
    let at_the_cap = "a".repeat(64);
    let over = format!("{}é", "a".repeat(63));
    for (sent, kept) in [
        (&at_the_cap, 64),
        (&format!("{at_the_cap}b"), 64),
        (&over, 63),
    ] {
        let answer = read(&format!(
            r#"{{"new": [
                {{"id":1,"type":"ban","scope":"Ip","value":"192.0.2.1","duration":"1h","origin":"{sent}"}},
                {{"id":2,"type":"{sent}","scope":"{sent}"}}
            ]}}"#
        ));
        assert_eq!(answer.bans[0].origin.len(), kept);
        let kept = &sent[..kept];
        assert_eq!(ignored(&answer), [(kept, kept, 1)]);
    }
}

/// Neither may cost the other decisions of the pull.
#[test]
fn a_field_of_no_use_may_hold_bad_utf_8_and_a_kept_one_deep_nesting() {
    let ban = br#"{"new": [{"id":1,"type":"ban","scope":"Ip","value":"192.0.2.1","duration":"1h","#;
    let nested = format!(r#""origin":{}{}"#, "[".repeat(200), "]".repeat(200));
    for field in [b"\"scenario\":\"\xff\"".as_slice(), nested.as_bytes()] {
        let body = [ban.as_slice(), field, b"}]}"].concat();
        let answer = Answer::read(body.as_slice(), MinPrefix::default()).expect("an answer");
        assert_eq!(answer.bans.len(), 1);
    }
}

#[test]
fn an_origin_is_held_once() {
    let ban = |id: u64| {
        format!(
            r#"{{"id":{id},"type":"ban","scope":"Ip","value":"192.0.2.1","duration":"1h","origin":"CAPI"}}"#
        )
    };
    let answer = read(&format!(r#"{{"new": [{}, {}]}}"#, ban(1), ban(2)));
    assert!(Arc::ptr_eq(&answer.bans[0].origin, &answer.bans[1].origin));
}

#[test]
fn what_is_no_stream_is_an_error() {
    let read = |body: &str| Answer::read(body.as_bytes(), MinPrefix::default());
    for body in [
        "[]",
        "null",
        "1",
        "<html>",
        r#"{"new": {}}"#,
        r#"{"new": [1,]}"#,
        r#"{"new": "x"}"#,
        r#"{"new": [], "new": 1}"#,
        r#"{"new": []} x"#,
        r#"{"new": []}{"new": []}"#,
        "{\"new\": [{\"type\": \"\u{1}\"}]}",
    ] {
        assert!(
            matches!(read(body), Err(Error::NotAStream { .. })),
            "{body}"
        );
    }
    for body in ["{}", r#"{"message": "access forbidden"}"#] {
        assert!(matches!(read(body), Err(Error::NoList)), "{body}");
    }
    let error = read("{\"new\":\n 1}").expect_err("no list");
    assert_eq!(
        error.to_string(),
        "the answer is not a decision stream: line 2, column 3"
    );
}

#[test]
fn a_body_cut_anywhere_gives_no_answer() {
    let body = r#"{"new": [{"id":1,"type":"ban","scope":"Ip","value":"192.0.2.1","duration":"1h","origin":"CAPI","x":[1,{"y":null}]}], "deleted": [{"id":2}]}"#;
    read(body);
    for end in 0..body.len() {
        let read = Answer::read(&body.as_bytes()[..end], MinPrefix::default());
        assert!(matches!(read, Err(Error::Cut)), "{end}: {read:?}");
    }
}

#[test]
fn a_body_that_fails_is_the_error_of_its_reader() {
    struct Reset;
    impl Read for Reset {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::ConnectionReset))
        }
    }
    let body = br#"{"new": [{"id": 1"#.chain(Reset);
    match Answer::read(body, MinPrefix::default()) {
        Err(Error::Read(error)) => assert_eq!(error.kind(), io::ErrorKind::ConnectionReset),
        read => panic!("{read:?}"),
    }
}

#[test]
fn an_answer_has_at_most_so_many_decisions() {
    let read = |body: &str| Answer::read_within(body.as_bytes(), MinPrefix::default(), 3);
    assert!(read(r#"{"new": [{"id":1}, 0], "deleted": [{"id":3}]}"#).is_ok());
    for body in [
        r#"{"new": [{"id":1}, 0], "deleted": [{"id":3}, {"id":4}]}"#,
        r#"{"new": [{"id":1}, {"id":2}, {"id":3}, {"id":4}]}"#,
    ] {
        assert!(matches!(read(body), Err(Error::TooMany(3))), "{body}");
    }

    let zeros = "0,".repeat(MAX_DECISIONS);
    assert!(
        Answer::read(
            format!(r#"{{"new": [{zeros}0]}}"#).as_bytes(),
            MinPrefix::default()
        )
        .is_err()
    );
    let zeros = zeros.trim_end_matches(',');
    assert_eq!(
        ignored(&self::read(&format!(r#"{{"new": [{zeros}]}}"#))),
        [("", "", 2_000_000)]
    );
}

/// The errors drop these texts, as serde's message may quote the body: no answer can show them, so they are read here.
#[test]
fn the_visitors_say_what_they_expect() {
    let mut reading = Reading {
        answer: Answer::default(),
        origins: HashSet::new(),
        min_prefix: MinPrefix::default(),
        left: 0,
        too_many: false,
        has_list: false,
    };
    let expected: &dyn de::Expected = &&mut reading;
    assert_eq!(expected.to_string(), "the lists `new` and `deleted`");
    let list = List {
        reading: &mut reading,
        take: Reading::take_new,
    };
    let expected: &dyn de::Expected = &list;
    assert_eq!(expected.to_string(), "a list of decisions or null");
    let expected: &dyn de::Expected = &Any(IdReader);
    assert_eq!(expected.to_string(), "any value");
}
