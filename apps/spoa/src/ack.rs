// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The ACK of a NOTIFY: the verdict, a failure or a bad message as `set-var` actions of scope `txn`, with the names
//! and types coraza-spoa sets, so HAProxy's configs read `txn.coraza.<name>` (D15, D101).
//!
//! Ported from coraza-spoa v0.9.1+15 (`381ab07`): the variables of an interruption (`internal/agent.go:132-135`) and
//! `exportWAFMetrics` (`internal/application.go:672-730`). NOTICE credits it (D24).
//!
//! An ACK over the negotiated `max-frame-size` is dropped when `spop` encodes it, and HAProxy sees a timeout (D98).
//! [`ack`] bounds what it builds so that it always fits.

// Frame sizes are sums of lengths: each saturates, and nothing indexes (D10).
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

use std::fmt::Write as _;

use foulwaf_runtime::{Code, Failure, Location, Summary};
use spop::frames::Ack;
use spop::{MAX_FRAME_SIZE_LIMIT, MIN_FRAME_SIZE, TypedDataRef, VarScope, varint_len};

/// The value of the `error` variable (D101). Any non-zero value is an error to HAProxy; the code says which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    /// [`Failure::QueueFull`].
    QueueFull,
    /// [`Failure::Expired`].
    Expired,
    /// [`Failure::Panicked`].
    Panicked,
    /// [`Failure::UnknownApplication`].
    UnknownApplication,
    /// [`Failure::Timeout`].
    Timeout,
    /// [`Failure::Engine`].
    Engine,
    /// [`Failure::Stopped`].
    Stopped,
    /// A [`BadMessage`](crate::notify::BadMessage): the NOTIFY is not one the agent reads.
    BadMessage,
}

impl ErrorCode {
    /// The number HAProxy reads in `txn.coraza.error`.
    #[must_use]
    pub fn value(self) -> i64 {
        match self {
            Self::QueueFull => 2001,
            Self::Expired => 2002,
            Self::Panicked => 2003,
            Self::UnknownApplication => 2004,
            Self::Timeout => 2005,
            Self::Engine => 2006,
            Self::Stopped => 2007,
            Self::BadMessage => 2008,
        }
    }
}

impl From<&Failure> for ErrorCode {
    fn from(failure: &Failure) -> Self {
        match failure {
            Failure::QueueFull => Self::QueueFull,
            Failure::Expired => Self::Expired,
            Failure::Panicked => Self::Panicked,
            Failure::UnknownApplication(_) => Self::UnknownApplication,
            Failure::Timeout => Self::Timeout,
            Failure::Engine(_) => Self::Engine,
            Failure::Stopped => Self::Stopped,
        }
    }
}

/// The negotiated `max-frame-size`, at least [`MIN_FRAME_SIZE`], the smallest the protocol permits a peer to announce
/// (`spop 0.14.0:src/lib.rs:75-79`, `SPOE.txt`'s 256 bytes). A smaller one cannot hold the variables an ACK always
/// carries, and `spop` refuses to encode a frame over it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FrameSize(u32);

/// A `max-frame-size` under [`MIN_FRAME_SIZE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("max-frame-size {0} is under the {min} bytes the protocol permits", min = MIN_FRAME_SIZE)]
pub struct FrameSizeTooSmall(pub u32);

impl FrameSize {
    /// [`MAX_FRAME_SIZE_LIMIT`], 1 MiB: the largest the agent offers in its AGENT-HELLO.
    pub const MAX: Self = Self(MAX_FRAME_SIZE_LIMIT);

    /// The size a frame may have before the handshake: 1024 bytes (D223). HAProxy's HAPROXY-HELLO is about 130 bytes
    /// (`v3.2.0:src/mux_spop.c:1390-1455`), so this is eight times what a real peer sends, and a peer that announces
    /// more is refused at the frame's length, before its body.
    pub const HELLO: Self = Self(1024);

    /// The size in bytes.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl TryFrom<u32> for FrameSize {
    type Error = FrameSizeTooSmall;

    fn try_from(size: u32) -> Result<Self, Self::Error> {
        if size < MIN_FRAME_SIZE {
            Err(FrameSizeTooSmall(size))
        } else {
            Ok(Self(size))
        }
    }
}

/// Which NOTIFY an ACK answers, and how large it may be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    /// STREAM-ID of the NOTIFY, repeated in the ACK.
    pub stream: u64,
    /// FRAME-ID of the NOTIFY, repeated in the ACK.
    pub frame: u64,
    /// The negotiated `max-frame-size`, which the handshake builds.
    pub max_frame_size: FrameSize,
}

/// What an ACK says.
#[derive(Clone, Copy, Debug)]
pub enum Answer<'reply> {
    /// The runtime's verdict for the request `id`.
    Verdict {
        /// The request's id, as the agent gave it to the runtime (D100).
        id: &'reply str,
        /// The runtime's summary.
        summary: &'reply Summary,
        /// Where the runtime says the client is.
        location: &'reply Location,
    },
    /// The runtime had no verdict for the request `id`.
    Failed {
        /// The request's id.
        id: &'reply str,
        /// Why.
        failure: &'reply Failure,
        /// Where the runtime says the client is.
        location: &'reply Location,
    },
    /// The NOTIFY was not read into a request. `id` is the one the agent has for it: HAProxy's, or the default
    /// (`notify::id`, D100).
    Bad {
        /// The NOTIFY's id.
        id: &'reply str,
    },
    /// The NOTIFY holds no `coraza-req`: an ACK with no action, as coraza-spoa answers a message it does not know
    /// (D100).
    Ignored,
}

/// A value of the two types coraza-spoa sets: INT64 and STRING.
enum Value {
    Int(i64),
    /// A STRING known at compile time: `spop` does not copy it.
    Static(&'static str),
    /// A STRING owned by the ACK: `spop` copies a `&str` and moves a `String`, so it is not copied twice.
    Text(String),
}

/// One `set-var` of scope `txn`.
struct Var {
    name: &'static str,
    value: Value,
}

fn len64(length: usize) -> u64 {
    u64::try_from(length).unwrap_or(u64::MAX)
}

/// The bytes of a `set-var` action: `<SET-VAR:1><NB-ARGS:1><VAR-SCOPE:1><VAR-NAME><VAR-VALUE>`, a name and a STRING
/// being a varint length and the bytes, a value a type byte and its data (`SPOE.txt:1066-1080`).
fn set_var_len(name: &str, value: usize) -> usize {
    3_usize
        .saturating_add(varint_len(len64(name.len())))
        .saturating_add(name.len())
        .saturating_add(value)
}

/// The bytes of a STRING value of `length` bytes.
fn text_len(length: usize) -> usize {
    1_usize
        .saturating_add(varint_len(len64(length)))
        .saturating_add(length)
}

impl Var {
    fn int(name: &'static str, value: impl Into<i64>) -> Self {
        Self {
            name,
            value: Value::Int(value.into()),
        }
    }

    fn fixed(name: &'static str, value: &'static str) -> Self {
        Self {
            name,
            value: Value::Static(value),
        }
    }

    fn text(name: &'static str, value: String) -> Self {
        Self {
            name,
            value: Value::Text(value),
        }
    }

    /// The bytes this variable takes in the frame.
    fn len(&self) -> usize {
        let value = match &self.value {
            // An INT64 is its type byte and the varint of its 64-bit two's complement.
            Value::Int(value) => 1_usize.saturating_add(varint_len(value.cast_unsigned())),
            Value::Static(text) => text_len(text.len()),
            Value::Text(text) => text_len(text.len()),
        };
        set_var_len(self.name, value)
    }

    /// Adds the variable to `ack`, without a copy of what is static.
    fn put(self, ack: Ack) -> Ack {
        let scope = VarScope::Transaction;
        match self.value {
            Value::Int(value) => ack.set_var_static(scope, self.name, TypedDataRef::Int64(value)),
            Value::Static(text) => ack.set_var_static(scope, self.name, TypedDataRef::String(text)),
            Value::Text(text) => ack.set_var(scope, self.name, text),
        }
    }
}

fn total(vars: &[Var]) -> usize {
    vars.iter()
        .fold(0_usize, |sum, var| sum.saturating_add(var.len()))
}

/// The variables of `location`, in the order they take the room that is left (D249): the country, which the rules of a
/// proxy read most, first, and the organisation, the one that can be long, last.
fn located(location: &Location) -> impl Iterator<Item = Var> {
    let Location {
        country,
        asn,
        organisation,
    } = location;
    let code =
        |name, code: Option<Code>| code.map(|code| Var::text(name, code.as_str().to_owned()));
    [
        code("geo_country", country.country),
        code("geo_continent", country.continent),
        code("geo_registered_country", country.registered_country),
        asn.map(|asn| Var::int("geo_asn", asn)),
        organisation
            .as_deref()
            .map(|organisation| Var::text("geo_as_org", organisation.to_owned())),
    ]
    .into_iter()
    .flatten()
}

/// The ACK for `answer`, whose frame fits `target.max_frame_size` (D101, D249).
///
/// The variables, as coraza-spoa types them, all of scope `txn`:
/// - a verdict: `id` (STRING), `rules_hit` and `anomaly_score` (INT64), `rule_ids` (STRING); and for a denial
///   `status` (INT64), `action` (STRING, `deny`), `data` (STRING, empty) and `ruleid` (INT64);
/// - a failure: `id` and `error` (INT64, an [`ErrorCode`]);
/// - a verdict or a failure, beside coraza-spoa's, what is known of the client's location: `geo_country`,
///   `geo_continent`, `geo_registered_country` and `geo_as_org` (STRING), and `geo_asn` (INT64);
/// - a bad message: `id` and `error`;
/// - an ignored NOTIFY: none.
///
/// What cannot always fit is bounded, in this order of priority, so that the ACK carries at least the variables HAProxy
/// acts on:
/// 1. `rules_hit`, `anomaly_score`, the denial's variables and `error` always stay: at most about 110 bytes, which a
///    frame of 256 bytes holds with its header;
/// 2. `id` stays when it fits what is left, else it is left out: the config's id (`unique-id`) can be as long as the
///    frame;
/// 3. `rule_ids` holds the longest prefix, in the order the runtime gives, of whole ids that fits what is left;
///    it is left out only when not even the empty one fits. `rules_hit` counts every rule whatever `rule_ids`
///    holds, so HAProxy can tell that the list is cut;
/// 4. each variable of the location, in the order of [`located`], stays whole when it fits what is left, else it is
///    left out.
///
/// The order of the variables in the frame is not contractual: HAProxy sets each on its own.
#[must_use]
pub fn ack(target: Target, answer: Answer<'_>) -> Ack {
    let (id, vars, rule_ids, location) = match answer {
        Answer::Ignored => return Ack::new(target.stream, target.frame),
        Answer::Verdict {
            id,
            summary,
            location,
        } => {
            let mut vars = vec![
                Var::int(
                    "rules_hit",
                    i64::try_from(summary.rule_ids.len()).unwrap_or(i64::MAX),
                ),
                Var::int("anomaly_score", summary.anomaly_score),
            ];
            if let Some(denial) = summary.denial {
                vars.extend([
                    Var::int("status", denial.status),
                    Var::fixed("action", "deny"),
                    Var::fixed("data", ""),
                    Var::int("ruleid", denial.rule_id),
                ]);
            }
            (
                Some(id),
                vars,
                Some(summary.rule_ids.as_slice()),
                Some(location),
            )
        }
        Answer::Failed {
            id,
            failure,
            location,
        } => (
            Some(id),
            vec![Var::int("error", ErrorCode::from(failure).value())],
            None,
            Some(location),
        ),
        Answer::Bad { id } => (
            Some(id),
            vec![Var::int("error", ErrorCode::BadMessage.value())],
            None,
            None,
        ),
    };

    // The frame's body: type, flags, the two varints, then the actions (`spop` counts the same).
    let header = 5_usize
        .saturating_add(varint_len(target.stream))
        .saturating_add(varint_len(target.frame));
    let mut room = usize::try_from(target.max_frame_size.get())
        .unwrap_or(usize::MAX)
        .saturating_sub(header)
        .saturating_sub(total(&vars));

    let id = id
        .map(|id| Var::text("id", id.to_owned()))
        .filter(|var| var.len() <= room);
    if let Some(id) = &id {
        room = room.saturating_sub(id.len());
    }
    let joined = rule_ids.and_then(|ids| fit_rule_ids(ids, room));
    let rule_ids = joined.map(|joined| Var::text("rule_ids", joined));
    if let Some(rule_ids) = &rule_ids {
        room = room.saturating_sub(rule_ids.len());
    }
    let location = location.into_iter().flat_map(located).filter(|var| {
        let left = room.checked_sub(var.len());
        room = left.unwrap_or(room);
        left.is_some()
    });

    let mut ack = Ack::new(target.stream, target.frame);
    for var in id.into_iter().chain(vars).chain(rule_ids).chain(location) {
        ack = var.put(ack);
    }
    ack
}

/// `rule_ids` as coraza-spoa writes it, the decimal ids joined by `,` (`application.go:723`), cut to the longest
/// prefix of whole ids whose variable takes at most `room` bytes; `None` when not even the empty one does.
fn fit_rule_ids(ids: &[u32], room: usize) -> Option<String> {
    let fits = |joined: &str| set_var_len("rule_ids", text_len(joined.len())) <= room;
    let mut joined = String::new();
    if !fits(&joined) {
        return None;
    }
    for (index, id) in ids.iter().enumerate() {
        let kept = joined.len();
        let separator = if index > 0 { "," } else { "" };
        // Writing to a `String` does not fail; were it to, the list stops here.
        if write!(joined, "{separator}{id}").is_err() || !fits(&joined) {
            joined.truncate(kept);
            break;
        }
    }
    Some(joined)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use bytes::BytesMut;
    use foulwaf_runtime::{Country, Denial};
    use spop::SpopCodec;
    use tokio_util::codec::Encoder;

    use super::*;
    use crate::spec::{self, Value as Read};

    const STREAM: u64 = 7;
    const FRAME: u64 = 9;

    fn frame_size(size: u32) -> FrameSize {
        FrameSize::try_from(size).expect("a size of at least 256")
    }

    fn target(max_frame_size: u32) -> Target {
        Target {
            stream: STREAM,
            frame: FRAME,
            max_frame_size: frame_size(max_frame_size),
        }
    }

    /// Encodes as the agent's connection does, with the negotiated limit: it fails when the frame is over it.
    fn encode(ack: Ack, max_frame_size: u32) -> Vec<u8> {
        let mut buf = BytesMut::new();
        SpopCodec::new(max_frame_size)
            .encode(Box::new(ack), &mut buf)
            .expect("the ACK fits the negotiated size");
        buf.to_vec()
    }

    /// The ACK as HAProxy reads it: its variables by name, all of scope `txn`, each once.
    fn read(bytes: &[u8]) -> BTreeMap<String, Read> {
        let ack = spec::ack(bytes);
        assert_eq!((ack.stream_id, ack.frame_id), (STREAM, FRAME));
        let count = ack.vars.len();
        let vars: BTreeMap<_, _> = ack
            .vars
            .into_iter()
            .map(|var| {
                assert_eq!(var.scope, 2, "{}: scope txn", var.name);
                (var.name, var.value)
            })
            .collect();
        assert_eq!(vars.len(), count, "a variable set twice");
        vars
    }

    fn vars(answer: Answer<'_>) -> BTreeMap<String, Read> {
        read(&encode(ack(target(16380), answer), 16380))
    }

    fn int(value: i64) -> Read {
        Read::Int(value)
    }

    fn text(value: &str) -> Read {
        Read::Text(value.to_owned())
    }

    fn expected<const N: usize>(vars: [(&str, Read); N]) -> BTreeMap<String, Read> {
        vars.into_iter()
            .map(|(name, value)| (name.to_owned(), value))
            .collect()
    }

    fn denial(status: u16, rule_id: u32) -> Denial {
        Denial { status, rule_id }
    }

    #[test]
    fn ack_of_a_pass_sets_the_id_the_count_the_score_and_no_rule_ids() {
        let summary = Summary::default();
        assert_eq!(
            vars(Answer::Verdict {
                id: "r1",
                summary: &summary,
                location: &Location::default(),
            }),
            expected([
                ("id", text("r1")),
                ("rules_hit", int(0)),
                ("anomaly_score", int(0)),
                ("rule_ids", text("")),
            ])
        );
    }

    #[test]
    fn ack_of_a_pass_with_matches_exports_the_rule_ids_comma_separated() {
        let summary = Summary {
            denial: None,
            rule_ids: vec![942_100, 941_100, 949_110],
            anomaly_score: 10,
        };
        assert_eq!(
            vars(Answer::Verdict {
                id: "r2",
                summary: &summary,
                location: &Location::default(),
            }),
            expected([
                ("id", text("r2")),
                ("rules_hit", int(3)),
                ("anomaly_score", int(10)),
                ("rule_ids", text("942100,941100,949110")),
            ]),
            "in the order the runtime gives, which is the order the rules matched; no `status`, no `action`"
        );
    }

    #[test]
    fn ack_of_a_denial_adds_status_action_data_and_ruleid() {
        let summary = Summary {
            denial: Some(denial(403, 949_110)),
            rule_ids: vec![942_100, 949_110],
            anomaly_score: 8,
        };
        assert_eq!(
            vars(Answer::Verdict {
                id: "r3",
                summary: &summary,
                location: &Location::default(),
            }),
            expected([
                ("id", text("r3")),
                ("rules_hit", int(2)),
                ("anomaly_score", int(8)),
                ("rule_ids", text("942100,949110")),
                ("status", int(403)),
                ("action", text("deny")),
                ("data", text("")),
                ("ruleid", int(949_110)),
            ])
        );
    }

    #[test]
    fn ack_of_a_denial_without_a_rule_sets_ruleid_0() {
        let summary = Summary {
            denial: Some(denial(413, 0)),
            ..Summary::default()
        };
        let vars = vars(Answer::Verdict {
            id: "r4",
            summary: &summary,
            location: &Location::default(),
        });
        assert_eq!(vars.get("status"), Some(&int(413)));
        assert_eq!(vars.get("ruleid"), Some(&int(0)));
        assert_eq!(vars.get("rule_ids"), Some(&text("")));
    }

    #[test]
    fn ack_writes_the_largest_values_each_variable_takes() {
        let summary = Summary {
            denial: Some(denial(u16::MAX, u32::MAX)),
            rule_ids: vec![u32::MAX],
            anomaly_score: u32::MAX,
        };
        let vars = vars(Answer::Verdict {
            id: "r5",
            summary: &summary,
            location: &Location::default(),
        });
        assert_eq!(vars.get("status"), Some(&int(65535)));
        assert_eq!(vars.get("ruleid"), Some(&int(4_294_967_295)));
        assert_eq!(vars.get("anomaly_score"), Some(&int(4_294_967_295)));
        assert_eq!(vars.get("rule_ids"), Some(&text("4294967295")));
    }

    #[test]
    fn ack_of_each_failure_sets_the_id_and_its_error_code() {
        let engine = Failure::Engine(foulwaf_engine::Error::Inconsistent("a test"));
        let unknown = Failure::UnknownApplication("shop".into());
        let cases = [
            (Failure::QueueFull, 2001),
            (Failure::Expired, 2002),
            (Failure::Panicked, 2003),
            (unknown, 2004),
            (Failure::Timeout, 2005),
            (engine, 2006),
            (Failure::Stopped, 2007),
        ];
        for (failure, code) in cases {
            assert_eq!(
                vars(Answer::Failed {
                    id: "f1",
                    failure: &failure,
                    location: &Location::default(),
                }),
                expected([("id", text("f1")), ("error", int(code))]),
                "{failure}"
            );
        }
    }

    #[test]
    fn ack_of_a_bad_message_sets_the_id_the_agent_has_and_error_2008() {
        assert_eq!(
            vars(Answer::Bad { id: "3-7-9" }),
            expected([("id", text("3-7-9")), ("error", int(2008))])
        );
    }

    #[test]
    fn ack_of_an_ignored_notify_sets_nothing() {
        assert_eq!(vars(Answer::Ignored), expected([]));
    }

    #[test]
    fn frame_size_refuses_what_is_under_the_minimum_of_spop() {
        for size in [0, 1, 255] {
            assert_eq!(FrameSize::try_from(size), Err(FrameSizeTooSmall(size)));
        }
        for size in [256, 257, 16380] {
            assert_eq!(FrameSize::try_from(size).map(FrameSize::get), Ok(size));
        }
    }

    #[test]
    fn ack_repeats_the_stream_and_frame_ids_of_the_notify() {
        for (stream, frame) in [(0, 0), (239, 240), (u64::MAX, u64::MAX)] {
            let target = Target {
                stream,
                frame,
                max_frame_size: frame_size(256),
            };
            let summary = Summary::default();
            let bytes = encode(
                ack(
                    target,
                    Answer::Verdict {
                        id: "x",
                        summary: &summary,
                        location: &Location::default(),
                    },
                ),
                256,
            );
            let read = spec::ack(&bytes);
            assert_eq!((read.stream_id, read.frame_id), (stream, frame));
        }
    }

    /// The fixed variables, the worst case of each: they leave room for a header and some id at the 256 bytes
    /// HAProxy never goes below.
    #[test]
    fn ack_fixed_variables_fit_the_smallest_frame_with_every_value_at_its_largest() {
        let summary = Summary {
            denial: Some(denial(u16::MAX, u32::MAX)),
            rule_ids: Vec::new(),
            anomaly_score: u32::MAX,
        };
        let bytes = encode(
            ack(
                Target {
                    stream: u64::MAX,
                    frame: u64::MAX,
                    max_frame_size: frame_size(256),
                },
                Answer::Verdict {
                    id: "",
                    summary: &summary,
                    location: &Location::default(),
                },
            ),
            256,
        );
        let payload = bytes.len() - 4;
        assert!(
            payload <= 256 - 100,
            "{payload} bytes leave at least 100 for an id and rule ids"
        );
    }

    /// The prefix of whole ids that fits is the longest: it grows exactly when the frame has room for the next id.
    #[test]
    fn ack_rule_ids_are_the_longest_prefix_of_whole_ids_that_fits() {
        let ids: Vec<u32> = (0..300).map(|n| 910_000 + n * 131).collect();
        let summary = Summary {
            denial: Some(denial(403, 949_110)),
            rule_ids: ids.clone(),
            anomaly_score: 5,
        };
        let mut previous = 0;
        let mut grew = 0;
        for max in 256..=700_u32 {
            let bytes = encode(
                ack(
                    target(max),
                    Answer::Verdict {
                        id: "request-1",
                        summary: &summary,
                        location: &Location::default(),
                    },
                ),
                max,
            );
            let vars = read(&bytes);
            assert_eq!(
                vars.get("rules_hit"),
                Some(&int(300)),
                "counts every rule, max {max}"
            );
            let Some(Read::Text(joined)) = vars.get("rule_ids") else {
                panic!("rule_ids is always set when it fits, max {max}");
            };
            let kept = if joined.is_empty() {
                0
            } else {
                joined.split(',').count()
            };
            let expected: Vec<String> = ids.iter().take(kept).map(u32::to_string).collect();
            assert_eq!(
                joined
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>(),
                expected,
                "a prefix of whole ids, max {max}"
            );
            assert!(
                kept >= previous,
                "a larger frame never keeps fewer ids, max {max}"
            );
            if max > 256 && kept > previous {
                grew += 1;
                assert_eq!(
                    bytes.len() - 4,
                    usize::try_from(max).expect("fits"),
                    "ids are added only when the frame is full to the byte: max {max} kept {kept}"
                );
            }
            previous = kept;
        }
        assert!(grew > 10, "the range crosses many sizes");
    }

    #[test]
    fn ack_leaves_out_an_id_that_does_not_fit_and_keeps_the_rest() {
        let summary = Summary {
            denial: Some(denial(403, 949_110)),
            rule_ids: vec![942_100],
            anomaly_score: 5,
        };
        let long = "a".repeat(400);
        let vars = vars_at(
            256,
            Answer::Verdict {
                id: &long,
                summary: &summary,
                location: &Location::default(),
            },
        );
        assert_eq!(vars.get("id"), None);
        assert_eq!(vars.get("rule_ids"), Some(&text("942100")));
        assert_eq!(vars.get("status"), Some(&int(403)));
    }

    fn vars_at(max: u32, answer: Answer<'_>) -> BTreeMap<String, Read> {
        read(&encode(ack(target(max), answer), max))
    }

    /// Whatever the id's length, the frame fits; the id has priority over `rule_ids`, and both can go.
    #[test]
    fn ack_fits_the_smallest_frame_whatever_the_length_of_the_id() {
        let summary = Summary {
            denial: Some(denial(403, 949_110)),
            rule_ids: vec![942_100, 942_110],
            anomaly_score: 5,
        };
        let mut without_rule_ids = 0;
        for length in 0..=300 {
            let id = "a".repeat(length);
            let vars = vars_at(
                256,
                Answer::Verdict {
                    id: &id,
                    summary: &summary,
                    location: &Location::default(),
                },
            );
            assert_eq!(vars.get("action"), Some(&text("deny")), "length {length}");
            if let Some(kept) = vars.get("id") {
                assert_eq!(kept, &text(&id), "an id is whole or left out");
                if !vars.contains_key("rule_ids") {
                    without_rule_ids += 1;
                }
            }
        }
        assert!(
            without_rule_ids > 0,
            "an id can take the room of rule_ids, and the frame still fits"
        );
    }

    #[test]
    fn ack_of_a_failure_with_a_long_id_leaves_the_id_out() {
        let long = "a".repeat(1000);
        let vars = vars_at(
            256,
            Answer::Failed {
                id: &long,
                failure: &Failure::Timeout,
                location: &Location::default(),
            },
        );
        assert_eq!(vars, expected([("error", int(2005))]), "too long, so no id");
    }

    fn code(letters: &str) -> Code {
        Code::new(letters.as_bytes()).expect("two letters")
    }

    /// A location whose fields all differ, with `organisation`.
    fn everywhere(organisation: &str) -> Location {
        Location {
            country: Country {
                continent: Some(code("EU")),
                country: Some(code("GB")),
                registered_country: Some(code("US")),
            },
            asn: Some(20_712),
            organisation: Some(organisation.into()),
        }
    }

    /// The bytes that `spop` writes for one variable, without a use of the lengths of [`ack`].
    fn written(name: &'static str, value: &Read) -> usize {
        let length = |ack| encode(ack, 16380).len();
        let empty = Ack::new(STREAM, FRAME);
        let one = match value {
            Read::Int(value) => empty.clone().set_var(VarScope::Transaction, name, *value),
            Read::Text(value) => {
                let value = value.as_str();
                empty.clone().set_var(VarScope::Transaction, name, value)
            }
        };
        length(one) - length(empty)
    }

    /// At every size of frame up to one that holds everything: the variables of D101 are those of a client that is
    /// nowhere, and each of the location's, in its order, is there whole exactly when what is left holds it.
    #[test]
    fn ack_gives_a_location_the_room_that_is_left_and_no_more() {
        let summary = |rules: u32| Summary {
            denial: Some(denial(403, 949_110)),
            rule_ids: (0..rules).map(|rule| 942_100 + rule).collect(),
            anomaly_score: 5,
        };
        let (few, many) = (summary(3), summary(150));
        let long = "o".repeat(1024);
        let partial = Location {
            asn: Some(u32::MAX),
            ..Location::default()
        };
        let locations = [
            everywhere("Andrews & Arnold Ltd"),
            everywhere(""),
            everywhere("Société Générale 株式会社"),
            everywhere(&long),
            partial,
        ];
        let nowhere = Location::default();
        for location in &locations {
            let answers = |location| {
                [
                    Answer::Verdict {
                        id: "r1",
                        summary: &few,
                        location,
                    },
                    Answer::Verdict {
                        id: "r1",
                        summary: &many,
                        location,
                    },
                    Answer::Failed {
                        id: "r1",
                        failure: &Failure::QueueFull,
                        location,
                    },
                ]
            };
            let codes = &location.country;
            let letters = |code: Option<Code>| code.map(|code| text(code.as_str()));
            let wanted = [
                ("geo_country", letters(codes.country)),
                ("geo_continent", letters(codes.continent)),
                ("geo_registered_country", letters(codes.registered_country)),
                ("geo_asn", location.asn.map(|asn| int(asn.into()))),
                ("geo_as_org", location.organisation.as_deref().map(text)),
            ]
            .map(|(name, value)| value.map(|value| (name, written(name, &value), value)));
            for (answer, bare) in answers(location).into_iter().zip(answers(&nowhere)) {
                let mut left_out = 0;
                for max in 256..=2560 {
                    let bare = encode(ack(target(max), bare), max);
                    let mut expected = read(&bare);
                    let mut room = usize::try_from(max).expect("fits") + 4 - bare.len();
                    left_out = 0;
                    for (name, length, value) in wanted.iter().flatten() {
                        if *length <= room {
                            room -= length;
                            expected.insert((*name).to_owned(), value.clone());
                        } else {
                            left_out += 1;
                        }
                    }
                    assert_eq!(vars_at(max, answer), expected, "max {max}");
                    if left_out == 0 {
                        break;
                    }
                }
                assert_eq!(left_out, 0, "the largest frame holds everything");
            }
        }
    }
}
