// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The audit record (D89, D151): what the audit log holds of one transaction, one JSON object per line, in the shape
//! of `crates/runtime/schema/audit-record-v1.json`.

use std::borrow::Cow;
use std::cmp;
use std::fmt;
use std::io::{self, Write};
use std::mem;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use foulwaf_engine::{Interruption, MatchedRule, MatchedValue, RuleEngine, Severity, Verdict};
use foulwaf_geoip::Code;
use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};

use super::redact::{Redaction, Seen};
use crate::access::{Action, By, Match};
use crate::config::AuditLevel;
use crate::geo::{Location, Value};
use crate::request::{Evaluation, Failure, Request, Summary};

/// `v`: it changes when a field changes meaning or goes; a new optional field keeps it (D151).
const VERSION: u8 = 1;

/// Where a rule's `msg` and `data` are cut, as Coraza cuts them in its log lines (`maxSizeLogMessage`, v3.9.0:
/// `internal/corazarules/rule_match.go:192`), and where the name (D237) and the value (D219) of a match are.
const MSG_LIMIT: usize = 280;
const NAME_LIMIT: usize = 280;
/// Where the organisation of an AS is cut (D248).
const ORGANISATION_LIMIT: usize = 280;
const MATCH_LIMIT: usize = 1024;
/// The matches of a rule that are written, the first ones (D260).
const MATCHES: usize = 16;

/// The longest line, its newline included: containerd splits a longer line of a container's log (D260).
const LINE_LIMIT: usize = 16 * 1024;
/// What the URI at least, and the tags of a rule at most, take of a record too long for a line. There, these limits and
/// those above count the bytes as written, so that what always stays takes less than half of the line (D260).
const URI_LIMIT: usize = 2048;
const TAGS_LIMIT: usize = 1024;

/// The room a line starts with: a line of a simple request fits, a longer one grows the buffer once or twice, where
/// `serde_json::to_vec` starts at 128 bytes and grows it three times for a line of that size.
const LINE: usize = 1024;

/// Where a transaction ran, and how its application audits.
#[derive(Debug)]
pub(crate) struct Origin<'config> {
    /// The active content hash (D31).
    pub(crate) sha256: &'config str,
    pub(crate) application: &'config str,
    /// The route that chose the application, if one did (D239).
    pub(crate) route: Option<&'config str>,
    /// What the application's `allow` and `deny` say of the request, when an entry holds its client (D240).
    pub(crate) access: Option<&'config Match>,
    /// Where the databases of `geo` say the client is (D234).
    pub(crate) location: &'config Location,
    /// `audit`, if the config sets it (D79).
    pub(crate) level: Option<AuditLevel>,
    /// `audit_slow_threshold`, if the config sets it (D152).
    pub(crate) slow_threshold: Option<Duration>,
    pub(crate) redaction: &'config Redaction,
}

/// The level a transaction is logged at: its application's, or else `all` when it ran under `DetectionOnly` and
/// `relevant` otherwise (D79, D151).
fn level_of(set: Option<AuditLevel>, verdict: &Verdict) -> AuditLevel {
    set.unwrap_or(match verdict.rule_engine {
        RuleEngine::DetectionOnly => AuditLevel::All,
        RuleEngine::On | RuleEngine::Off => AuditLevel::Relevant,
    })
}

/// Whether `relevant` logs a transaction: it matched a rule that logs, it was, or would have been, interrupted, or
/// its evaluation passed the deadline (D71, D85).
fn is_relevant(verdict: &Verdict) -> bool {
    !verdict.matched_rules.is_empty()
        || verdict.interruption.is_some()
        || verdict.would_interrupt.is_some()
        || verdict.deadline_exceeded.is_some()
}

/// Whether a transaction is slow: its evaluation took `threshold` or more (D152).
fn is_slow(threshold: Option<Duration>, evaluation: &Evaluation) -> bool {
    threshold.is_some_and(|threshold| evaluation.total() >= threshold)
}

/// The record of one transaction, ending in a newline, or none when its level leaves it out and it is not slow.
pub(crate) fn record(
    now: SystemTime,
    origin: &Origin<'_>,
    request: &Request,
    evaluation: &Evaluation,
    answer: &Result<Summary, Failure>,
    waited: Duration,
) -> Option<Vec<u8>> {
    let verdict = &evaluation.verdict;
    let level = level_of(origin.level, verdict);
    let relevant = is_relevant(verdict);
    let slow = is_slow(origin.slow_threshold, evaluation);
    // An `allow` is written at its level alone (D240).
    let denied = origin
        .access
        .is_some_and(|access| access.action != Action::Allow);
    if level == AuditLevel::Relevant && !relevant && !slow && !denied {
        return None;
    }
    let verbose = level == AuditLevel::Verbose;
    let redaction = origin.redaction;
    let seen = Seen::of(&verdict.matched_rules);
    let denial = answer.as_ref().ok().and_then(|summary| summary.denial);
    let mut record = Record {
        v: VERSION,
        ts: Rfc3339(now),
        sha256: origin.sha256,
        id: &request.id,
        application: origin.application,
        route: origin.route,
        access: origin.access.map(|access| AccessPart {
            action: access.action.label(),
            by: ByPart::from(&access.by),
        }),
        reasons: [(relevant, "relevant"), (slow, "slow"), (denied, "access")]
            .into_iter()
            .filter_map(|(holds, reason)| holds.then_some(reason))
            .collect(),
        cut: false,
        request: RequestPart {
            client: ClientPart {
                address: request.connection.client_addr,
                port: request.client_port,
                geo: GeoPart::of(origin.location),
            },
            server: Peer::from(request.server),
            method: Bytes::from(&request.method),
            uri: Bytes(redaction.uri(&request.uri)),
            proto: Bytes::from(&request.proto),
            headers: verbose.then(|| {
                request
                    .headers
                    .iter()
                    .map(|(name, value)| {
                        [
                            Bytes::from(name),
                            Bytes(redaction.header(name, value, &seen)),
                        ]
                    })
                    .collect()
            }),
            headers_omitted: None,
            body_len: u64::try_from(request.body.len()).unwrap_or(u64::MAX),
            body_truncated: request.body_truncated,
        },
        verdict: VerdictPart {
            action: match (answer, denial) {
                (Err(_), _) => "error",
                (Ok(_), Some(_)) => "deny",
                (Ok(_), None) => "pass",
            },
            status: denial.map(|denial| denial.status),
            interrupted_by: verdict
                .interruption
                .map(|interruption| interruption.rule_id),
            would_deny: verdict.would_interrupt.map(WouldDeny::from),
            timeout: verdict.deadline_exceeded.is_some(),
            blocking_score: verdict.blocking_anomaly_score,
            detection_score: verdict.detection_anomaly_score,
            rules: verdict
                .matched_rules
                .iter()
                .map(|rule| RulePart::of(rule, redaction, verbose))
                .collect(),
            rules_omitted: None,
        },
        queue_us: micros(waited),
        eval_us: micros(evaluation.total()),
        phases_us: Phases {
            request_headers: micros(evaluation.request_headers),
            request_body: micros(evaluation.request_body),
            logging: micros(evaluation.logging),
        },
    };
    let mut bytes = line(&record)
        .or_else(|_| {
            record.cut();
            line(&record)
        })
        // Every field is a string, a number or a list or map of them, and a cut record fits: serialisation cannot
        // fail. Keep the line parseable if that ever changes.
        .unwrap_or_else(|error| {
            format!(r#"{{"v":{VERSION},"error":"audit record not serialised: {error}"}}"#)
                .into_bytes()
        });
    bytes.push(b'\n');
    Some(bytes)
}

/// `record` as JSON, or an error when that and a newline are longer than `LINE_LIMIT`.
fn line(record: &Record<'_>) -> serde_json::Result<Vec<u8>> {
    let mut line = Vec::with_capacity(LINE);
    serde_json::to_writer(&mut line, record)?;
    if line.len() >= LINE_LIMIT {
        return Err(serde::ser::Error::custom(
            "the record is longer than a line",
        ));
    }
    Ok(line)
}

/// The bytes left for what is written: a writer that keeps nothing, and fails instead of taking more.
struct Room(usize);

impl Write for Room {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or(io::ErrorKind::FileTooLarge)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Room {
    /// How many of `parts` fit in the room, from the first to the one that does not, each with a comma; it takes their
    /// room.
    fn fit<Part: Serialize>(&mut self, parts: impl IntoIterator<Item = Part>) -> usize {
        parts
            .into_iter()
            .take_while(|part| {
                let before = self.0;
                let fits =
                    serde_json::to_writer(&mut *self, part).is_ok() && self.write_all(b",").is_ok();
                if !fits {
                    self.0 = before;
                }
                fits
            })
            .count()
    }
}

#[derive(Serialize)]
struct Record<'transaction> {
    v: u8,
    ts: Rfc3339,
    sha256: &'transaction str,
    id: &'transaction str,
    application: &'transaction str,
    /// The route that chose the application; absent when none did (D239).
    #[serde(skip_serializing_if = "Option::is_none")]
    route: Option<&'transaction str>,
    /// Absent when no entry of the application's `allow` and `deny` holds the client (D240).
    #[serde(skip_serializing_if = "Option::is_none")]
    access: Option<AccessPart<'transaction>>,
    /// Why the line is written besides its level: `relevant` (D71), `slow` (D152), `access` (a `deny` or a
    /// `would_deny`, D240); none when only the level wrote it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    reasons: Vec<&'static str>,
    /// The whole record was too long for a line: its texts are cut shorter, and its lists may be (D260).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    cut: bool,
    request: RequestPart<'transaction>,
    verdict: VerdictPart<'transaction>,
    queue_us: u64,
    eval_us: u64,
    phases_us: Phases,
}

impl Record<'_> {
    /// Cuts a record that is too long for a line, so that it fits (D260). The texts are cut first, each at its own
    /// limit, so that none takes the room of the rules. Then the room goes to the rules without their matches, to the
    /// headers, to the matches and to the rest of the URI, in this order, and what is left out of a list is counted. The
    /// rule that denied, or would have, comes first, then the more severe ones, then those that matched first: a request
    /// chooses which rules it matches, not how severe they are. Every text is already hidden where redaction hides it.
    fn cut(&mut self) {
        self.cut = true;
        self.id = start(self.id, NAME_LIMIT);
        self.application = start(self.application, NAME_LIMIT);
        self.route = self.route.map(|route| start(route, NAME_LIMIT));
        if let Some(AccessPart {
            by: ByPart::List(list),
            ..
        }) = &mut self.access
        {
            *list = start(list, NAME_LIMIT);
        }
        self.request.method.cut_written(NAME_LIMIT);
        self.request.proto.cut_written(NAME_LIMIT);
        if let Some(GeoPart {
            as_org: Some(organisation),
            ..
        }) = &mut self.request.client.geo
        {
            organisation.cut_written(ORGANISATION_LIMIT);
        }

        // Each list is measured empty and with the highest count it can end with, and the URI apart.
        let uri = mem::replace(&mut self.request.uri, Bytes(Cow::Borrowed(b"")));
        let headers = self.request.headers.as_mut().map(mem::take);
        self.request.headers_omitted = headers
            .as_ref()
            .and_then(|all| NonZeroUsize::new(all.len()));
        let mut rules: Vec<_> = mem::take(&mut self.verdict.rules)
            .into_iter()
            .enumerate()
            .map(|(place, mut rule)| {
                rule.msg.cut_written(MSG_LIMIT);
                rule.data.cut_written(MSG_LIMIT);
                rule.tags = &rule.tags[..Room(TAGS_LIMIT).fit(rule.tags)];
                let matches = rule.matches.as_mut().map_or_default(mem::take);
                let omitted = rule.matches_omitted.map_or(0, NonZeroUsize::get);
                rule.matches_omitted = NonZeroUsize::new(omitted + matches.len());
                (place, rule, matches)
            })
            .collect();
        let matched = rules.len();
        self.verdict.rules_omitted = NonZeroUsize::new(matched);
        let mut room = Room(LINE_LIMIT - 1);
        room.fit([&*self]);
        let without_uri = room.0;
        self.request.uri = uri.start(URI_LIMIT);
        room.fit([&self.request.uri]);
        let uri_takes = without_uri - room.0;

        let denied_by = self.verdict.interrupted_by.or(self
            .verdict
            .would_deny
            .as_ref()
            .map(|deny| deny.rule_id));
        rules.sort_by_key(|(_, rule, _)| {
            (
                Some(rule.id) != denied_by,
                rule.severity.is_none(),
                rule.severity,
            )
        });
        rules.truncate(room.fit(rules.iter().map(|(_, rule, _)| rule)));
        self.verdict.rules_omitted = NonZeroUsize::new(matched - rules.len());

        if let Some(mut headers) = headers {
            for [name, value] in &mut headers {
                name.cut_written(NAME_LIMIT);
                value.cut_written(MATCH_LIMIT);
            }
            let fits = room.fit(&headers);
            self.request.headers_omitted = NonZeroUsize::new(headers.len() - fits);
            headers.truncate(fits);
            self.request.headers = Some(headers);
        }

        for (_, rule, matches) in &mut rules {
            let Some(total) = rule.matches_omitted else {
                continue;
            };
            for found in &mut *matches {
                found.variable.cut_written(NAME_LIMIT);
                found.value.cut_written(MATCH_LIMIT);
            }
            matches.truncate(room.fit(&*matches));
            rule.matches_omitted = NonZeroUsize::new(total.get() - matches.len());
            rule.matches = Some(mem::take(matches));
        }
        rules.sort_by_key(|(place, _, _)| *place);
        self.verdict.rules = rules.into_iter().map(|(_, rule, _)| rule).collect();

        // The comma is counted with the URI, and what is around it changes when the longer one is not UTF-8.
        let longer = uri.start((uri_takes + room.0).saturating_sub(r#"{"base64":""},"#.len()));
        let short = mem::replace(&mut self.request.uri, Bytes(Cow::Borrowed(b"")));
        self.request.uri = cmp::max_by_key(short, longer, |uri| uri.0.len());
    }
}

/// The longest start of `text` that takes at most `limit` bytes as `serde_json` writes it, without the quotes.
fn start(text: &str, limit: usize) -> &str {
    let mut room = limit;
    let end = text.char_indices().find(|(_, char)| {
        let written = match char {
            '"' | '\\' | '\n' | '\r' | '\t' | '\x08' | '\x0c' => 2,
            '\0'..='\x1f' => 6,
            _ => char.len_utf8(),
        };
        let left = room.checked_sub(written);
        room = left.unwrap_or(room);
        left.is_none()
    });
    end.map_or(text, |(end, _)| &text[..end])
}

#[derive(Serialize)]
struct AccessPart<'transaction> {
    action: &'static str,
    #[serde(flatten)]
    by: ByPart<'transaction>,
}

/// The one field that says what held the client. `null` is a client without a country, or an AS number: a word would give
/// `asn` two types (D250).
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
enum ByPart<'transaction> {
    List(&'transaction str),
    Country(Option<&'transaction str>),
    Asn(Option<u32>),
}

impl<'transaction> From<&'transaction By> for ByPart<'transaction> {
    fn from(by: &'transaction By) -> Self {
        match by {
            By::List(list) => Self::List(list),
            By::Geo(Value::Country(country)) => Self::Country(country.as_ref().map(Code::as_str)),
            By::Geo(Value::Asn(number)) => Self::Asn(*number),
        }
    }
}

/// The engine time of each phase in whole microseconds; `eval_us` is that of their sum (D152).
#[derive(Serialize)]
struct Phases {
    request_headers: u64,
    request_body: u64,
    logging: u64,
}

#[derive(Serialize)]
struct RequestPart<'transaction> {
    client: ClientPart<'transaction>,
    server: Peer,
    method: Bytes<'transaction>,
    uri: Bytes<'transaction>,
    proto: Bytes<'transaction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    headers: Option<Vec<[Bytes<'transaction>; 2]>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    headers_omitted: Option<NonZeroUsize>,
    body_len: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    body_truncated: Option<u64>,
}

#[derive(Serialize)]
struct ClientPart<'transaction> {
    address: IpAddr,
    port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    geo: Option<GeoPart<'transaction>>,
}

/// Where the client is (D234).
#[derive(Serialize)]
struct GeoPart<'transaction> {
    #[serde(skip_serializing_if = "Option::is_none")]
    continent: Option<&'transaction str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    country: Option<&'transaction str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    registered_country: Option<&'transaction str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    asn: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_org: Option<Bytes<'transaction>>,
}

impl<'transaction> GeoPart<'transaction> {
    /// None when the databases say nothing of the client.
    fn of(location: &'transaction Location) -> Option<Self> {
        let Location {
            country,
            asn,
            organisation,
        } = location;
        (*location != Location::default()).then(|| Self {
            continent: country.continent.as_ref().map(Code::as_str),
            country: country.country.as_ref().map(Code::as_str),
            registered_country: country.registered_country.as_ref().map(Code::as_str),
            asn: *asn,
            as_org: organisation.as_ref().map(|organisation| {
                Bytes::bounded(Cow::Borrowed(organisation.as_bytes()), ORGANISATION_LIMIT)
            }),
        })
    }
}

#[derive(Serialize)]
struct Peer {
    address: IpAddr,
    port: u16,
}

impl From<SocketAddr> for Peer {
    fn from(addr: SocketAddr) -> Self {
        Self {
            address: addr.ip(),
            port: addr.port(),
        }
    }
}

#[derive(Serialize)]
struct VerdictPart<'transaction> {
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    status: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    interrupted_by: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    would_deny: Option<WouldDeny>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    timeout: bool,
    blocking_score: u32,
    detection_score: u32,
    rules: Vec<RulePart<'transaction>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rules_omitted: Option<NonZeroUsize>,
}

#[derive(Serialize)]
struct WouldDeny {
    rule_id: u32,
    status: u16,
}

impl From<Interruption> for WouldDeny {
    fn from(interruption: Interruption) -> Self {
        Self {
            rule_id: interruption.rule_id,
            status: interruption.status,
        }
    }
}

/// A matched rule. `id` comes first: the HTTP check reads the ids of `rules` as the `id`s that open an object (D109).
#[derive(Serialize)]
struct RulePart<'rule> {
    id: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    severity: Option<SeverityName>,
    msg: Bytes<'rule>,
    data: Bytes<'rule>,
    tags: &'rule [Box<str>],
    #[serde(skip_serializing_if = "Option::is_none")]
    matches: Option<Vec<MatchPart<'rule>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    matches_omitted: Option<NonZeroUsize>,
}

impl<'rule> RulePart<'rule> {
    /// The rule as `verbose` writes it when `verbose`, with its first `MATCHES` matches (D260), else without any. A rule
    /// that matched a value redaction hides, whether that match is written or not, has its `data`, its `msg` unless that
    /// is literal text, and the values of its matches that are not an argument's hidden (D151, D219); `msg` and `data`
    /// are cut at `MSG_LIMIT`, a value at `MATCH_LIMIT` (D219).
    fn of(rule: &'rule MatchedRule, redaction: &Redaction, verbose: bool) -> Self {
        let hidden = redaction.hides_rule(rule);
        // A literal `msg` holds no request data: it is the rule's text, kept as it is.
        let msg = if rule.msg_is_literal {
            Cow::Borrowed(rule.msg.as_slice())
        } else {
            redaction.rule_text(hidden, &rule.msg)
        };
        Self {
            id: rule.id,
            severity: rule.severity.map(SeverityName),
            msg: Bytes::bounded(msg, MSG_LIMIT),
            data: Bytes::bounded(redaction.rule_text(hidden, &rule.log_data), MSG_LIMIT),
            tags: &rule.tags,
            matches: verbose.then(|| {
                rule.matches
                    .iter()
                    .take(MATCHES)
                    .map(|found| MatchPart {
                        variable: variable_name(found),
                        value: Bytes::bounded(redaction.match_value(found, hidden), MATCH_LIMIT),
                    })
                    .collect()
            }),
            matches_omitted: NonZeroUsize::new(rule.matches.len().saturating_sub(MATCHES))
                .filter(|_| verbose),
        }
    }
}

#[derive(Serialize)]
struct MatchPart<'rule> {
    variable: Bytes<'rule>,
    value: Bytes<'rule>,
}

/// `ARGS:foo`, or `REQUEST_METHOD` for a variable with no key (D79), cut at `NAME_LIMIT` (D237).
fn variable_name(found: &MatchedValue) -> Bytes<'_> {
    let variable = found.variable.as_bytes();
    let Some(key) = &found.key else {
        return Bytes(Cow::Borrowed(variable));
    };
    // A key may be as long as the body and is written once per match: only what the cut can keep is copied.
    let key = key.get(..NAME_LIMIT).unwrap_or(key);
    Bytes::bounded(Cow::Owned([variable, b":", key].concat()), NAME_LIMIT)
}

/// A byte string as D88 writes it: a JSON string when it is UTF-8, else `{"base64": "…"}`, so no byte is lost.
pub(super) struct Bytes<'bytes>(pub(super) Cow<'bytes, [u8]>);

impl<'bytes> Bytes<'bytes> {
    /// At most `limit` bytes of `bytes`, cut back to the start of the character the limit splits, so that a text that
    /// was a JSON string stays one; bytes that are not UTF-8 are cut at the limit (D219).
    pub(super) fn bounded(bytes: Cow<'bytes, [u8]>, limit: usize) -> Self {
        let mut bounded = Self(bytes);
        bounded.cut(limit);
        bounded
    }

    /// Cuts the bytes as [`bounded`](Self::bounded) does.
    fn cut(&mut self, limit: usize) {
        if self.0.len() <= limit {
            return;
        }
        let end = match std::str::from_utf8(&self.0[..limit]) {
            Err(error) if error.error_len().is_none() => error.valid_up_to(),
            _ => limit,
        };
        match &mut self.0 {
            Cow::Borrowed(bytes) => *bytes = &bytes[..end],
            Cow::Owned(bytes) => bytes.truncate(end),
        }
    }
}

impl Bytes<'_> {
    /// Cuts the bytes to those that take at most `limit` as written, without the quotes, or the object of base64, around
    /// them (D260). Base64 writes three bytes as four.
    fn cut_written(&mut self, limit: usize) {
        self.cut(limit);
        if std::str::from_utf8(&self.0).is_err() {
            self.cut(limit / 4 * 3);
        }
        // The start of bytes that are not UTF-8 may be.
        if let Ok(text) = std::str::from_utf8(&self.0) {
            let end = start(text, limit).len();
            self.cut(end);
        }
    }

    /// A copy of the bytes, cut as [`cut_written`](Self::cut_written) does.
    fn start(&self, limit: usize) -> Bytes<'static> {
        let mut start = Bytes::bounded(Cow::Borrowed(&*self.0), limit);
        start.cut_written(limit);
        Bytes(Cow::Owned(start.0.into_owned()))
    }
}

impl<'bytes> From<&'bytes Vec<u8>> for Bytes<'bytes> {
    fn from(bytes: &'bytes Vec<u8>) -> Self {
        Self(Cow::Borrowed(bytes))
    }
}

impl Serialize for Bytes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let Ok(text) = std::str::from_utf8(&self.0) {
            serializer.serialize_str(text)
        } else {
            let mut map = serializer.serialize_map(Some(1))?;
            map.serialize_entry("base64", &base64(&self.0))?;
            map.end()
        }
    }
}

/// Base64 with padding, the standard alphabet (RFC 4648 § 4).
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let sextet = |group: u32, shift: u32| {
        char::from(ALPHABET[usize::try_from(group >> shift & 63).unwrap_or(0)])
    };
    let mut text = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .enumerate()
            .fold(0_u32, |group, (index, byte)| {
                group + (u32::from(*byte) << (16 - 8 * index))
            });
        text.push(sextet(group, 18));
        text.push(sextet(group, 12));
        text.push(if chunk.len() > 1 {
            sextet(group, 6)
        } else {
            '='
        });
        text.push(if chunk.len() > 2 {
            sextet(group, 0)
        } else {
            '='
        });
    }
    text
}

/// The severity as the record spells it: upper case. The metric label is lower case, as coraza-spoa's (D32).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SeverityName(Severity);

impl Serialize for SeverityName {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(match self.0 {
            Severity::Emergency => "EMERGENCY",
            Severity::Alert => "ALERT",
            Severity::Critical => "CRITICAL",
            Severity::Error => "ERROR",
            Severity::Warning => "WARNING",
            Severity::Notice => "NOTICE",
            Severity::Info => "INFO",
            Severity::Debug => "DEBUG",
        })
    }
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

/// A time as `2023-11-14T22:13:20.123Z`, written into the record without a `String` of its own.
#[derive(Clone, Copy)]
struct Rfc3339(SystemTime);

impl Serialize for Rfc3339 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// `2023-11-14T22:13:20.123Z`: UTC, millisecond precision, from the days-to-civil algorithm of Howard Hinnant
/// (<https://howardhinnant.github.io/date_algorithms.html#civil_from_days>), which the standard library lacks.
impl fmt::Display for Rfc3339 {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let since = self.0.duration_since(UNIX_EPOCH).unwrap_or_default();
        let seconds = since.as_secs();
        let (hour, minute, second) = (seconds % 86_400 / 3600, seconds % 3600 / 60, seconds % 60);
        let shifted = seconds / 86_400 + 719_468;
        let era = shifted / 146_097;
        let day_of_era = shifted % 146_097;
        let year_of_era =
            (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
        let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
        let month_index = (5 * day_of_year + 2) / 153;
        let day = day_of_year - (153 * month_index + 2) / 5 + 1;
        let month = if month_index < 10 {
            month_index + 3
        } else {
            month_index - 9
        };
        let year = year_of_era + era * 400 + u64::from(month <= 2);
        write!(
            out,
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{:03}Z",
            since.subsec_millis()
        )
    }
}

#[cfg(test)]
mod tests;
