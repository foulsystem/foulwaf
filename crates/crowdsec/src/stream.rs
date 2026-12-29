// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The parser of the LAPI's stream answers.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::{self, BufReader, Read};
use std::sync::Arc;
use std::time::Duration;

use foulwaf_address::{Cidr, MinPrefix};
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::error::Category;

use crate::{MAX_DECISIONS, go_duration};

#[cfg(test)]
pub(crate) mod tests;

/// The most bytes kept of a type, a scope or an origin: the rest is cut.
const MAX_LABEL_BYTES: usize = 64;

/// What the LAPI answers to a pull of its stream, read whole: a body that is cut gives none, so that it changes nothing.
#[derive(Debug, Default)]
pub struct Answer {
    /// The bans of `new`, in its order.
    pub(crate) bans: Vec<Ban>,
    /// The ids that hold no ban, whatever `bans` says: those of `deleted`, and those of `new` with a decision that is over
    /// or skipped.
    pub(crate) ended: Vec<u64>,
    pub(crate) ignored: Ignored,
}

/// How many decisions were skipped, by type and scope. `ban`, `Ip` and `Range` are written so whatever their case, and a
/// count under them is of decisions that cannot be read or that the list's `min_prefix` refuses. Another type or scope is
/// as sent, cut to 64 bytes, and empty when it is absent.
pub type Ignored = BTreeMap<(Cow<'static, str>, Cow<'static, str>), u64>;

/// An active ban of an address or a range.
#[derive(Debug)]
pub(crate) struct Ban {
    pub(crate) id: u64,
    pub(crate) range: Cidr,
    /// The time it had left when the LAPI wrote it; not zero.
    pub(crate) left: Duration,
    pub(crate) origin: Arc<str>,
}

/// Why a body is no answer. None quotes the body.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The body cannot be read.
    #[error("cannot read the answer: {0}")]
    Read(#[source] io::Error),
    /// The body ends inside its JSON, or is empty.
    #[error("the answer is cut short")]
    Cut,
    /// The body is not JSON, or not that of a stream.
    #[error("the answer is not a decision stream: line {line}, column {column}")]
    NotAStream {
        /// The line of the fault, from 1.
        line: usize,
        /// The column the reader had reached.
        column: usize,
    },
    /// The body is an object without `new` or `deleted`, as `{"message": "..."}` is.
    #[error("the answer has neither `new` nor `deleted`")]
    NoList,
    /// The body has more decisions than this.
    #[error("the answer has more than {0} decisions")]
    TooMany(usize),
}

impl Answer {
    /// Reads `body` to its end, a decision at a time. A decision of `new` that is no ban of an address or a range, that
    /// `min_prefix` refuses or that cannot be read is skipped and counted. The size of `body` is the caller's to bound:
    /// only the decisions are counted here.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] when `body` cannot be read to its end, is not the JSON of a stream or has too many decisions.
    pub fn read(body: impl Read, min_prefix: MinPrefix) -> Result<Self, Error> {
        Self::read_within(body, min_prefix, MAX_DECISIONS)
    }

    fn read_within(body: impl Read, min_prefix: MinPrefix, limit: usize) -> Result<Self, Error> {
        let mut reading = Reading {
            answer: Self::default(),
            origins: HashSet::new(),
            min_prefix,
            left: limit,
            too_many: false,
            has_list: false,
        };
        let mut json = serde_json::Deserializer::from_reader(BufReader::new(body));
        let read = json.deserialize_map(&mut reading).and_then(|()| json.end());
        match read {
            _ if reading.too_many => Err(Error::TooMany(limit)),
            Ok(()) if reading.has_list => Ok(reading.answer),
            Ok(()) => Err(Error::NoList),
            Err(error) => Err(match error.classify() {
                Category::Io => Error::Read(error.into()),
                Category::Eof => Error::Cut,
                Category::Syntax | Category::Data => Error::NotAStream {
                    line: error.line(),
                    column: error.column(),
                },
            }),
        }
    }
}

/// The answer read so far.
struct Reading {
    answer: Answer,
    /// Each origin once.
    origins: HashSet<Arc<str>>,
    min_prefix: MinPrefix,
    /// How many more decisions the answer may have.
    left: usize,
    too_many: bool,
    has_list: bool,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum ListKey {
    New,
    Deleted,
    #[serde(other)]
    Other,
}

impl<'de> Visitor<'de> for &mut Reading {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the lists `new` and `deleted`")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key()? {
            let take = match key {
                ListKey::New => Reading::take_new,
                ListKey::Deleted => Reading::take_deleted,
                ListKey::Other => {
                    map.next_value::<IgnoredAny>()?;
                    continue;
                }
            };
            self.has_list = true;
            map.next_value_seed(List {
                reading: self,
                take,
            })?;
        }
        Ok(())
    }
}

/// A list of decisions, or `null`, each given to `take`.
struct List<'reading> {
    reading: &'reading mut Reading,
    take: fn(&mut Reading, Decision),
}

impl<'de> DeserializeSeed<'de> for List<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, json: D) -> Result<(), D::Error> {
        json.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for List<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a list of decisions or null")
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut decisions: A) -> Result<(), A::Error> {
        let Self { reading, take } = self;
        while let Some(decision) = decisions.next_element_seed(Any(DecisionReader {
            origins: &mut reading.origins,
        }))? {
            let Some(left) = reading.left.checked_sub(1) else {
                reading.too_many = true;
                return Err(de::Error::custom("too many decisions"));
            };
            reading.left = left;
            take(reading, decision);
        }
        Ok(())
    }
}

impl Reading {
    fn take_new(&mut self, decision: Decision) {
        let is_ban = decision.kind == BAN && [IP, RANGE].contains(&&*decision.scope);
        match decision {
            Decision {
                id: Some(id),
                range: Some(range),
                left: Some(left),
                origin,
                ..
            } if is_ban && !self.min_prefix.refuses(range) => {
                if left.is_zero() {
                    self.answer.ended.push(id);
                } else {
                    let origin = origin.unwrap_or_default();
                    self.answer.bans.push(Ban {
                        id,
                        range,
                        left,
                        origin,
                    });
                }
            }
            skipped => {
                self.answer.ended.extend(skipped.id);
                self.skip(skipped);
            }
        }
    }

    fn take_deleted(&mut self, decision: Decision) {
        match decision.id {
            Some(id) => self.answer.ended.push(id),
            None => self.skip(decision),
        }
    }

    fn skip(&mut self, decision: Decision) {
        let key = (decision.kind, decision.scope);
        let count = self.answer.ignored.entry(key).or_default();
        *count = count.saturating_add(1);
    }
}

/// The type and the scopes that are taken, as the LAPI writes them.
const BAN: &str = "ban";
const IP: &str = "Ip";
const RANGE: &str = "Range";

/// A decision as sent; a field that is absent, or that cannot be read, is `None` or empty.
struct Decision {
    id: Option<u64>,
    kind: Cow<'static, str>,
    scope: Cow<'static, str>,
    range: Option<Cidr>,
    /// Zero for a decision that is over.
    left: Option<Duration>,
    origin: Option<Arc<str>>,
}

#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum DecisionKey {
    Id,
    Type,
    Scope,
    Value,
    Duration,
    Origin,
    #[serde(other)]
    Other,
}

/// The one of `known` that `text` is in any case, or else `text`, cut.
fn label(text: &str, known: &[&'static str]) -> Cow<'static, str> {
    match known.iter().find(|known| known.eq_ignore_ascii_case(text)) {
        Some(known) => Cow::Borrowed(known),
        None => Cow::Owned(cut(text).to_owned()),
    }
}

fn cut(text: &str) -> &str {
    text.split_at(text.floor_char_boundary(MAX_LABEL_BYTES)).0
}

/// The time left that `text` says, zero when it is negative.
fn time_left(text: &str) -> Option<Duration> {
    let nanoseconds = go_duration(text)?;
    Some(Duration::from_nanos(
        u64::try_from(nanoseconds).unwrap_or(0),
    ))
}

/// What a JSON value of any kind gives: one of another kind than is expected skips a decision, and does not fail the
/// answer.
trait Lenient: Sized {
    type Value;

    /// What a value of a kind that is not expected gives.
    const OTHER: Self::Value;

    fn text(self, _: &str) -> Self::Value {
        Self::OTHER
    }

    fn number(self, _: u64) -> Self::Value {
        Self::OTHER
    }

    fn object<'de, A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(Self::OTHER)
    }
}

/// Reads any JSON value as the [`Lenient`] in it does.
struct Any<Reader>(Reader);

impl<'de, Reader: Lenient> DeserializeSeed<'de> for Any<Reader> {
    type Value = Reader::Value;

    fn deserialize<D: Deserializer<'de>>(self, json: D) -> Result<Reader::Value, D::Error> {
        json.deserialize_any(self)
    }
}

impl<'de, Reader: Lenient> Visitor<'de> for Any<Reader> {
    type Value = Reader::Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Reader::Value, E> {
        Ok(Reader::OTHER)
    }

    fn visit_i64<E>(self, _: i64) -> Result<Reader::Value, E> {
        Ok(Reader::OTHER)
    }

    fn visit_u64<E>(self, number: u64) -> Result<Reader::Value, E> {
        Ok(self.0.number(number))
    }

    fn visit_f64<E>(self, _: f64) -> Result<Reader::Value, E> {
        Ok(Reader::OTHER)
    }

    fn visit_str<E>(self, text: &str) -> Result<Reader::Value, E> {
        Ok(self.0.text(text))
    }

    fn visit_unit<E>(self) -> Result<Reader::Value, E> {
        Ok(Reader::OTHER)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<Reader::Value, A::Error> {
        while items.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Reader::OTHER)
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Reader::Value, A::Error> {
        self.0.object(map)
    }
}

struct IdReader;

impl Lenient for IdReader {
    type Value = Option<u64>;

    const OTHER: Option<u64> = None;

    fn number(self, number: u64) -> Option<u64> {
        Some(number)
    }
}

/// What the function makes of a text.
struct TextReader<Read>(Read);

impl<Value, Read: FnOnce(&str) -> Option<Value>> Lenient for TextReader<Read> {
    type Value = Option<Value>;

    const OTHER: Option<Value> = None;

    fn text(self, text: &str) -> Option<Value> {
        (self.0)(text)
    }
}

struct DecisionReader<'reading> {
    origins: &'reading mut HashSet<Arc<str>>,
}

impl Lenient for DecisionReader<'_> {
    type Value = Decision;

    const OTHER: Decision = Decision {
        id: None,
        kind: Cow::Borrowed(""),
        scope: Cow::Borrowed(""),
        range: None,
        left: None,
        origin: None,
    };

    fn object<'de, A: MapAccess<'de>>(mut self, mut map: A) -> Result<Decision, A::Error> {
        let mut decision = Self::OTHER;
        while let Some(key) = map.next_key()? {
            match key {
                DecisionKey::Id => decision.id = map.next_value_seed(Any(IdReader))?,
                DecisionKey::Type => {
                    let kind = TextReader(|text: &str| Some(label(text, &[BAN])));
                    decision.kind = map.next_value_seed(Any(kind))?.unwrap_or_default();
                }
                DecisionKey::Scope => {
                    let scope = TextReader(|text: &str| Some(label(text, &[IP, RANGE])));
                    decision.scope = map.next_value_seed(Any(scope))?.unwrap_or_default();
                }
                DecisionKey::Value => {
                    decision.range = map.next_value_seed(Any(TextReader(Cidr::parse)))?;
                }
                DecisionKey::Duration => {
                    decision.left = map.next_value_seed(Any(TextReader(time_left)))?;
                }
                DecisionKey::Origin => {
                    decision.origin =
                        map.next_value_seed(Any(TextReader(|text: &str| Some(self.intern(text)))))?;
                }
                DecisionKey::Other => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(decision)
    }
}

impl DecisionReader<'_> {
    fn intern(&mut self, origin: &str) -> Arc<str> {
        let origin = cut(origin);
        if let Some(known) = self.origins.get(origin) {
            return Arc::clone(known);
        }
        let origin = Arc::from(origin);
        self.origins.insert(Arc::clone(&origin));
        origin
    }
}
