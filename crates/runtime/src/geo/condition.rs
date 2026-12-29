// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `country` and `asn` conditions, of a route's `match` and of an application's `allow` and `deny` (D234, D250).

use foulwaf_geoip::Code;
use serde::{Deserialize, Deserializer};

use super::{Client, Geo};
use crate::config::present;
use crate::route::Many;

#[cfg(test)]
mod tests;

/// The two conditions, each absent or on what the databases say of the client. A route needs both to hold, and a block
/// one of them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct GeoMatch {
    country: Option<Condition<Code>>,
    asn: Option<Condition<u32>>,
}

/// `in` or `not_in` a list.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Condition<T> {
    /// Sorted. `None` is the `unknown` of the file: the value of an address that has none.
    listed: Box<[Option<T>]>,
    /// `not_in`: it holds for what the list lacks.
    negated: bool,
}

impl<T: Copy + Ord> Condition<T> {
    fn holds(&self, value: Option<T>) -> bool {
        self.listed.binary_search(&value).is_ok() != self.negated
    }

    /// Whether it holds for an address without a value and its list does not say so.
    fn takes_unknown_unsaid(&self) -> bool {
        self.negated && self.holds(None)
    }
}

/// What a condition of a block held for: the client's value, `None` when it has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Country(Option<Code>),
    Asn(Option<u32>),
}

impl GeoMatch {
    /// Whether the conditions there are hold for `client`, which is looked up only if there is one.
    pub(crate) fn all_hold(&self, client: &Client<'_>) -> bool {
        self.country
            .as_ref()
            .is_none_or(|condition| condition.holds(country_of(client)))
            && self
                .asn
                .as_ref()
                .is_none_or(|condition| condition.holds(client.location().asn))
    }

    /// What the first condition that holds for `client` read, `country` before `asn`.
    pub(crate) fn first_holding(&self, client: &Client<'_>) -> Option<Value> {
        let country = self.country.as_ref().and_then(|condition| {
            let country = country_of(client);
            condition.holds(country).then_some(Value::Country(country))
        });
        country.or_else(|| {
            let condition = self.asn.as_ref()?;
            let asn = client.location().asn;
            condition.holds(asn).then_some(Value::Asn(asn))
        })
    }

    /// The keys of the conditions that are `not_in` a list without `unknown`, and so hold for an unknown address.
    pub(crate) fn take_unknown_unsaid(&self) -> impl Iterator<Item = &'static str> {
        let country = self.country.as_ref().map(Condition::takes_unknown_unsaid);
        let asn = self.asn.as_ref().map(Condition::takes_unknown_unsaid);
        [("country", country), ("asn", asn)]
            .into_iter()
            .filter_map(|(key, unsaid)| unsaid.unwrap_or_default().then_some(key))
    }

    /// The conditions as written, checked but for their databases.
    pub(crate) fn parse(
        country: Option<&RawCondition<String>>,
        asn: Option<&RawCondition<RawNumber>>,
    ) -> Result<Self, Fault> {
        Ok(Self {
            country: country
                .map(|raw| Condition::parse("country", raw, |text| code(text)))
                .transpose()?,
            asn: asn
                .map(|raw| Condition::parse("asn", raw, number))
                .transpose()?,
        })
    }

    /// Checks that `geo` names the database of each condition.
    pub(crate) fn check(&self, geo: &Geo) -> Result<(), Fault> {
        if self.country.is_some() && geo.country.is_none() {
            Err(Fault::NoDatabase("country"))
        } else if self.asn.is_some() && geo.asn.is_none() {
            Err(Fault::NoDatabase("asn"))
        } else {
            Ok(())
        }
    }
}

/// The country of `client`, as conditions compare it.
fn country_of(client: &Client<'_>) -> Option<Code> {
    client.location().country.country.and_then(compared)
}

/// A code as conditions compare it: in upper case, and `ZZ` as no country, which is what it says ("Undefined" in DB-IP's
/// files, D247).
fn compared(code: Code) -> Option<Code> {
    let code = code.to_ascii_uppercase();
    (code.as_str() != "ZZ").then_some(code)
}

// ---------------------------------------------------------------------------------------------------------------
// The file: what is written, then what it means.

/// Why a condition is refused.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Fault {
    #[error("`{0}` takes one of `in` and `not_in`, with a list")]
    Form(&'static str),
    #[error("`{0}` has an empty list")]
    EmptyList(&'static str),
    #[error("`country`: {0:?} is neither a code of two letters, as `FR`, nor `unknown`")]
    Country(String),
    #[error(
        "`asn`: {0} is no AS number: write a whole number up to 4294967295, without `AS` or quotes, as `64496`, or `unknown`"
    )]
    Asn(String),
    #[error("`{0}` needs a database, and `geo.{0}` names none")]
    NoDatabase(&'static str),
}

/// A condition as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, bound = "T: Deserialize<'de>")]
pub(crate) struct RawCondition<T> {
    #[serde(default, deserialize_with = "present")]
    r#in: Option<Many<T>>,
    #[serde(default, deserialize_with = "present")]
    not_in: Option<Many<T>>,
}

/// Reads a condition that is present: one without a value is one without a list, whose error names its place.
pub(crate) fn written<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<RawCondition<T>>, D::Error> {
    let condition = Option::deserialize(deserializer)?;
    Ok(Some(condition.unwrap_or(RawCondition {
        r#in: None,
        not_in: None,
    })))
}

/// An item of the list of `asn`: a number, whatever number, or a text.
#[derive(Debug, Deserialize)]
#[serde(untagged, expecting = "expected an AS number or `unknown`")]
pub(crate) enum RawNumber {
    Unsigned(u64),
    Signed(i64),
    Float(f64),
    Text(String),
}

impl<T: Ord> Condition<T> {
    fn parse<R>(
        key: &'static str,
        raw: &RawCondition<R>,
        item: impl Fn(&R) -> Result<Option<T>, Fault>,
    ) -> Result<Self, Fault> {
        let (Many(items), negated) = match (&raw.r#in, &raw.not_in) {
            (Some(items), None) => (items, false),
            (None, Some(items)) => (items, true),
            _ => return Err(Fault::Form(key)),
        };
        if items.is_empty() {
            return Err(Fault::EmptyList(key));
        }
        let mut listed = items.iter().map(item).collect::<Result<Box<[_]>, _>>()?;
        listed.sort_unstable();
        Ok(Self { listed, negated })
    }
}

fn code(text: &str) -> Result<Option<Code>, Fault> {
    if text == "unknown" {
        return Ok(None);
    }
    Code::new(text.as_bytes())
        .map(compared)
        .map_err(|_| Fault::Country(text.to_owned()))
}

fn number(item: &RawNumber) -> Result<Option<u32>, Fault> {
    let written = match item {
        RawNumber::Text(text) if text == "unknown" => return Ok(None),
        RawNumber::Text(text) => format!("{text:?}"),
        RawNumber::Unsigned(number) => match u32::try_from(*number) {
            Ok(number) => return Ok(Some(number)),
            Err(_) => number.to_string(),
        },
        RawNumber::Signed(number) => number.to_string(),
        RawNumber::Float(number) => format!("{number:?}"),
    };
    Err(Fault::Asn(written))
}
