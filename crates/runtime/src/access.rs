// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! An application's `allow` and `deny`: the lists, the countries and the AS numbers that answer a request before its
//! program runs (D240, D242, D250).

use std::sync::Arc;

use foulwaf_engine::DEFAULT_DENY_STATUS;
use serde::Deserialize;

use crate::config::present;
use crate::geo::{self, Client, Geo, GeoMatch, RawCondition, RawNumber};
use crate::list::{self, AddressSet, List, UnknownList};
use crate::request::{Denial, Summary};
use crate::route::Many;

#[cfg(test)]
mod tests;

/// The blocks of an application, its own or the defaults. One with no entry matches nothing: what `{}` says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Access {
    allow: Entries,
    deny: Deny,
}

/// The entries of a block, one of which is enough.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Entries {
    /// The places of the lists in `Config::lists`.
    lists: Vec<usize>,
    geo: GeoMatch,
}

impl Entries {
    /// The first entry that holds `client`: the lists, in the order written, need no lookup and come before `country`,
    /// then `asn`.
    fn first_holding(&self, lists: &[AddressSet], client: &Client<'_>) -> Option<By> {
        match list::first_holding(&self.lists, lists, client.address()) {
            Some(list) => Some(By::List(Arc::clone(&list.name))),
            None => self.geo.first_holding(client).map(By::Geo),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Deny {
    entries: Entries,
    /// A match is recorded and the request goes on to the program.
    log_only: bool,
}

/// What a match does to its request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Allow,
    Deny,
    /// `log_only`.
    WouldDeny,
}

impl Action {
    /// The `action` of the audit record and of `access_total`.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::WouldDeny => "would_deny",
        }
    }
}

/// A request whose client an entry of a block holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Match {
    pub(crate) action: Action,
    pub(crate) by: By,
}

/// The entry of a block that holds the client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum By {
    /// The name of the list.
    List(Arc<str>),
    /// `country` or `asn`, with the client's value.
    Geo(geo::Value),
}

impl Access {
    /// What `allow`, then `deny`, say of `client`; `lists` are those of the config the blocks come from.
    pub(crate) fn check(&self, lists: &[AddressSet], client: &Client<'_>) -> Option<Match> {
        let (action, by) = match self.allow.first_holding(lists, client) {
            Some(by) => (Action::Allow, by),
            None => (
                if self.deny.log_only {
                    Action::WouldDeny
                } else {
                    Action::Deny
                },
                self.deny.entries.first_holding(lists, client)?,
            ),
        };
        Some(Match { action, by })
    }

    /// The conditions of `allow` that exempt the unknown addresses without a word of it, by key.
    pub(crate) fn exempt_unknown_unsaid(&self) -> impl Iterator<Item = &'static str> {
        self.allow.geo.take_unknown_unsaid()
    }
}

impl Match {
    /// Whether a list denies the request, whose reply does not say where the client is (D234, D249).
    pub(crate) fn is_deny_by_list(&self) -> bool {
        self.action == Action::Deny && matches!(self.by, By::List(_))
    }

    /// The answer to the request, unless its program decides it.
    pub(crate) fn answer(&self) -> Option<Summary> {
        match self.action {
            Action::Allow => Some(Summary::default()),
            Action::Deny => Some(Summary {
                denial: Some(Denial {
                    status: DEFAULT_DENY_STATUS,
                    rule_id: 0,
                }),
                ..Summary::default()
            }),
            Action::WouldDeny => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The file: what is written, then what it means.

/// `allow` as written: its entries are not yet resolved.
#[derive(Debug, Deserialize)]
#[serde(try_from = "RawAllow")]
pub(crate) struct WrittenAllow(WrittenEntries);

/// `deny` as written: its entries are not yet resolved.
#[derive(Debug, Deserialize)]
#[serde(try_from = "RawDeny")]
pub(crate) struct WrittenDeny {
    entries: WrittenEntries,
    log_only: bool,
}

/// The lists by name, and `country` and `asn` unchecked, so that their errors name the application and the block.
#[derive(Debug)]
struct WrittenEntries {
    lists: Vec<String>,
    country: Option<RawCondition<String>>,
    asn: Option<RawCondition<RawNumber>>,
}

impl WrittenEntries {
    fn resolve(&self, lists: &[List], geo: &Geo) -> Result<Entries, Unresolved> {
        let conditions = GeoMatch::parse(self.country.as_ref(), self.asn.as_ref())?;
        conditions.check(geo)?;
        Ok(Entries {
            lists: list::find(&self.lists, lists)?,
            geo: conditions,
        })
    }
}

#[derive(Debug, thiserror::Error)]
enum Fault {
    #[error("`lists` is an empty list; write `{{}}` for a block that matches nothing")]
    EmptyLists,
    #[error(
        "`deny` has `log_only` and no `lists`, `country` or `asn`: it replaces the default whole and would match nothing"
    )]
    LogOnlyAlone,
}

/// Why an entry of a block is refused.
#[derive(Debug, thiserror::Error)]
#[error("`{block}`: {fault}")]
pub(crate) struct Error {
    block: &'static str,
    fault: Unresolved,
}

#[derive(Debug, thiserror::Error)]
#[error(transparent)]
enum Unresolved {
    List(#[from] UnknownList),
    Geo(#[from] geo::Fault),
}

/// The blocks that the top level or an application sets, with their entries resolved.
#[derive(Debug)]
pub(crate) struct Blocks {
    allow: Option<Entries>,
    deny: Option<Deny>,
}

impl Blocks {
    pub(crate) fn resolve(
        allow: Option<&WrittenAllow>,
        deny: Option<&WrittenDeny>,
        lists: &[List],
        geo: &Geo,
    ) -> Result<Self, Error> {
        let resolve = |block, entries: &WrittenEntries| {
            entries
                .resolve(lists, geo)
                .map_err(|fault| Error { block, fault })
        };
        Ok(Self {
            allow: allow.map(|allow| resolve("allow", &allow.0)).transpose()?,
            deny: deny
                .map(|deny| {
                    resolve("deny", &deny.entries).map(|entries| Deny {
                        entries,
                        log_only: deny.log_only,
                    })
                })
                .transpose()?,
        })
    }

    /// The blocks of an application that sets these: each one it does not set is the default, and each one it sets
    /// replaces the default whole.
    pub(crate) fn or(self, default: &Self) -> Access {
        Access {
            allow: self
                .allow
                .or_else(|| default.allow.clone())
                .unwrap_or_default(),
            deny: self
                .deny
                .or_else(|| default.deny.clone())
                .unwrap_or_default(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAllow {
    #[serde(default, deserialize_with = "present")]
    lists: Option<Many<String>>,
    #[serde(default, deserialize_with = "geo::written")]
    country: Option<RawCondition<String>>,
    #[serde(default, deserialize_with = "geo::written")]
    asn: Option<RawCondition<RawNumber>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDeny {
    #[serde(default, deserialize_with = "present")]
    lists: Option<Many<String>>,
    #[serde(default, deserialize_with = "geo::written")]
    country: Option<RawCondition<String>>,
    #[serde(default, deserialize_with = "geo::written")]
    asn: Option<RawCondition<RawNumber>>,
    log_only: Option<bool>,
}

/// The names `lists` gives, none when the key is absent.
fn names(lists: Option<Many<String>>) -> Result<Vec<String>, Fault> {
    match lists {
        None => Ok(Vec::new()),
        Some(Many(names)) if names.is_empty() => Err(Fault::EmptyLists),
        Some(Many(names)) => Ok(names),
    }
}

impl TryFrom<RawAllow> for WrittenAllow {
    type Error = Fault;

    fn try_from(raw: RawAllow) -> Result<Self, Fault> {
        Ok(Self(WrittenEntries {
            lists: names(raw.lists)?,
            country: raw.country,
            asn: raw.asn,
        }))
    }
}

impl TryFrom<RawDeny> for WrittenDeny {
    type Error = Fault;

    fn try_from(raw: RawDeny) -> Result<Self, Fault> {
        let alone = raw.lists.is_none() && raw.country.is_none() && raw.asn.is_none();
        if alone && raw.log_only.is_some() {
            return Err(Fault::LogOnlyAlone);
        }
        Ok(Self {
            entries: WrittenEntries {
                lists: names(raw.lists)?,
                country: raw.country,
                asn: raw.asn,
            },
            log_only: raw.log_only.unwrap_or_default(),
        })
    }
}
