//! An application's `allow` and `deny`: the lists that answer a request before its program runs (D240, D242).

use std::net::IpAddr;
use std::sync::Arc;

use foulwaf_engine::DEFAULT_DENY_STATUS;
use serde::Deserialize;

use crate::config::present;
use crate::list::{self, AddressSet, List, UnknownList};
use crate::request::{Denial, Summary};
use crate::route::Many;

#[cfg(test)]
mod tests;

/// The blocks of an application, its own or the defaults. One that names no list matches nothing: what `{}` says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Access {
    allow: Allow,
    deny: Deny,
}

/// `allow`: its lists, as their places in `Config::lists`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Allow(Vec<usize>);

/// `deny`: its lists, as their places in `Config::lists`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Deny {
    lists: Vec<usize>,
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

/// A request whose client a block's list holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Match {
    pub(crate) action: Action,
    /// The first list of the block, in the order written, that holds the client.
    pub(crate) list: Arc<str>,
}

impl Access {
    /// What `allow`, then `deny`, say of `client`; `lists` are those of the config the blocks come from.
    pub(crate) fn check(&self, lists: &[AddressSet], client: IpAddr) -> Option<Match> {
        let (action, list) = match list::first_holding(&self.allow.0, lists, client) {
            Some(list) => (Action::Allow, list),
            None => (
                if self.deny.log_only {
                    Action::WouldDeny
                } else {
                    Action::Deny
                },
                list::first_holding(&self.deny.lists, lists, client)?,
            ),
        };
        Some(Match {
            action,
            list: Arc::clone(&list.name),
        })
    }
}

impl Match {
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

/// `allow` as written: its lists are not yet looked up.
#[derive(Debug, Deserialize)]
#[serde(try_from = "RawAllow")]
pub(crate) struct WrittenAllow(Vec<String>);

/// `deny` as written: its lists are not yet looked up.
#[derive(Debug, Deserialize)]
#[serde(try_from = "RawDeny")]
pub(crate) struct WrittenDeny {
    lists: Vec<String>,
    log_only: bool,
}

#[derive(Debug, thiserror::Error)]
enum Fault {
    #[error("`lists` is an empty list; write `{{}}` for a block that matches nothing")]
    EmptyLists,
    #[error(
        "`deny` has `log_only` and no `lists`: it replaces the default whole and would match nothing"
    )]
    LogOnlyAlone,
}

/// Why a block names a list that is not there.
#[derive(Debug, thiserror::Error)]
#[error("`{block}`: {list}")]
pub(crate) struct Error {
    block: &'static str,
    list: UnknownList,
}

/// The blocks that the top level or an application sets, with their lists looked up.
#[derive(Debug)]
pub(crate) struct Blocks {
    allow: Option<Allow>,
    deny: Option<Deny>,
}

impl Blocks {
    pub(crate) fn resolve(
        allow: Option<&WrittenAllow>,
        deny: Option<&WrittenDeny>,
        lists: &[List],
    ) -> Result<Self, Error> {
        let find = |block, names| list::find(names, lists).map_err(|list| Error { block, list });
        Ok(Self {
            allow: allow
                .map(|allow| find("allow", &allow.0).map(Allow))
                .transpose()?,
            deny: deny
                .map(|deny| {
                    find("deny", &deny.lists).map(|lists| Deny {
                        lists,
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
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDeny {
    #[serde(default, deserialize_with = "present")]
    lists: Option<Many<String>>,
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
        names(raw.lists).map(Self)
    }
}

impl TryFrom<RawDeny> for WrittenDeny {
    type Error = Fault;

    fn try_from(raw: RawDeny) -> Result<Self, Fault> {
        if raw.lists.is_none() && raw.log_only.is_some() {
            return Err(Fault::LogOnlyAlone);
        }
        Ok(Self {
            lists: names(raw.lists)?,
            log_only: raw.log_only.unwrap_or_default(),
        })
    }
}
