// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Lists: named sets of addresses and ranges, each the union of its sources (D81, D242).
//!
//! A [`List`] is what the config says; a load reads its files into an [`AddressSet`], which a request searches without
//! a lock or an allocation. Each `http` source is a [`Feed`] of the set, which `fetch` fills on its own (D243), and a
//! `crowdsec` source is its `Lapi`, which `bans` does (D256).

use std::collections::HashSet;
use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU64;
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use foulwaf_address::{Addresses, Cidr, Entries, MinPrefix};
use serde::Deserialize;
use serde_json::{Map, Value};

#[cfg(feature = "crowdsec")]
use crate::bans::{self, Lapi};
use crate::config::{Interval, Reader};
use crate::loader::{LoadError, Warning};

#[cfg(test)]
mod tests;

/// The default `interval` of an `http` source (D81).
const DEFAULT_INTERVAL: Duration = Duration::from_hours(1);

/// The bounds of `interval` (D243): under the lower, a typo hammers the provider; the upper is a week.
const INTERVAL_RANGE: RangeInclusive<Duration> = Duration::from_mins(1)..=Duration::from_hours(168);

/// The default `max_bytes` of an `http` source, 32 MiB (D81).
const DEFAULT_MAX_BYTES: NonZeroU64 = NonZeroU64::MIN.saturating_add((32 << 20) - 1);

/// A list as the config writes it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(try_from = "RawList")]
pub struct List {
    /// `name`: unique and not empty; it labels the audit record and the metrics.
    pub name: String,
    sources: Vec<Source>,
    min_prefix: MinPrefix,
}

/// Where addresses come from, and how they are written.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(try_from = "RawSource")]
struct Source {
    origin: Origin,
    /// The default for a `crowdsec` source, which has none.
    format: Format,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Origin {
    /// `file`, as written: it labels the metrics. A relative one is relative to the directory of the config file.
    File(String),
    Http(Http),
    #[cfg(feature = "crowdsec")]
    Crowdsec(bans::Source),
}

impl Source {
    /// The `source` of the metrics and the logs.
    fn label(&self) -> &str {
        match &self.origin {
            Origin::File(file) => file,
            Origin::Http(http) => &http.url.label,
            #[cfg(feature = "crowdsec")]
            Origin::Crowdsec(source) => &source.url,
        }
    }

    fn is_crowdsec(&self) -> bool {
        match self.origin {
            Origin::File(_) | Origin::Http(_) => false,
            #[cfg(feature = "crowdsec")]
            Origin::Crowdsec(_) => true,
        }
    }
}

/// What an `http` source downloads, and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Http {
    pub(crate) url: Url,
    pub(crate) interval: Duration,
    /// The largest body taken.
    pub(crate) max_bytes: NonZeroU64,
    /// The PEM file of the only certificates trusted, in place of the public roots; relative as `file` is.
    ca_file: Option<String>,
}

/// An `https` URL without userinfo or fragment. Its query string may hold a secret, so only its label is ever printed.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Url {
    full: String,
    /// The URL without its query string.
    pub(crate) label: Arc<str>,
}

impl fmt::Debug for Url {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.label.fmt(f)
    }
}

impl Url {
    fn parse(full: String) -> Result<Self, SourceFault> {
        let rest = full.strip_prefix("https://").ok_or(SourceFault::NotHttps)?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.contains('@') {
            return Err(SourceFault::UserInfo);
        }
        if full.contains('#') {
            return Err(SourceFault::Fragment);
        }
        // The last colon of an IPv6 address without a port is inside its brackets.
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.ends_with(']') => (host, Some(port)),
            _ => (authority, None),
        };
        if host.is_empty()
            || port.is_some_and(|port| port.parse::<u16>().is_err())
            || !full.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err(SourceFault::Url);
        }
        let label = Arc::from(full.split('?').next().unwrap_or_default());
        Ok(Self { full, label })
    }

    /// The whole URL, its query string included: for the request, never for an output.
    #[cfg(feature = "lists-http")]
    pub(crate) fn full(&self) -> &str {
        &self.full
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Format {
    /// An address or a range a line, its first word; `#` and `;` start a comment. A second word that is an address too,
    /// or starts with `/`, makes the line invalid.
    Text,
    /// A JSON object a line, the address or the range at the key `field`; one without the key, as a feed's line of
    /// metadata, is no entry.
    Jsonl { field: String },
}

/// Why a list is refused, with the list at fault.
#[derive(Debug, thiserror::Error)]
#[error("list {list:?}: {fault}")]
pub(crate) struct Error {
    list: String,
    fault: Fault,
}

#[derive(Debug, thiserror::Error)]
enum Fault {
    #[error("empty `name`")]
    EmptyName,
    #[error("defined twice")]
    Duplicate,
    #[error("`sources` is an empty list")]
    NoSource,
    #[error(
        "two sources have the label {0:?} in the metrics: a `file` as written, a URL without its query string"
    )]
    RepeatedSource(String),
    #[error("two `crowdsec` sources: a list takes one, so give each LAPI a list of its own")]
    RepeatedCrowdsec,
    #[error("`min_prefix` is over 32 for `ipv4` or 128 for `ipv6`")]
    MinPrefix,
}

/// Why a source is refused. None quotes the URL, which may hold a secret.
#[derive(Debug, thiserror::Error)]
enum SourceFault {
    #[error("a source has one of `file`, `http` and `crowdsec`")]
    Origin,
    #[error("`file` is an empty path")]
    EmptyFile,
    #[error(
        "`max_bytes` and `ca_file` are for `http`, and `interval` is for `http` and `crowdsec`"
    )]
    KeyOfHttp,
    #[error("`api_key_file` and `full_interval` are for `crowdsec`")]
    KeyOfCrowdsec,
    #[error("`format` and `field` are for `file` and `http`")]
    FormatOfCrowdsec,
    #[cfg(feature = "crowdsec")]
    #[error(transparent)]
    Crowdsec(#[from] bans::Fault),
    #[cfg(not(feature = "crowdsec"))]
    #[error("this build has no `crowdsec` source: it needs the cargo feature `crowdsec`")]
    NoCrowdsec,
    #[error("`http` takes an `https://` URL")]
    NotHttps,
    #[error("the URL of `http` has a user or a password, which is not supported")]
    UserInfo,
    #[error("the URL of `http` has a fragment, which is never sent: write `#` as `%23`")]
    Fragment,
    #[error("the URL of `http` is not valid: expected https://host[:port]/path, in ASCII")]
    Url,
    #[error("`interval` is not between 1m and 168h")]
    Interval,
    #[error("`ca_file` is an empty path")]
    EmptyCaFile,
    #[error("`format: jsonl` needs `field`, the key that holds the address")]
    MissingField,
    #[error("`field` is for `format: jsonl`")]
    FieldOfText,
}

/// Checks what the lists of a config must satisfy together: no name twice.
pub(crate) fn check(lists: &[List]) -> Result<(), Error> {
    let mut names = HashSet::new();
    match lists.iter().find(|list| !names.insert(list.name.as_str())) {
        Some(list) => Err(Error {
            list: list.name.clone(),
            fault: Fault::Duplicate,
        }),
        None => Ok(()),
    }
}

/// The places among `lists` of the lists `names` names, in the order of `names`; the first name of no list otherwise.
pub(crate) fn find(names: &[String], lists: &[List]) -> Result<Vec<usize>, UnknownList> {
    names
        .iter()
        .map(|name| {
            lists
                .iter()
                .position(|list| list.name == *name)
                .ok_or_else(|| UnknownList(name.clone()))
        })
        .collect()
}

#[derive(Debug, thiserror::Error)]
#[error("list {0:?} is not among `lists`")]
pub(crate) struct UnknownList(String);

impl List {
    /// Reads and merges the files, and sets up the `http` and `crowdsec` sources, empty. `dir` is the directory of the
    /// config file, and `read` supplies the files, so that a fuzz target reads no disk. An entry that is no address or
    /// range, or that `min_prefix` finds too broad, is left out and counted.
    ///
    /// # Errors
    ///
    /// Returns [`LoadError::List`] for the first file `read` fails on, and [`LoadError::ListSource`] for an `http`
    /// source when the build has none, or a `crowdsec` source without a key that can be used.
    pub fn build(&self, dir: &Path, read: &Reader<'_>) -> Result<AddressSet, LoadError> {
        let started = Instant::now();
        let name: Arc<str> = Arc::from(self.name.as_str());
        let read_file = |file: &String| {
            let path = dir.join(file);
            read(&path).map_err(|error| LoadError::List {
                list: self.name.clone(),
                path,
                source: error,
            })
        };
        let mut entries = Entries::default();
        let mut sources = Vec::new();
        let mut feeds = Vec::new();
        #[cfg(feature = "crowdsec")]
        let mut lapi = None;
        for Source { origin, format } in &self.sources {
            match origin {
                Origin::File(file) => {
                    let label = Arc::from(file.as_str());
                    sources.push(format.fill(
                        &mut entries,
                        label,
                        self.min_prefix,
                        &read_file(file)?,
                    ));
                }
                Origin::Http(http) => {
                    if !cfg!(feature = "lists-http") {
                        return Err(LoadError::ListSource {
                            list: self.name.clone(),
                            label: http.url.label.to_string(),
                            reason: "this build has no `http` source: it needs the cargo feature `lists-http`"
                                .to_owned(),
                        });
                    }
                    feeds.push(Arc::new(Feed::new(Download {
                        list: Arc::clone(&name),
                        min_prefix: self.min_prefix,
                        format: format.clone(),
                        ca: http.ca_file.as_ref().map(read_file).transpose()?,
                        http: http.clone(),
                    })));
                }
                #[cfg(feature = "crowdsec")]
                Origin::Crowdsec(source) => {
                    let loaded = source.load(self.min_prefix, dir, read);
                    lapi = Some(loaded.map_err(|reason| LoadError::ListSource {
                        list: self.name.clone(),
                        label: source.url.to_string(),
                        reason,
                    })?);
                }
            }
        }
        Ok(AddressSet {
            name,
            files: entries.merged(),
            sources,
            feeds,
            #[cfg(feature = "crowdsec")]
            lapi,
            took: started.elapsed(),
        })
    }
}

/// What a line of a source holds.
enum Line {
    /// No entry.
    Blank,
    /// No address or range.
    Invalid,
    Entry(Cidr),
}

impl Format {
    /// Adds the entries of `content` to `entries`, and says what it gave, as the source `label`.
    fn fill(
        &self,
        entries: &mut Entries,
        label: Arc<str>,
        min_prefix: MinPrefix,
        content: &[u8],
    ) -> Filled {
        let mut filled = Filled {
            source: label,
            entries: 0,
            invalid: 0,
            too_broad: 0,
        };
        // A byte order mark would hide the first entry.
        let content = content.strip_prefix(b"\xef\xbb\xbf").unwrap_or(content);
        for line in content.split(|&byte| byte == b'\n') {
            match self.read(line) {
                Line::Blank => {}
                Line::Invalid => filled.invalid += 1,
                Line::Entry(range) if min_prefix.refuses(range) => filled.too_broad += 1,
                Line::Entry(range) => {
                    filled.entries += 1;
                    entries.push(range);
                }
            }
        }
        filled
    }

    fn read(&self, line: &[u8]) -> Line {
        let entry = match self {
            Self::Text => {
                let parse = |word| std::str::from_utf8(word).ok().and_then(Cidr::parse);
                let mut words = line
                    .split(|byte| matches!(byte, b'#' | b';'))
                    .next()
                    .unwrap_or_default()
                    .split(u8::is_ascii_whitespace)
                    .filter(|word| !word.is_empty());
                let Some(first) = words.next() else {
                    return Line::Blank;
                };
                match words.next() {
                    // `192.0.2.0 /24`, or a first and a last address: the first word alone is not what is meant.
                    Some(second) if second.starts_with(b"/") || parse(second).is_some() => None,
                    _ => parse(first),
                }
            }
            Self::Jsonl { field } => {
                if line.trim_ascii().is_empty() {
                    return Line::Blank;
                }
                match serde_json::from_slice::<Map<String, Value>>(line) {
                    Ok(object) => match object.get(field) {
                        None => return Line::Blank,
                        Some(value) => value.as_str().and_then(Cidr::parse),
                    },
                    Err(_) => None,
                }
            }
        };
        entry.map_or(Line::Invalid, Line::Entry)
    }
}

/// A list as a load built it: what its files hold and gave, and its other sources.
#[derive(Debug)]
pub struct AddressSet {
    pub(crate) name: Arc<str>,
    files: Addresses,
    /// What each file gave.
    pub(crate) sources: Vec<Filled>,
    /// The `http` sources, each with addresses of its own, so that one changes alone.
    pub(crate) feeds: Vec<Arc<Feed>>,
    /// The `crowdsec` source.
    #[cfg(feature = "crowdsec")]
    pub(crate) lapi: Option<Lapi>,
    /// The time to read, parse and merge the files.
    pub(crate) took: Duration,
}

/// An `http` source of a list, and what its last good download gave. A reload that leaves the source as it is keeps the
/// feed; one that changes it makes another, see [`AddressSet::keep_feeds`].
#[derive(Debug)]
pub(crate) struct Feed {
    pub(crate) download: Download,
    pub(crate) held: ArcSwap<Held>,
    /// When a download last succeeded, in Unix seconds; 0 before the first.
    pub(crate) last_success: AtomicU64,
}

/// All that decides what a feed holds: two feeds are the same source when theirs are equal.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Download {
    pub(crate) list: Arc<str>,
    min_prefix: MinPrefix,
    format: Format,
    /// The content of `ca_file`.
    pub(crate) ca: Option<Vec<u8>>,
    pub(crate) http: Http,
}

/// What a download gave.
#[derive(Debug)]
pub(crate) struct Held {
    addresses: Addresses,
    pub(crate) filled: Filled,
}

impl Feed {
    fn new(download: Download) -> Self {
        Self {
            held: ArcSwap::from_pointee(download.read(b"")),
            download,
            last_success: AtomicU64::new(0),
        }
    }
}

impl Download {
    /// Whether a body gives both the same addresses.
    fn reads_as(&self, other: &Self) -> bool {
        self.list == other.list
            && self.min_prefix == other.min_prefix
            && self.format == other.format
            && self.http.url == other.http.url
    }

    /// What the body `content` gives.
    pub(crate) fn read(&self, content: &[u8]) -> Held {
        let mut entries = Entries::default();
        let label = Arc::clone(&self.http.url.label);
        let filled = self
            .format
            .fill(&mut entries, label, self.min_prefix, content);
        Held {
            addresses: entries.merged(),
            filled,
        }
    }
}

/// What a source gave a list.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Filled {
    /// Its label: a `file` as written, a URL without its query string.
    pub(crate) source: Arc<str>,
    /// The entries taken, before the merge.
    pub(crate) entries: u32,
    /// The entries left out because they are no address or range.
    pub(crate) invalid: u32,
    /// The entries left out because `min_prefix` refuses them.
    pub(crate) too_broad: u32,
}

impl AddressSet {
    /// Replaces each feed by the one of `active`, the lists in force, that is the same source. A feed that differs only
    /// in how it is downloaded stays, and starts with the addresses of the active one (D243).
    pub(crate) fn keep_feeds(&mut self, active: &[Self]) {
        for feed in &mut self.feeds {
            let mut feeds = active.iter().flat_map(|list| &list.feeds);
            let Some(known) = feeds.find(|known| known.download.reads_as(&feed.download)) else {
                continue;
            };
            if known.download == feed.download {
                *feed = Arc::clone(known);
            } else {
                // The time first, as a download stores it last: it is never later than that of the addresses.
                let last_success = known.last_success.load(Ordering::Relaxed);
                feed.last_success.store(last_success, Ordering::Relaxed);
                feed.held.store(known.held.load_full());
            }
        }
    }

    /// A warning for each file that has entries the list does not hold, or that gives it none.
    pub(crate) fn warnings(&self) -> impl Iterator<Item = Warning> {
        self.sources
            .iter()
            .filter(|source| source.entries == 0 || source.invalid > 0 || source.too_broad > 0)
            .map(|source| Warning::ListSource {
                list: self.name.to_string(),
                file: source.source.to_string(),
                entries: source.entries,
                invalid: source.invalid,
                too_broad: source.too_broad,
            })
    }

    /// Whether `address` is in the list; an IPv4-mapped IPv6 address is the IPv4 one (D81).
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        #[cfg(feature = "crowdsec")]
        if self
            .lapi
            .as_ref()
            .is_some_and(|lapi| lapi.bans.contains(address))
        {
            return true;
        }
        self.files.contains(address)
            || self
                .feeds
                .iter()
                .any(|feed| feed.held.load().addresses.contains(address))
    }
}

/// The first of the `chosen` places of `lists`, in their order, whose list holds `address`.
pub(crate) fn first_holding<'lists>(
    chosen: &[usize],
    lists: &'lists [AddressSet],
    address: IpAddr,
) -> Option<&'lists AddressSet> {
    chosen
        .iter()
        .filter_map(|&place| lists.get(place))
        .find(|list| list.contains(address))
}

// ---------------------------------------------------------------------------------------------------------------
// The file: what is written, then what it means.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawList {
    name: String,
    sources: Vec<Source>,
    #[serde(default)]
    min_prefix: MinPrefix,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSource {
    file: Option<String>,
    http: Option<String>,
    crowdsec: Option<String>,
    api_key_file: Option<String>,
    interval: Option<Interval>,
    full_interval: Option<Interval>,
    max_bytes: Option<NonZeroU64>,
    ca_file: Option<String>,
    format: Option<RawFormat>,
    field: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawFormat {
    Text,
    Jsonl,
}

impl TryFrom<RawList> for List {
    type Error = Error;

    fn try_from(raw: RawList) -> Result<Self, Error> {
        let mut labels = HashSet::new();
        let repeated = raw
            .sources
            .iter()
            .find(|source| !labels.insert(source.label()));
        let fault = if raw.name.is_empty() {
            Some(Fault::EmptyName)
        } else if raw.sources.is_empty() {
            Some(Fault::NoSource)
        } else if raw.min_prefix.ipv4 > 32 || raw.min_prefix.ipv6 > 128 {
            Some(Fault::MinPrefix)
        } else if raw.sources.iter().filter(|of| of.is_crowdsec()).count() > 1 {
            Some(Fault::RepeatedCrowdsec)
        } else {
            repeated.map(|source| Fault::RepeatedSource(source.label().to_owned()))
        };
        match fault {
            Some(fault) => Err(Error {
                list: raw.name,
                fault,
            }),
            None => Ok(Self {
                name: raw.name,
                sources: raw.sources,
                min_prefix: raw.min_prefix,
            }),
        }
    }
}

impl TryFrom<RawSource> for Source {
    type Error = SourceFault;

    fn try_from(raw: RawSource) -> Result<Self, SourceFault> {
        let of_http = raw.max_bytes.is_some() || raw.ca_file.is_some();
        let of_crowdsec = raw.api_key_file.is_some() || raw.full_interval.is_some();
        let origin = match (raw.file, raw.http, raw.crowdsec) {
            (Some(file), None, None) if file.is_empty() => return Err(SourceFault::EmptyFile),
            (Some(_), None, None) if of_http || raw.interval.is_some() => {
                return Err(SourceFault::KeyOfHttp);
            }
            (Some(_), None, None) | (None, Some(_), None) if of_crowdsec => {
                return Err(SourceFault::KeyOfCrowdsec);
            }
            (Some(file), None, None) => Origin::File(file),
            (None, None, Some(_)) if of_http => return Err(SourceFault::KeyOfHttp),
            (None, None, Some(_)) if raw.format.is_some() || raw.field.is_some() => {
                return Err(SourceFault::FormatOfCrowdsec);
            }
            (None, None, Some(url)) => {
                #[cfg(feature = "crowdsec")]
                {
                    let interval = raw.interval.map(|interval| interval.0);
                    let full = raw.full_interval.map(|interval| interval.0);
                    Origin::Crowdsec(bans::Source::new(url, raw.api_key_file, interval, full)?)
                }
                #[cfg(not(feature = "crowdsec"))]
                {
                    drop(url);
                    return Err(SourceFault::NoCrowdsec);
                }
            }
            (None, Some(url), None) => {
                let interval = raw.interval.map_or(DEFAULT_INTERVAL, |interval| interval.0);
                if !INTERVAL_RANGE.contains(&interval) {
                    return Err(SourceFault::Interval);
                }
                if raw.ca_file.as_ref().is_some_and(String::is_empty) {
                    return Err(SourceFault::EmptyCaFile);
                }
                Origin::Http(Http {
                    url: Url::parse(url)?,
                    interval,
                    max_bytes: raw.max_bytes.unwrap_or(DEFAULT_MAX_BYTES),
                    ca_file: raw.ca_file,
                })
            }
            _ => return Err(SourceFault::Origin),
        };
        let format = match (raw.format.unwrap_or(RawFormat::Text), raw.field) {
            (RawFormat::Text, None) => Format::Text,
            (RawFormat::Text, Some(_)) => return Err(SourceFault::FieldOfText),
            (RawFormat::Jsonl, Some(field)) => Format::Jsonl { field },
            (RawFormat::Jsonl, None) => return Err(SourceFault::MissingField),
        };
        Ok(Self { origin, format })
    }
}
