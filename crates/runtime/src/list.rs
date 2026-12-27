//! Lists: named sets of addresses and ranges, each the union of its sources (D81, D242).
//!
//! A [`List`] is what the config says; a load reads its files into an [`AddressSet`], which a request searches without
//! a lock or an allocation.

use std::collections::HashSet;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::address::Cidr;
use crate::config::Reader;
use crate::loader::{LoadError, Warning};

#[cfg(test)]
mod tests;

/// A list as the config writes it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(try_from = "RawList")]
pub struct List {
    /// `name`: unique and not empty; it labels the audit record and the metrics.
    pub name: String,
    sources: Vec<Source>,
    min_prefix: MinPrefix,
}

/// A file of addresses.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(try_from = "RawSource")]
struct Source {
    /// `file`, as written: it labels the metrics. A relative one is relative to the directory of the config file.
    file: String,
    format: Format,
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

/// The shortest prefixes a list takes: a broader entry is refused.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
struct MinPrefix {
    ipv4: u8,
    ipv6: u8,
}

impl Default for MinPrefix {
    fn default() -> Self {
        Self { ipv4: 8, ipv6: 29 }
    }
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
    #[error("`file` {0:?} is given twice")]
    RepeatedFile(String),
    #[error("`min_prefix` is over 32 for `ipv4` or 128 for `ipv6`")]
    MinPrefix,
}

/// Why a source is refused.
#[derive(Debug, thiserror::Error)]
enum SourceFault {
    #[error("`file` is an empty path")]
    EmptyFile,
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
    /// Reads and merges the sources. `dir` is the directory of the config file, and `read` supplies the files, so that
    /// a fuzz target reads no disk. An entry that is no address or range, or that `min_prefix` finds too broad, is left
    /// out and counted.
    ///
    /// # Errors
    ///
    /// Returns [`LoadError::List`] for the first file `read` fails on.
    pub fn build(&self, dir: &Path, read: &Reader<'_>) -> Result<AddressSet, LoadError> {
        let started = Instant::now();
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut sources = Vec::with_capacity(self.sources.len());
        for source in &self.sources {
            let path = dir.join(&source.file);
            let bytes = read(&path).map_err(|error| LoadError::List {
                list: self.name.clone(),
                path,
                source: error,
            })?;
            let mut filled = Filled {
                file: Arc::from(source.file.as_str()),
                entries: 0,
                invalid: 0,
                too_broad: 0,
            };
            // A byte order mark would hide the first entry.
            let content = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
            for line in content.split(|&byte| byte == b'\n') {
                match source.format.read(line) {
                    Line::Blank => {}
                    Line::Invalid => filled.invalid += 1,
                    Line::Entry(range) if self.min_prefix.refuses(range) => filled.too_broad += 1,
                    Line::Entry(range) => {
                        filled.entries += 1;
                        // The host bits of `network` are 0: the sum is the last address and does not overflow.
                        match range {
                            Cidr::V4 { network, mask } => v4.push((network, network + !mask)),
                            Cidr::V6 { network, mask } => v6.push((network, network + !mask)),
                        }
                    }
                }
            }
            sources.push(filled);
        }
        Ok(AddressSet {
            name: Arc::from(self.name.as_str()),
            v4: Ranges::merged(v4),
            v6: Ranges::merged(v6),
            sources,
            took: started.elapsed(),
        })
    }
}

/// What a line of a file holds.
enum Line {
    /// No entry.
    Blank,
    /// No address or range.
    Invalid,
    Entry(Cidr),
}

impl Format {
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

impl MinPrefix {
    fn refuses(self, range: Cidr) -> bool {
        match range {
            Cidr::V4 { mask, .. } => mask.count_ones() < u32::from(self.ipv4),
            Cidr::V6 { mask, .. } => mask.count_ones() < u32::from(self.ipv6),
        }
    }
}

/// A list as a load built it: what it holds, and what its sources gave.
#[derive(Debug)]
pub struct AddressSet {
    pub(crate) name: Arc<str>,
    v4: Ranges<u32>,
    v6: Ranges<u128>,
    pub(crate) sources: Vec<Filled>,
    /// The time to read, parse and merge the sources.
    pub(crate) took: Duration,
}

/// What a source gave a list.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Filled {
    /// `file`, as written.
    pub(crate) file: Arc<str>,
    /// The entries taken, before the merge.
    pub(crate) entries: u32,
    /// The entries left out because they are no address or range.
    pub(crate) invalid: u32,
    /// The entries left out because `min_prefix` refuses them.
    pub(crate) too_broad: u32,
}

impl AddressSet {
    /// A warning for each source that has entries the list does not hold, or that gives it none.
    pub(crate) fn warnings(&self) -> impl Iterator<Item = Warning> {
        self.sources
            .iter()
            .filter(|source| source.entries == 0 || source.invalid > 0 || source.too_broad > 0)
            .map(|source| Warning::ListSource {
                list: self.name.to_string(),
                file: source.file.to_string(),
                entries: source.entries,
                invalid: source.invalid,
                too_broad: source.too_broad,
            })
    }

    /// Whether `address` is in the list; an IPv4-mapped IPv6 address is the IPv4 one (D81).
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        match address.to_canonical() {
            IpAddr::V4(address) => self.v4.contains(u32::from(address)),
            IpAddr::V6(address) => self.v6.contains(u128::from(address)),
        }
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

/// Ranges of numbers, ends included: sorted and disjoint.
#[derive(Debug, PartialEq, Eq)]
struct Ranges<T>(Box<[(T, T)]>);

impl<T: Copy + Ord> Ranges<T> {
    fn merged(mut ranges: Vec<(T, T)>) -> Self {
        ranges.sort_unstable();
        // `dedup_by` hands the later range first, and drops it when it was merged into the earlier one.
        ranges.dedup_by(|(start, end), (_, kept_end)| {
            let overlaps = *start <= *kept_end;
            if overlaps {
                *kept_end = (*kept_end).max(*end);
            }
            overlaps
        });
        Self(ranges.into_boxed_slice())
    }

    fn contains(&self, number: T) -> bool {
        let started = self.0.partition_point(|&(start, _)| start <= number);
        self.0[..started]
            .last()
            .is_some_and(|&(_, end)| number <= end)
    }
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
    file: String,
    #[serde(default)]
    format: RawFormat,
    field: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum RawFormat {
    #[default]
    Text,
    Jsonl,
}

impl TryFrom<RawList> for List {
    type Error = Error;

    fn try_from(raw: RawList) -> Result<Self, Error> {
        let mut files = HashSet::new();
        let repeated = raw
            .sources
            .iter()
            .find(|source| !files.insert(source.file.as_str()));
        let fault = if raw.name.is_empty() {
            Some(Fault::EmptyName)
        } else if raw.sources.is_empty() {
            Some(Fault::NoSource)
        } else if raw.min_prefix.ipv4 > 32 || raw.min_prefix.ipv6 > 128 {
            Some(Fault::MinPrefix)
        } else {
            repeated.map(|source| Fault::RepeatedFile(source.file.clone()))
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
        if raw.file.is_empty() {
            return Err(SourceFault::EmptyFile);
        }
        let format = match (raw.format, raw.field) {
            (RawFormat::Text, None) => Format::Text,
            (RawFormat::Text, Some(_)) => return Err(SourceFault::FieldOfText),
            (RawFormat::Jsonl, Some(field)) => Format::Jsonl { field },
            (RawFormat::Jsonl, None) => return Err(SourceFault::MissingField),
        };
        Ok(Self {
            file: raw.file,
            format,
        })
    }
}
