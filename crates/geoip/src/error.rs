// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Why a file is refused, and why a lookup fails.

use std::error::Error;
use std::fmt::{self, Display, Formatter};

/// Why [`Database::open`](crate::Database::open) refuses a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// The last 128 KiB hold no metadata marker: the file is not a MaxMind DB, or it is cut.
    NoMetadata,
    /// The metadata breaks the format.
    Metadata(FormatError),
    /// The metadata lacks this key.
    MissingKey(&'static str),
    /// The metadata, or its `description`, gives a key twice.
    RepeatedKey,
    /// A `binary_format_major_version` other than 2.
    Version(u64),
    /// A `record_size` other than 24, 28 and 32.
    RecordSize(u64),
    /// An `ip_version` other than 4 and 6.
    IpVersion(u64),
    /// The search tree of `node_count` nodes and its separator do not fit before the metadata.
    TreeSize,
}

impl Display for OpenError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoMetadata => formatter.write_str("no MaxMind DB metadata in the file"),
            Self::Metadata(error) => write!(formatter, "the metadata: {error}"),
            Self::MissingKey(key) => write!(formatter, "the metadata has no `{key}`"),
            Self::RepeatedKey => formatter.write_str("the metadata gives a key twice"),
            Self::Version(version) => write!(formatter, "format version {version}, not 2"),
            Self::RecordSize(size) => write!(formatter, "`record_size` {size}, not 24, 28 or 32"),
            Self::IpVersion(version) => write!(formatter, "`ip_version` {version}, not 4 or 6"),
            Self::TreeSize => formatter.write_str("the search tree does not fit in the file"),
        }
    }
}

impl Error for OpenError {}

impl From<FormatError> for OpenError {
    fn from(error: FormatError) -> Self {
        Self::Metadata(error)
    }
}

/// What is wrong with a value of the file, or with the path to it: the error of a lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// The search tree does not end on a record of the data section.
    Tree,
    /// A value or a pointer passes the end of its section.
    Truncated,
    /// A pointer to a pointer.
    PointerToPointer,
    /// A type the format does not define, or has retired.
    UnknownType,
    /// A value of another type than its place asks for.
    UnexpectedType,
    /// An integer wider than its type, or than what it stands for.
    Integer,
    /// A continent or country code that is not two ASCII letters.
    Code,
    /// A text that is not UTF-8.
    Text,
    /// An organisation of more than 1,024 bytes.
    Length,
    /// More values than a real record holds.
    Budget,
}

impl Display for FormatError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Tree => "the search tree is corrupt",
            Self::Truncated => "a value passes the end of its section",
            Self::PointerToPointer => "a pointer to a pointer",
            Self::UnknownType => "a value of an unknown type",
            Self::UnexpectedType => "a value of an unexpected type",
            Self::Integer => "an integer out of range",
            Self::Code => "a code that is not two letters",
            Self::Text => "a text that is not UTF-8",
            Self::Length => "an organisation too long",
            Self::Budget => "too many values",
        })
    }
}

impl Error for FormatError {}
