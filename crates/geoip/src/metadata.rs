// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The metadata of a file (`MaxMind-DB-spec.md` § Database Metadata).

use std::collections::HashSet;

use crate::OpenError;
use crate::decode::Decoder;
use crate::error::FormatError;

/// The keys the reader uses, checked.
pub(crate) struct Metadata {
    pub(crate) node_count: usize,
    pub(crate) record_size: RecordSize,
    /// Whether the search tree is of IPv6 addresses (`ip_version` 6).
    pub(crate) ipv6: bool,
    pub(crate) database_type: String,
    pub(crate) build_epoch: u64,
}

/// The bits of a record of the search tree; a node is two records.
#[derive(Clone, Copy, Debug)]
pub(crate) enum RecordSize {
    Bits24,
    Bits28,
    Bits32,
}

impl Metadata {
    /// Reads the map at the start of `section`, where its pointers count from.
    pub(crate) fn read(section: &[u8]) -> Result<Self, OpenError> {
        let mut node_count = None;
        let mut record_size = None;
        let mut ip_version = None;
        let mut database_type = None;
        let mut major_version = None;
        let mut build_epoch = None;
        let mut unknown_type = false;
        let mut keys = HashSet::new();
        Decoder::new(section).map(&mut { section }, |decoder, key, value| {
            if !keys.insert(key) {
                return Err(OpenError::RepeatedKey);
            }
            match key {
                b"node_count" => node_count = Some(decoder.unsigned(value)?),
                b"record_size" => record_size = Some(decoder.unsigned(value)?),
                b"ip_version" => ip_version = Some(decoder.unsigned(value)?),
                b"database_type" => database_type = Some(decoder.string(value)?),
                b"binary_format_major_version" => major_version = Some(decoder.unsigned(value)?),
                b"build_epoch" => build_epoch = Some(decoder.unsigned(value)?),
                b"description" => {
                    let mut languages = HashSet::new();
                    decoder.map(value, |decoder, language, text| {
                        if !languages.insert(language) {
                            return Err(OpenError::RepeatedKey);
                        }
                        Ok(decoder.step_over(text)?)
                    })?;
                }
                _ => match decoder.step_over(value) {
                    // A later version may define the type: the version is the better answer, once it is read.
                    Err(FormatError::UnknownType) => unknown_type = true,
                    stepped => stepped?,
                },
            }
            Ok(())
        })?;
        match required("binary_format_major_version", major_version)? {
            2 if unknown_type => return Err(FormatError::UnknownType.into()),
            2 => {}
            other => return Err(OpenError::Version(other)),
        }
        let database_type = required("database_type", database_type)?;
        Ok(Self {
            node_count: usize::try_from(required("node_count", node_count)?)
                .map_err(|_| OpenError::TreeSize)?,
            record_size: match required("record_size", record_size)? {
                24 => RecordSize::Bits24,
                28 => RecordSize::Bits28,
                32 => RecordSize::Bits32,
                other => return Err(OpenError::RecordSize(other)),
            },
            ipv6: match required("ip_version", ip_version)? {
                4 => false,
                6 => true,
                other => return Err(OpenError::IpVersion(other)),
            },
            database_type: str::from_utf8(database_type)
                .map_err(|_| FormatError::Text)?
                .to_owned(),
            build_epoch: required("build_epoch", build_epoch)?,
        })
    }
}

fn required<T>(key: &'static str, value: Option<T>) -> Result<T, OpenError> {
    value.ok_or(OpenError::MissingKey(key))
}

impl RecordSize {
    /// The bytes of a node.
    pub(crate) fn node_bytes(self) -> usize {
        match self {
            Self::Bits24 => 6,
            Self::Bits28 => 7,
            Self::Bits32 => 8,
        }
    }

    /// The right or the left record of the node that `node` starts with (§ Node Layout); `None` when it is cut.
    pub(crate) fn record(self, node: &[u8], right: bool) -> Option<usize> {
        let record = match (self, node, right) {
            (Self::Bits24, [a, b, c, ..], false) | (Self::Bits24, [_, _, _, a, b, c, ..], true) => {
                [0, *a, *b, *c]
            }
            (Self::Bits28, [a, b, c, high, ..], false) => [high >> 4, *a, *b, *c],
            (Self::Bits28, [_, _, _, high, a, b, c, ..], true) => [high & 0b1111, *a, *b, *c],
            (Self::Bits32, [a, b, c, d, ..], false)
            | (Self::Bits32, [_, _, _, _, a, b, c, d, ..], true) => [*a, *b, *c, *d],
            _ => return None,
        };
        usize::try_from(u32::from_be_bytes(record)).ok()
    }
}
