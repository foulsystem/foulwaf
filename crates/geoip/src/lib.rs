// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reader of MaxMind DB files: the country or the autonomous system of an address (D234, D247).
//!
//! The format is `MaxMind-DB-spec.md` of `maxmind/MaxMind-DB` at `45a91564`, whose sections the comments name. The file
//! is outside data: every offset and size is checked, a lookup reads a bounded number of values, and it fails rather
//! than give part of a record. The crate does no I/O; the caller reads the file.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::indexing_slicing
    )
)]

mod decode;
mod error;
mod metadata;
#[cfg(test)]
mod tests;

use std::fmt::{self, Debug, Formatter};
use std::net::IpAddr;
use std::ops::Range;

use decode::Decoder;
pub use error::{FormatError, OpenError};
use metadata::Metadata;

/// What precedes the metadata; the last one in the file counts, since the data may hold the same bytes.
const MARKER: &[u8] = b"\xab\xcd\xefMaxMind.com";

/// The most the marker and the metadata take together.
const METADATA_BYTES: usize = 128 * 1024;

/// The zero bytes between the search tree and the data section (§ Data Section Separator).
const SEPARATOR: usize = 16;

/// The most an organisation takes: only the file would bound the time to check it, and the memory of who copies it.
const ORGANISATION_BYTES: usize = 1024;

/// An open database: the bytes of its file, and where their parts are.
pub struct Database {
    file: Vec<u8>,
    metadata: Metadata,
    data: Range<usize>,
    /// The record of the tree that the 96 zero bits before an IPv4 address lead to (§ IPv4 addresses in an IPv6 tree).
    ipv4_start: usize,
}

/// What a Country database says of an address; a field its record lacks is `None`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Country {
    /// `continent.code`.
    pub continent: Option<Code>,
    /// `country.iso_code`: where the address is.
    pub country: Option<Code>,
    /// `registered_country.iso_code`: where its holder registered it.
    pub registered_country: Option<Code>,
}

/// What an ASN database says of an address; a field its record lacks is `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AutonomousSystem<'database> {
    /// `autonomous_system_number`.
    pub number: Option<u32>,
    /// `autonomous_system_organization`, whole: who writes it cuts it (D219).
    pub organisation: Option<&'database str>,
}

/// The code of a continent or a country: two ASCII letters, in the case the file has them.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Code([u8; 2]);

impl Code {
    /// The code that `bytes` hold.
    ///
    /// # Errors
    ///
    /// When they are not two ASCII letters.
    pub fn new(bytes: &[u8]) -> Result<Self, FormatError> {
        match bytes {
            [first, second] if first.is_ascii_alphabetic() && second.is_ascii_alphabetic() => {
                Ok(Self([*first, *second]))
            }
            _ => Err(FormatError::Code),
        }
    }

    /// The code in upper case.
    #[must_use]
    pub fn to_ascii_uppercase(self) -> Self {
        Self(self.0.map(|letter| letter.to_ascii_uppercase()))
    }

    /// The two letters.
    #[must_use]
    pub fn as_str(&self) -> &str {
        str::from_utf8(&self.0).unwrap_or_default()
    }
}

impl Debug for Code {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Leaves out the bytes of the file.
impl Debug for Database {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Database")
            .field("database_type", &self.database_type())
            .field("build_epoch", &self.build_epoch())
            .finish_non_exhaustive()
    }
}

impl Database {
    /// Opens the database whose file holds `file`, which it keeps.
    ///
    /// # Errors
    ///
    /// When the metadata is absent or breaks the format, or when the search tree does not fit in the file. The data
    /// section is not read: a fault there is the error of the lookups that meet it.
    pub fn open(file: Vec<u8>) -> Result<Self, OpenError> {
        let searched = file.len().saturating_sub(METADATA_BYTES);
        let (before, tail) = file
            .split_at_checked(searched)
            .ok_or(OpenError::NoMetadata)?;
        let marker = tail
            .windows(MARKER.len())
            .rposition(|bytes| bytes == MARKER)
            .ok_or(OpenError::NoMetadata)?;
        let section = tail
            .get(marker.saturating_add(MARKER.len())..)
            .unwrap_or_default();
        let metadata = Metadata::read(section)?;
        let data_end = before.len().saturating_add(marker);
        let data_start = metadata
            .node_count
            .checked_mul(metadata.record_size.node_bytes())
            .and_then(|tree| tree.checked_add(SEPARATOR))
            .filter(|start| *start <= data_end)
            .ok_or(OpenError::TreeSize)?;
        let mut database = Self {
            file,
            metadata,
            data: data_start..data_end,
            ipv4_start: 0,
        };
        if database.metadata.ipv6 {
            database.ipv4_start = database.walk(0, 0, 96).map_err(|_| OpenError::TreeSize)?;
        }
        Ok(database)
    }

    /// The `database_type` of the metadata, as `GeoLite2-Country`.
    #[must_use]
    pub fn database_type(&self) -> &str {
        &self.metadata.database_type
    }

    /// When the database was built, in seconds since the Unix epoch; any number, as the file has it.
    #[must_use]
    pub fn build_epoch(&self) -> u64 {
        self.metadata.build_epoch
    }

    /// The country of `address`, or `None` when the database has no record of it.
    ///
    /// An IPv4-mapped IPv6 address is looked up as IPv4, as the lists do (D81), and an IPv6 address has no record in a
    /// database of IPv4 addresses.
    ///
    /// # Errors
    ///
    /// When the record, or the way to it, breaks the format; other addresses may still have an answer.
    pub fn country(&self, address: IpAddr) -> Result<Option<Country>, FormatError> {
        let Some(mut record) = self.record(address)? else {
            return Ok(None);
        };
        let mut found = Country::default();
        Decoder::new(self.data()).map(&mut record, |decoder, key, value| match key {
            b"continent" => code(decoder, value, b"code", &mut found.continent),
            b"country" => code(decoder, value, b"iso_code", &mut found.country),
            b"registered_country" => {
                code(decoder, value, b"iso_code", &mut found.registered_country)
            }
            _ => decoder.step_over(value),
        })?;
        Ok(Some(found))
    }

    /// The autonomous system of `address`, or `None` when the database has no record of it; the address is read as in
    /// [`country`](Self::country).
    ///
    /// # Errors
    ///
    /// As [`country`](Self::country).
    pub fn autonomous_system(
        &self,
        address: IpAddr,
    ) -> Result<Option<AutonomousSystem<'_>>, FormatError> {
        let Some(mut record) = self.record(address)? else {
            return Ok(None);
        };
        let mut number = None;
        let mut organisation = None;
        Decoder::new(self.data()).map(&mut record, |decoder, key, value| {
            match key {
                b"autonomous_system_number" => number = Some(decoder.unsigned(value)?),
                b"autonomous_system_organization" => organisation = Some(decoder.string(value)?),
                _ => decoder.step_over(value)?,
            }
            Ok::<_, FormatError>(())
        })?;
        Ok(Some(AutonomousSystem {
            number: number
                .map(u32::try_from)
                .transpose()
                .map_err(|_| FormatError::Integer)?,
            // Once, after the map: a hostile record may give the key again and again.
            organisation: organisation
                .map(|bytes| {
                    if bytes.len() > ORGANISATION_BYTES {
                        return Err(FormatError::Length);
                    }
                    str::from_utf8(bytes).map_err(|_| FormatError::Text)
                })
                .transpose()?,
        }))
    }

    fn data(&self) -> &[u8] {
        self.file.get(self.data.clone()).unwrap_or_default()
    }

    /// The data section from the record of `address` on (§ Search Lookup Algorithm).
    fn record(&self, address: IpAddr) -> Result<Option<&[u8]>, FormatError> {
        let end = match address.to_canonical() {
            IpAddr::V4(address) => {
                self.walk(self.ipv4_start, u128::from(address.to_bits()) << 96, 32)?
            }
            IpAddr::V6(address) if self.metadata.ipv6 => self.walk(0, address.to_bits(), 128)?,
            IpAddr::V6(_) => return Ok(None),
        };
        match end.checked_sub(self.metadata.node_count) {
            // Still a node: the tree is deeper than the address.
            None => Err(FormatError::Tree),
            Some(0) => Ok(None),
            Some(past) => past
                .checked_sub(SEPARATOR)
                .and_then(|offset| self.data().get(offset..))
                .filter(|record| !record.is_empty())
                .map(Some)
                .ok_or(FormatError::Tree),
        }
    }

    /// Follows the tree from the record `start` along the first `count` of `bits`, at most to the first record that is
    /// no node.
    fn walk(&self, start: usize, mut bits: u128, count: u32) -> Result<usize, FormatError> {
        let Metadata {
            node_count,
            record_size,
            ..
        } = self.metadata;
        let mut record = start;
        for _ in 0..count {
            if record >= node_count {
                break;
            }
            record = record
                .checked_mul(record_size.node_bytes())
                .and_then(|node| self.file.get(node..))
                .and_then(|node| record_size.record(node, bits >> 127 == 1))
                .ok_or(FormatError::Tree)?;
            bits <<= 1;
        }
        Ok(record)
    }
}

/// Reads the code under `name` in the map at `value`; if the key comes twice, the last one counts.
fn code<'file>(
    decoder: &mut Decoder<'file>,
    value: &mut &'file [u8],
    name: &[u8],
    found: &mut Option<Code>,
) -> Result<(), FormatError> {
    decoder.map(value, |decoder, key, value| {
        if key == name {
            *found = Some(Code::new(decoder.string(value)?)?);
            Ok(())
        } else {
            decoder.step_over(value)
        }
    })
}
