// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Addresses and ranges, as a route (D239), a list (D242) and a CrowdSec decision (D253) write them, and the merged set
//! of them that a list is searched in.

use std::net::IpAddr;

use serde::Deserialize;

#[cfg(test)]
mod tests;

/// An address range, with IPv4-mapped addresses read as IPv4 on both sides (D81). Only [`Cidr::parse`] makes one, so the
/// bits of its first address after the prefix are 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cidr {
    /// A range of IPv4.
    #[non_exhaustive]
    V4 {
        /// The first address.
        network: u32,
        /// The bits of the prefix.
        mask: u32,
    },
    /// A range of IPv6.
    #[non_exhaustive]
    V6 {
        /// The first address.
        network: u128,
        /// The bits of the prefix.
        mask: u128,
    },
}

impl Cidr {
    /// An address, which is a /32 or a /128, or a range; bits after the prefix are cleared. `None` for another text.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix))
                if !prefix.is_empty() && prefix.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                (address, Some(prefix.parse::<u8>().ok()?))
            }
            Some(_) => return None,
            None => (text, None),
        };
        let address: IpAddr = address.parse().ok()?;
        // A range inside `::ffff:0:0/96` is a range of IPv4; a wider one stays a range of IPv6 (D226).
        let (address, prefix) = match address {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) if prefix.is_none_or(|prefix| prefix >= 96) => {
                    (IpAddr::V4(v4), prefix.map(|prefix| prefix - 96))
                }
                _ => (address, prefix),
            },
            IpAddr::V4(_) => (address, prefix),
        };
        match address {
            IpAddr::V4(address) => {
                let width = prefix.unwrap_or(32);
                if width > 32 {
                    return None;
                }
                let mask = u32::MAX.checked_shl(32 - u32::from(width)).unwrap_or(0);
                Some(Self::V4 {
                    network: u32::from(address) & mask,
                    mask,
                })
            }
            IpAddr::V6(address) => {
                let width = prefix.unwrap_or(128);
                if width > 128 {
                    return None;
                }
                let mask = u128::MAX.checked_shl(128 - u32::from(width)).unwrap_or(0);
                Some(Self::V6 {
                    network: u128::from(address) & mask,
                    mask,
                })
            }
        }
    }

    /// Whether the range holds `address`; an IPv4-mapped IPv6 address is the IPv4 one.
    #[must_use]
    pub fn contains(self, address: IpAddr) -> bool {
        match (self, address.to_canonical()) {
            (Self::V4 { network, mask }, IpAddr::V4(address)) => {
                u32::from(address) & mask == network
            }
            (Self::V6 { network, mask }, IpAddr::V6(address)) => {
                u128::from(address) & mask == network
            }
            _ => false,
        }
    }
}

/// The shortest prefixes a list takes: a broader entry is refused.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, default)]
pub struct MinPrefix {
    /// Of a range of IPv4.
    pub ipv4: u8,
    /// Of a range of IPv6.
    pub ipv6: u8,
}

impl Default for MinPrefix {
    fn default() -> Self {
        Self { ipv4: 8, ipv6: 29 }
    }
}

impl MinPrefix {
    /// Whether `range` is broader than the list takes.
    #[must_use]
    pub fn refuses(self, range: Cidr) -> bool {
        match range {
            Cidr::V4 { mask, .. } => mask.count_ones() < u32::from(self.ipv4),
            Cidr::V6 { mask, .. } => mask.count_ones() < u32::from(self.ipv6),
        }
    }
}

/// Ranges, before they are merged.
#[derive(Debug, Default)]
pub struct Entries {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl Entries {
    /// Adds `range`.
    pub fn push(&mut self, range: Cidr) {
        // The host bits of `network` are 0: the sum is the last address and does not overflow.
        match range {
            Cidr::V4 { network, mask } => self.v4.push((network, network + !mask)),
            Cidr::V6 { network, mask } => self.v6.push((network, network + !mask)),
        }
    }

    /// The set of the addresses the ranges hold.
    #[must_use]
    pub fn merged(self) -> Addresses {
        Addresses {
            v4: Ranges::merged(self.v4),
            v6: Ranges::merged(self.v6),
        }
    }
}

/// Addresses and ranges, merged.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Addresses {
    v4: Ranges<u32>,
    v6: Ranges<u128>,
}

impl Addresses {
    /// `address` is canonical: an IPv4-mapped IPv6 address is found nowhere.
    #[must_use]
    pub fn contains(&self, address: IpAddr) -> bool {
        match address {
            IpAddr::V4(address) => self.v4.contains(u32::from(address)),
            IpAddr::V6(address) => self.v6.contains(u128::from(address)),
        }
    }
}

/// Ranges of numbers, ends included: sorted and disjoint.
#[derive(Debug, Default, PartialEq, Eq)]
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
