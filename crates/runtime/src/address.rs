//! Addresses and ranges, as a route (D239) and a list (D242) write them.

use std::net::IpAddr;

/// An address range, with IPv4-mapped addresses read as IPv4 on both sides (D81).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl Cidr {
    /// An address, which is a /32 or a /128, or a range; bits after the prefix are cleared. `None` for another text.
    pub(crate) fn parse(text: &str) -> Option<Self> {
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

    pub(crate) fn contains(self, address: IpAddr) -> bool {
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
