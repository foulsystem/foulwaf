// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `@ipMatch`: a list of addresses and CIDR blocks, parsed at load into sorted ranges, matched by binary search (D226).
//!
//! The grammar, the IPv4-mapped rules and the evaluation follow `coraza v3.9.0:internal/operators/ip_match.go:48-133`
//! (behaviour only, D24), with `net.ParseIP` (`go1.26.1:src/net/ip.go:527-540`) and `net.ParseCIDR` (`:550-576`).
//! Where `std::net` and `net` could differ, `tests/ip_match.rs` runs both on the same strings.
//!
//! The operand is not expanded: Coraza reads it once, at load, so a macro in it is an item that is no address
//! (`%{tx.x}` fails the load, as in Coraza).

use std::net::{IpAddr, Ipv6Addr};

/// Why an operand is not a list of addresses and CIDR blocks.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
#[error("invalid IP address or CIDR block `{0}`")]
pub(crate) struct IpListError(String);

/// The first and last address of a block, both included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span<T> {
    first: T,
    last: T,
}

/// The addresses of an `@ipMatch` operand: sorted, non-overlapping ranges, one table for IPv4 and one for IPv6.
///
/// A lookup allocates nothing and costs a binary search over the ranges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IpList {
    v4: Box<[Span<u32>]>,
    v6: Box<[Span<u128>]>,
}

impl IpList {
    /// Parses a comma-separated list of addresses (`10.0.0.1`, `::1`) and CIDR blocks (`10.0.0.0/8`).
    ///
    /// Each item is trimmed and an empty one is skipped, so the empty operand, `,` and a trailing comma are lists
    /// without items: they load and match nothing (`ip_match.go:52-57`). An item without `/` is a single address
    /// (`:58-63`). Host bits of a block are masked off (`net.ParseCIDR`). An IPv6 block inside `::ffff:0:0/96`, the
    /// IPv4-mapped addresses, is an IPv4 block (`:74-80`).
    ///
    /// # Errors
    ///
    /// [`IpListError`] naming the first item that is no address or CIDR block, which Coraza makes a load error too
    /// (`:64-66`): the whole operand is refused, not the item.
    pub(crate) fn parse(operand: &str) -> Result<Self, IpListError> {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for item in operand.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            let (address, prefix) = block(item).ok_or_else(|| IpListError(item.to_owned()))?;
            match address {
                IpAddr::V4(address) => v4.push(span_v4(u32::from(address), prefix)),
                // A block shorter than 96 bits cannot be inside `::ffff:0:0/96`, and a longer one is exactly when
                // its masked address is IPv4-mapped.
                IpAddr::V6(address) => {
                    if let Some(v4_prefix) = prefix.checked_sub(MAPPED_PREFIX)
                        && let Some(v4_address) = mapped(address, prefix)
                    {
                        v4.push(span_v4(v4_address, v4_prefix));
                    } else {
                        v6.push(span_v6(u128::from(address), prefix));
                    }
                }
            }
        }
        Ok(Self {
            v4: merge(v4),
            v6: merge(v6),
        })
    }

    /// Whether `value` is an address in the list. A value that is no address matches nothing, and so does one with
    /// white space, a port, a zone or a leading zero in an octet: `net.ParseIP` refuses them (`ip_match.go:122-124`).
    /// An IPv4-mapped IPv6 address is looked up as the IPv4 address it holds (`:127-130`).
    pub(crate) fn matches(&self, value: &[u8]) -> bool {
        let Some(address) = std::str::from_utf8(value)
            .ok()
            .and_then(|text| text.parse::<IpAddr>().ok())
        else {
            return false;
        };
        match address {
            IpAddr::V4(address) => contains(&self.v4, u32::from(address)),
            IpAddr::V6(address) => match address.to_ipv4_mapped() {
                Some(address) => contains(&self.v4, u32::from(address)),
                None => contains(&self.v6, u128::from(address)),
            },
        }
    }
}

/// The length of `::ffff:0:0/96`.
const MAPPED_PREFIX: u8 = 96;

/// An item as an address and its prefix length, which is the address's width when the item has no `/`.
fn block(item: &str) -> Option<(IpAddr, u8)> {
    let (address, prefix) = match item.split_once('/') {
        Some((address, prefix)) => (address, Some(prefix)),
        None => (item, None),
    };
    let address = address.parse::<IpAddr>().ok()?;
    let width = match address {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    let prefix = match prefix {
        None => width,
        // `net.ParseCIDR` reads digits only: no sign, no space, no empty prefix.
        Some(prefix) if prefix.bytes().all(|byte| byte.is_ascii_digit()) => prefix
            .parse::<u8>()
            .ok()
            .filter(|&prefix| prefix <= width)?,
        Some(_) => return None,
    };
    Some((address, prefix))
}

/// The IPv4 address of `address` masked to `prefix` bits, when that is an IPv4-mapped address.
fn mapped(address: Ipv6Addr, prefix: u8) -> Option<u32> {
    let masked = u128::from(address) & !host_v6(prefix);
    Ipv6Addr::from(masked).to_ipv4_mapped().map(u32::from)
}

/// The bits an IPv4 block of `prefix` bits leaves free.
fn host_v4(prefix: u8) -> u32 {
    u32::MAX.checked_shr(u32::from(prefix)).unwrap_or(0)
}

/// The bits an IPv6 block of `prefix` bits leaves free.
fn host_v6(prefix: u8) -> u128 {
    u128::MAX.checked_shr(u32::from(prefix)).unwrap_or(0)
}

fn span_v4(address: u32, prefix: u8) -> Span<u32> {
    let host = host_v4(prefix);
    Span {
        first: address & !host,
        last: address | host,
    }
}

fn span_v6(address: u128, prefix: u8) -> Span<u128> {
    let host = host_v6(prefix);
    Span {
        first: address & !host,
        last: address | host,
    }
}

/// Sorts `spans` and merges the ones that overlap (`ip_match.go:100-113`), so each address is in at most one.
fn merge<T: Ord + Copy>(mut spans: Vec<Span<T>>) -> Box<[Span<T>]> {
    spans.sort_unstable_by_key(|span| span.first);
    let mut merged: Vec<Span<T>> = Vec::with_capacity(spans.len());
    for span in spans {
        match merged.last_mut() {
            Some(previous) if span.first <= previous.last => {
                previous.last = previous.last.max(span.last);
            }
            _ => merged.push(span),
        }
    }
    merged.into_boxed_slice()
}

/// Whether `address` is in one of the sorted, disjoint `spans` (`ip_match.go:115-119`).
fn contains<T: Ord + Copy>(spans: &[Span<T>], address: T) -> bool {
    // The spans that start at or before `address`; only the last of them can hold it.
    let started = spans.partition_point(|span| span.first <= address);
    started
        .checked_sub(1)
        .and_then(|candidate| spans.get(candidate))
        .is_some_and(|span| address <= span.last)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(operand: &str) -> IpList {
        IpList::parse(operand).expect("a valid operand")
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> u32 {
        u32::from_be_bytes([a, b, c, d])
    }

    /// Host bits are masked, and a block is the range from its first to its last address (`net.ParseCIDR`,
    /// `ip_match.go:87-89`).
    #[test]
    fn a_block_is_the_range_of_its_masked_address() {
        assert_eq!(
            list("10.1.2.3/8").v4.as_ref(),
            [Span {
                first: v4(10, 0, 0, 0),
                last: v4(10, 255, 255, 255)
            }]
        );
        assert_eq!(
            list("2001:db8::1/32").v6.as_ref(),
            [Span {
                first: 0x2001_0db8 << 96,
                last: (0x2001_0db8 << 96) | (u128::MAX >> 32),
            }]
        );
    }

    /// The prefix lengths that shift by the whole width: `/0` takes everything, `/32` and `/128` one address.
    #[test]
    fn the_extreme_prefixes_are_the_whole_space_and_one_address() {
        assert_eq!(
            list("1.2.3.4/0").v4.as_ref(),
            [Span {
                first: 0,
                last: u32::MAX
            }]
        );
        assert_eq!(
            list("1.2.3.4/32").v4.as_ref(),
            [Span {
                first: v4(1, 2, 3, 4),
                last: v4(1, 2, 3, 4)
            }]
        );
        assert_eq!(
            list("::/0").v6.as_ref(),
            [Span {
                first: 0,
                last: u128::MAX
            }]
        );
        assert_eq!(list("::1/128").v6.as_ref(), [Span { first: 1, last: 1 }]);
    }

    /// `ip_match.go:58-63`: no `/` is a block of one address, of either family.
    #[test]
    fn an_address_is_a_block_of_one() {
        assert_eq!(list("10.0.0.1"), list("10.0.0.1/32"));
        assert_eq!(list("::1"), list("::1/128"));
        assert_eq!(list("::ffff:10.0.0.1"), list("10.0.0.1"));
    }

    /// `ip_match.go:74-80`: the IPv4-mapped blocks go to the IPv4 table, from `/96` up; one bit less and the block
    /// is a different IPv6 range.
    #[test]
    fn a_mapped_block_is_an_ipv4_block_from_96_bits() {
        assert_eq!(list("::ffff:0.0.0.0/96"), list("0.0.0.0/0"));
        assert_eq!(list("::ffff:10.0.0.0/104"), list("10.0.0.0/8"));
        assert_eq!(list("::ffff:10.0.0.0/97"), list("0.0.0.0/1"));
        let shorter = list("::ffff:0:0/95");
        assert!(shorter.v4.is_empty());
        assert_eq!(shorter.v6.len(), 1);
        assert!(list("::ffff:0.0.0.0/80").v4.is_empty());
        assert!(list("::/96").v4.is_empty());
    }

    /// `ip_match.go:100-113`: blocks that nest are one range; ones that touch are not merged, and the table is sorted
    /// whatever the order of the operand.
    #[test]
    fn overlapping_blocks_merge_and_the_table_is_sorted() {
        let merged = list("10.1.0.0/16, 10.0.0.0/8, 10.2.0.0/16, 192.168.0.0/24, 9.0.0.0/8");
        assert_eq!(
            merged.v4.as_ref(),
            [
                Span {
                    first: v4(9, 0, 0, 0),
                    last: v4(9, 255, 255, 255)
                },
                Span {
                    first: v4(10, 0, 0, 0),
                    last: v4(10, 255, 255, 255)
                },
                Span {
                    first: v4(192, 168, 0, 0),
                    last: v4(192, 168, 0, 255)
                },
            ]
        );
        assert_eq!(list("10.0.0.0/25, 10.0.0.128/25").v4.len(), 2);
    }

    /// An address on the edge of a range is in it; the ones next to it are not.
    #[test]
    fn the_ends_of_a_range_are_in_it() {
        let ranges = list("10.0.0.0/24, 10.0.2.0/24");
        for (value, listed) in [
            ("9.255.255.255", false),
            ("10.0.0.0", true),
            ("10.0.0.255", true),
            ("10.0.1.0", false),
            ("10.0.1.255", false),
            ("10.0.2.0", true),
            ("10.0.2.255", true),
            ("10.0.3.0", false),
        ] {
            assert_eq!(ranges.matches(value.as_bytes()), listed, "{value}");
        }
    }

    #[test]
    fn a_list_without_items_matches_nothing() {
        for operand in ["", " ", ",", " , ,\t,"] {
            let empty = list(operand);
            assert!(empty.v4.is_empty() && empty.v6.is_empty(), "{operand:?}");
            assert!(!empty.matches(b"10.0.0.1"));
            assert!(!empty.matches(b""));
        }
    }

    #[test]
    fn white_space_around_an_item_is_cut_and_inside_it_is_refused() {
        assert_eq!(
            list(" \t10.0.0.1 ,\u{a0}10.0.0.2\n"),
            list("10.0.0.1,10.0.0.2")
        );
        assert_eq!(
            IpList::parse("10.0.0.0 /8"),
            Err(IpListError("10.0.0.0 /8".into()))
        );
        assert_eq!(
            IpList::parse("10.0.0.0/ 8"),
            Err(IpListError("10.0.0.0/ 8".into()))
        );
    }

    /// The first item that is no address names itself, and the whole operand is refused (`ip_match.go:64-66`).
    #[test]
    fn the_first_bad_item_is_named() {
        assert_eq!(
            IpList::parse("10.0.0.1, garbage ,also bad"),
            Err(IpListError("garbage".into()))
        );
        assert_eq!(
            IpList::parse("%{tx.allowed}").unwrap_err().to_string(),
            "invalid IP address or CIDR block `%{tx.allowed}`"
        );
    }

    /// `net.ParseCIDR`'s prefix is digits, at most the width of the address (`go1.26.1:src/net/ip.go:566-569`).
    #[test]
    fn a_prefix_is_digits_up_to_the_width() {
        for item in [
            "10.0.0.0/33",
            "10.0.0.0/-1",
            "10.0.0.0/+8",
            "10.0.0.0/",
            "10.0.0.0/8/8",
            "10.0.0.0/0x8",
            "10.0.0.0/256",
            "10.0.0.0/99999999999999999999",
            "2001:db8::/129",
            "::1/١",
        ] {
            assert!(IpList::parse(item).is_err(), "{item}");
        }
        assert_eq!(list("10.0.0.0/08"), list("10.0.0.0/8"));
        assert_eq!(list("10.0.0.0/0000000000008"), list("10.0.0.0/8"));
        assert!(IpList::parse("2001:db8::/128").is_ok());
    }

    /// What `net.ParseCIDR` refuses in the address part: a zone, a port, brackets, a leading zero, a short form.
    #[test]
    fn what_is_not_an_address_is_refused() {
        for item in [
            "fe80::1%eth0",
            "1.2.3.4:80",
            "[::1]",
            "[::1]/128",
            "010.0.0.1",
            "10.0.0.01/8",
            "1.2.3",
            "10",
            "0x0a.0.0.1",
            "1:2:3:4:5:6:7:8:9",
            "1::2:3:4:5:6:7:8",
            ":::",
            "",
        ] {
            let operand = if item.is_empty() { "/8" } else { item };
            assert!(IpList::parse(operand).is_err(), "{operand}");
        }
    }

    /// `ip_match.go:121-133`: nothing is trimmed from a value, and what `net.ParseIP` refuses matches nothing.
    #[test]
    fn a_value_that_is_not_an_address_matches_nothing() {
        let everything = list("0.0.0.0/0,::/0");
        for value in [
            &b""[..],
            b" 1.2.3.4",
            b"1.2.3.4 ",
            b"1.2.3.4\n",
            b"1.2.3.4:80",
            b"1.2.3.4%eth0",
            b"01.2.3.4",
            b"1.2.3",
            b"::1%eth0",
            b"[::1]",
            b"\xff\xfe",
            b"1.2.3.4\0",
            b"\xef\xbc\x91.2.3.4",
        ] {
            assert!(!everything.matches(value), "{value:?}");
        }
        for value in [
            "1.2.3.4",
            "::",
            "::1",
            "0:0:0:0:0:ffff:1.2.3.4",
            "1:2:3:4:5:6:1.2.3.4",
            "1:2:3:4:5:6:7::",
        ] {
            assert!(everything.matches(value.as_bytes()), "{value}");
        }
    }

    /// An IPv4-mapped value is the IPv4 address it holds, in both directions; the other IPv6 forms of an IPv4
    /// address (`::10.0.0.1`, `64:ff9b::10.0.0.1`) are plain IPv6.
    #[test]
    fn a_mapped_value_is_looked_up_as_ipv4() {
        let ipv4 = list("10.0.0.0/8");
        assert!(ipv4.matches(b"::ffff:10.0.0.1"));
        assert!(ipv4.matches(b"::ffff:a00:1"));
        assert!(!ipv4.matches(b"::10.0.0.1"));
        assert!(!ipv4.matches(b"64:ff9b::10.0.0.1"));
        let ipv6 = list("::/0");
        assert!(!ipv6.matches(b"::ffff:10.0.0.1"));
        assert!(ipv6.matches(b"::fffe:10.0.0.1"));
    }

    /// Properties over any list and value (D73): the ranges answer as a block-by-block reading of the operand.
    mod properties {
        use std::net::Ipv4Addr;

        use proptest::prelude::*;

        use super::*;

        /// One item: an IPv4 or IPv6 address and the prefix it is written with, `None` for a bare address.
        #[derive(Clone, Debug)]
        struct Item {
            address: IpAddr,
            prefix: Option<u8>,
        }

        /// Few distinct pieces, so that blocks overlap, nest and meet the IPv4-mapped range.
        fn segment() -> impl Strategy<Value = u16> {
            prop_oneof![
                Just(0),
                Just(1),
                Just(2),
                Just(0xff),
                Just(0xffff),
                Just(0x0a00),
                any::<u16>()
            ]
        }

        fn address() -> impl Strategy<Value = IpAddr> {
            prop_oneof![
                prop::array::uniform4(prop_oneof![
                    Just(0u8),
                    Just(1),
                    Just(10),
                    Just(255),
                    any::<u8>()
                ])
                .prop_map(|octets| IpAddr::V4(Ipv4Addr::from(octets))),
                prop::array::uniform8(segment())
                    .prop_map(|segments| IpAddr::V6(Ipv6Addr::from(segments))),
                // Mapped: the prefix `::ffff:` and an IPv4 address, so that half the items test the IPv4 table.
                prop::array::uniform2(segment()).prop_map(|[high, low]| {
                    IpAddr::V6(Ipv6Addr::from([0, 0, 0, 0, 0, 0xffff, high, low]))
                }),
            ]
        }

        fn item() -> impl Strategy<Value = Item> {
            (address(), prop::option::of(0u8..=128)).prop_map(|(address, prefix)| {
                let width = if address.is_ipv4() { 32 } else { 128 };
                Item {
                    address,
                    prefix: prefix.map(|prefix| prefix.min(width)),
                }
            })
        }

        fn written(item: &Item) -> String {
            match item.prefix {
                Some(prefix) => format!("{}/{prefix}", item.address),
                None => item.address.to_string(),
            }
        }

        /// `address` as the pair a lookup compares: a family and the bits. IPv4-mapped is IPv4.
        fn bits(address: IpAddr) -> (bool, u128) {
            match address {
                IpAddr::V4(address) => (true, u128::from(u32::from(address))),
                IpAddr::V6(address) => match address.to_ipv4_mapped() {
                    Some(address) => (true, u128::from(u32::from(address))),
                    None => (false, u128::from(address)),
                },
            }
        }

        /// Whether the top `prefix` bits of the `width`-bit numbers `a` and `b` are the same.
        fn same_prefix(a: u128, b: u128, width: u32, prefix: u32) -> bool {
            let shift = width - prefix;
            shift >= 128 || (a >> shift) == (b >> shift)
        }

        /// The reference: whether `item` holds `value`, bit by bit. A block inside `::ffff:0:0/96` is an IPv4 block
        /// (`ip_match.go:74-80`), and an IPv4-mapped value is an IPv4 value (`:127-130`).
        fn holds(item: &Item, value: IpAddr) -> bool {
            let (value_v4, value_bits) = bits(value);
            match item.address {
                IpAddr::V4(address) => {
                    let prefix = u32::from(item.prefix.unwrap_or(32));
                    value_v4 && same_prefix(u128::from(u32::from(address)), value_bits, 32, prefix)
                }
                IpAddr::V6(address) => {
                    let prefix = u32::from(item.prefix.unwrap_or(128));
                    if prefix >= 96 && address.to_ipv4_mapped().is_some() {
                        let low = u128::from(address) & u128::from(u32::MAX);
                        value_v4 && same_prefix(low, value_bits, 32, prefix - 96)
                    } else {
                        !value_v4 && same_prefix(u128::from(address), value_bits, 128, prefix)
                    }
                }
            }
        }

        proptest! {
            /// A value is in the list exactly when one of the items holds it, as a block-by-block reading says.
            #[test]
            fn the_list_answers_as_its_items_do(
                items in prop::collection::vec(item(), 0..8),
                values in prop::collection::vec(address(), 1..12),
            ) {
                let operand = items.iter().map(written).collect::<Vec<_>>().join(", ");
                let list = IpList::parse(&operand).expect("items written from addresses");
                for value in values {
                    let expected = items.iter().any(|item| holds(item, value));
                    prop_assert_eq!(list.matches(value.to_string().as_bytes()), expected, "{} in {}", value, operand);
                }
            }

            /// The ranges are sorted and apart, whatever the operand.
            #[test]
            fn the_ranges_are_sorted_and_apart(items in prop::collection::vec(item(), 0..12)) {
                let operand = items.iter().map(written).collect::<Vec<_>>().join(",");
                let list = IpList::parse(&operand).expect("items written from addresses");
                for pair in list.v4.windows(2) {
                    prop_assert!(pair[0].last < pair[1].first);
                }
                for pair in list.v6.windows(2) {
                    prop_assert!(pair[0].last < pair[1].first);
                }
            }

            /// The matcher never panics on bytes.
            #[test]
            fn any_bytes_are_a_verdict(value in prop::collection::vec(any::<u8>(), 0..48)) {
                let _ = list("0.0.0.0/0,::/0").matches(&value);
            }
        }
    }
}
