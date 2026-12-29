// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a range holds, and the set of merged ranges against a naive scan of them (D28).

use std::net::{Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;

use super::*;

#[test]
fn a_range_with_bits_after_its_prefix_is_masked() {
    let masked = Cidr::parse("192.0.2.77/24").expect("a range");
    assert_eq!(masked, Cidr::parse("192.0.2.0/24").expect("a range"));
    let masked = Cidr::parse("2001:db8:0:0:ffff::1/32").expect("a range");
    assert_eq!(masked, Cidr::parse("2001:db8::/32").expect("a range"));
}

#[test]
fn a_bare_address_is_one_address() {
    assert_eq!(
        Cidr::parse("192.0.2.1").expect("an address"),
        Cidr::parse("192.0.2.1/32").expect("a range")
    );
    assert_eq!(
        Cidr::parse("2001:db8::1").expect("an address"),
        Cidr::parse("2001:db8::1/128").expect("a range")
    );
}

#[test]
fn a_mapped_range_is_ipv4() {
    assert_eq!(
        Cidr::parse("::ffff:192.0.2.0/120").expect("a range"),
        Cidr::parse("192.0.2.0/24").expect("a range")
    );
    assert_eq!(
        Cidr::parse("::ffff:0.0.0.0/96").expect("a range"),
        Cidr::parse("0.0.0.0/0").expect("a range")
    );
}

#[test]
fn a_prefix_with_a_sign_is_refused() {
    assert_eq!(Cidr::parse("192.0.2.0/+24"), None);
}

#[test]
fn ranges_merge_into_sorted_disjoint_ones() {
    let merged = |ranges: &[(u32, u32)]| Ranges::merged(ranges.to_vec()).0.into_vec();
    assert_eq!(merged(&[(5, 9), (1, 3)]), [(1, 3), (5, 9)]);
    assert_eq!(merged(&[(1, 9), (2, 3), (4, 12)]), [(1, 12)]);
    assert_eq!(merged(&[(1, 5), (5, 6)]), [(1, 6)]);
    assert_eq!(merged(&[(1, 1), (1, 1)]), [(1, 1)]);
}

// ---------------------------------------------------------------------------------------------------------------
// Properties.

/// A range of a few networks, so that ranges overlap, touch and repeat.
fn range() -> impl Strategy<Value = String> {
    prop_oneof![
        (0u32..0x400, 20u32..=32).prop_map(|(host, prefix)| {
            format!("{}/{prefix}", Ipv4Addr::from(0xc000_0000 | host))
        }),
        (any::<u32>(), 8u32..=32)
            .prop_map(|(network, prefix)| format!("{}/{prefix}", Ipv4Addr::from(network))),
        (0u128..0x400, 116u32..=128).prop_map(|(host, prefix)| {
            format!("{}/{prefix}", Ipv6Addr::from(0x2001_0db8_u128 << 96 | host))
        }),
        (any::<u128>(), 29u32..=128)
            .prop_map(|(network, prefix)| format!("{}/{prefix}", Ipv6Addr::from(network))),
    ]
}

fn probe() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        (0u32..0x500).prop_map(|host| IpAddr::V4(Ipv4Addr::from(0xc000_0000 | host))),
        any::<u32>().prop_map(|address| IpAddr::V4(Ipv4Addr::from(address))),
        (0u128..0x500).prop_map(|host| IpAddr::V6(Ipv6Addr::from(0x2001_0db8_u128 << 96 | host))),
        any::<u128>().prop_map(|address| IpAddr::V6(Ipv6Addr::from(address))),
    ]
}

/// The first `prefix` bits of `a` and `b`, compared one at a time, from the most significant.
fn naive_equal(a: u128, b: u128, width: u32, prefix: u32) -> bool {
    (0..prefix).all(|bit| {
        let shift = width - 1 - bit;
        (a >> shift) & 1 == (b >> shift) & 1
    })
}

proptest! {
    #[test]
    fn an_ipv4_range_holds_what_the_first_bits_hold(
        network in any::<u32>(),
        prefix in 0u32..=32,
        probe in any::<u32>(),
        noise in any::<u32>(),
    ) {
        let cidr = Cidr::parse(&format!("{}/{prefix}", Ipv4Addr::from(network))).expect("a range");
        let expected = naive_equal(u128::from(network), u128::from(probe), 32, prefix);
        prop_assert_eq!(cidr.contains(IpAddr::V4(Ipv4Addr::from(probe))), expected);
        // An address that differs from the network after the prefix only is always inside.
        let host_bits = u32::MAX.checked_shr(prefix).unwrap_or(0);
        let inside = (network & !host_bits) | (noise & host_bits);
        prop_assert!(cidr.contains(IpAddr::V4(Ipv4Addr::from(inside))));
    }

    #[test]
    fn an_ipv6_range_holds_what_the_first_bits_hold(
        network in any::<u128>(),
        prefix in 0u32..=128,
        probe in any::<u128>(),
        noise in any::<u128>(),
    ) {
        // Left out: the block of IPv4-mapped addresses, which D226's reading moves to IPv4 and the tests of the
        // runtime's routes hold.
        prop_assume!(!naive_equal(network, 0xffff_0000_0000, 128, prefix.min(96)) || prefix < 96);
        prop_assume!(!naive_equal(probe, 0xffff_0000_0000, 128, 96));
        let cidr = Cidr::parse(&format!("{}/{prefix}", Ipv6Addr::from(network))).expect("a range");
        let expected = naive_equal(network, probe, 128, prefix);
        prop_assert_eq!(cidr.contains(IpAddr::V6(Ipv6Addr::from(probe))), expected);
        let host_bits = u128::MAX.checked_shr(prefix).unwrap_or(0);
        let inside = (network & !host_bits) | (noise & host_bits);
        prop_assume!(!naive_equal(inside, 0xffff_0000_0000, 128, 96));
        prop_assert!(cidr.contains(IpAddr::V6(Ipv6Addr::from(inside))));
    }

    #[test]
    fn a_lookup_is_a_scan_of_every_range(
        ranges in prop::collection::vec(range(), 0..40),
        probes in prop::collection::vec(probe(), 1..40),
    ) {
        let parsed: Vec<Cidr> = ranges.iter().filter_map(|range| Cidr::parse(range)).collect();
        prop_assert_eq!(parsed.len(), ranges.len());
        let mut entries = Entries::default();
        for &range in &parsed {
            entries.push(range);
        }
        let merged = entries.merged();
        // The ends of each range and the addresses beside them, where a search goes wrong.
        let edges = parsed.iter().flat_map(|range| match *range {
            Cidr::V4 { network, mask } => [network, network | !mask, network.wrapping_sub(1), (network | !mask).wrapping_add(1)]
                .map(|address| IpAddr::V4(Ipv4Addr::from(address))),
            Cidr::V6 { network, mask } => [network, network | !mask, network.wrapping_sub(1), (network | !mask).wrapping_add(1)]
                .map(|address| IpAddr::V6(Ipv6Addr::from(address))),
        });
        for address in probes.into_iter().chain(edges) {
            let scanned = parsed.iter().any(|range| range.contains(address));
            prop_assert_eq!(merged.contains(address.to_canonical()), scanned, "{}", address);
        }
        prop_assert!(merged.v4.0.windows(2).all(|pair| pair[0].1 < pair[1].0));
        prop_assert!(merged.v6.0.windows(2).all(|pair| pair[0].1 < pair[1].0));
    }
}
