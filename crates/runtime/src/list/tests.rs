//! What a list's file holds, what a list refuses, the load errors, and the lookup against a naive scan (D28).

use std::fmt::Write as _;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;

use super::*;
use crate::config::{Config, ConfigError};

fn parse(lists: &str) -> Result<Config, ConfigError> {
    Config::from_yaml(
        &format!("bind: 127.0.0.1:1\nlists:\n{lists}"),
        Path::new("test.yaml"),
    )
}

fn refused(lists: &str) -> String {
    parse(lists).expect_err("the config is refused").to_string()
}

/// The one list of `keys`, one key a line, built from the source `/dir/a`, which holds `content`.
fn build(keys: &str, content: &[u8]) -> AddressSet {
    let mut text = String::from("  - name: l\n");
    for line in keys.lines() {
        writeln!(text, "    {line}").expect("a String takes any text");
    }
    let config = parse(&text).expect("the test list is valid");
    config.lists[0]
        .build(Path::new("/dir"), &|path| {
            assert_eq!(path, Path::new("/dir/a"));
            Ok(content.to_vec())
        })
        .expect("the file is read")
}

const TEXT: &str = "sources: [{file: a}]";
const JSONL: &str = "sources: [{file: a, format: jsonl, field: ip}]";

fn holds(list: &AddressSet, address: &str) -> bool {
    list.contains(address.parse().expect("a test address"))
}

/// The entries taken, the invalid ones and the too broad ones of the first source.
fn counts(list: &AddressSet) -> (u32, u32, u32) {
    let source = &list.sources[0];
    (source.entries, source.invalid, source.too_broad)
}

#[test]
fn a_text_line_is_its_first_word_before_a_comment() {
    let list = build(
        TEXT,
        b"# a comment\n; another\n\n   \n192.0.2.1\n  198.51.100.0/24 ; SBL1\n203.0.113.7#x\r\n\t2001:db8::/32\tnote\r\n192.0.2.9 \xe9t\xe9",
    );
    assert_eq!(counts(&list), (5, 0, 0));
    for inside in [
        "192.0.2.1",
        "198.51.100.0",
        "198.51.100.255",
        "203.0.113.7",
        "2001:db8:ffff::1",
        "192.0.2.9",
    ] {
        assert!(holds(&list, inside), "{inside}");
    }
    for outside in [
        "192.0.2.0",
        "192.0.2.2",
        "198.51.101.0",
        "198.51.99.255",
        "2001:db9::",
        "::1",
    ] {
        assert!(!holds(&list, outside), "{outside}");
    }
}

/// Read by its first word alone, each would deny less than it says, unseen.
#[test]
fn a_text_line_of_two_addresses_or_a_prefix_apart_is_invalid() {
    for line in [
        "192.0.2.0 /24",
        "192.0.2.0 192.0.2.255 24",
        "192.0.2.0\t2001:db8::/32",
        // Line ends of CR alone.
        "192.0.2.0\r192.0.2.1\r",
    ] {
        let list = build(TEXT, line.as_bytes());
        assert_eq!(counts(&list), (0, 1, 0), "{line:?}");
    }
    // A number or a name is a note.
    let list = build(TEXT, b"192.0.2.1 24\n192.0.2.2 host.test");
    assert_eq!(counts(&list), (2, 0, 0));
}

#[test]
fn a_byte_order_mark_hides_no_entry() {
    let list = build(TEXT, b"\xef\xbb\xbf192.0.2.1\n192.0.2.2");
    assert_eq!(counts(&list), (2, 0, 0));
    assert!(holds(&list, "192.0.2.1"));
    let list = build(JSONL, b"\xef\xbb\xbf{\"ip\":\"192.0.2.1\"}");
    assert_eq!(counts(&list), (1, 0, 0));
}

#[test]
fn a_jsonl_line_is_the_text_at_its_field() {
    let list = build(
        JSONL,
        b"{\"ip\":\"192.0.2.1\",\"other\":1}\n\n \r\n{\"x\":{\"ip\":\"1.1.1.1\"},\"ip\":\"2001:db8::/48\"}\r\n",
    );
    assert_eq!(counts(&list), (2, 0, 0));
    assert!(holds(&list, "192.0.2.1"));
    assert!(holds(&list, "2001:db8::9"));
    assert!(!holds(&list, "1.1.1.1"));
}

/// The last line of each Spamhaus file is one of metadata.
#[test]
fn a_jsonl_object_without_the_field_is_no_entry() {
    let list = build(
        JSONL,
        b"{\"ip\":\"192.0.2.1\"}\n{\"type\":\"metadata\",\"records\":1}\n",
    );
    assert_eq!(counts(&list), (1, 0, 0));
    assert_eq!(list.warnings().count(), 0);
}

#[test]
fn an_entry_that_is_no_address_is_counted_and_the_others_stay() {
    let list = build(
        TEXT,
        b"nope\n192.0.2.1/33\n\xff\xfe\n192.0.2.1\n192.0.2.300\n",
    );
    assert_eq!(counts(&list), (1, 4, 0));
    assert!(holds(&list, "192.0.2.1"));
    let list = build(
        JSONL,
        b"192.0.2.9\n{\"ip\":\"192.0.2.1\"}\n{\"ip\":3}\n[\"192.0.2.9\"]\n{\"ip\":\"192.0.2.9 x\"}\n{\"ip\":\"192.0.2.9\"",
    );
    assert_eq!(counts(&list), (1, 5, 0));
    assert!(holds(&list, "192.0.2.1"));
    assert!(!holds(&list, "192.0.2.9"));
}

#[test]
fn an_entry_broader_than_min_prefix_is_counted_and_left_out() {
    let list = build(
        TEXT,
        b"10.0.0.0/8\n12.0.0.0/7\n0.0.0.0/0\n2001:db8::/29\n2a00::/28\n::/0\n::ffff:16.0.0.0/103\n::ffff:11.0.0.0/104",
    );
    assert_eq!(counts(&list), (3, 0, 5));
    assert_eq!(list.warnings().count(), 1);
    assert!(holds(&list, "10.1.1.1") && holds(&list, "11.1.1.1") && holds(&list, "2001:db8::1"));
    assert!(!holds(&list, "12.0.0.1") && !holds(&list, "16.0.0.1") && !holds(&list, "2a00::1"));

    // Each family's own, the other's default kept.
    let content = b"12.0.0.0/7\n2a00::/28\n192.0.0.0/16\n2001:db8::/48";
    let list = build(&format!("{TEXT}\nmin_prefix: {{ipv4: 7}}"), content);
    assert_eq!(counts(&list), (3, 0, 1));
    assert!(holds(&list, "13.0.0.1") && !holds(&list, "2a00::1"));
    let list = build(
        &format!("{TEXT}\nmin_prefix: {{ipv4: 24, ipv6: 28}}"),
        content,
    );
    assert_eq!(counts(&list), (2, 0, 2));
    assert!(!holds(&list, "192.0.0.1") && holds(&list, "2a00::1"));
    // The widest and the narrowest a list may ask for.
    let list = build(
        &format!("{TEXT}\nmin_prefix: {{ipv4: 0, ipv6: 0}}"),
        b"0.0.0.0/0\n::/0",
    );
    assert!(holds(&list, "0.0.0.0") && holds(&list, "255.255.255.255"));
    assert!(holds(&list, "::") && holds(&list, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
    let list = build(
        &format!("{TEXT}\nmin_prefix: {{ipv4: 32, ipv6: 128}}"),
        b"192.0.2.1\n192.0.2.0/31\n2001:db8::1\n2001:db8::/127",
    );
    assert_eq!(counts(&list), (2, 0, 2));
}

#[test]
fn an_ipv4_mapped_address_is_ipv4_in_the_file_and_in_the_request() {
    let list = build(TEXT, b"192.0.2.0/24\n::ffff:198.51.100.1");
    assert!(holds(&list, "::ffff:192.0.2.9"));
    assert!(holds(&list, "198.51.100.1"));
    assert!(holds(&list, "::ffff:198.51.100.1"));
    assert!(!holds(&list, "::ffff:192.0.3.9"));
}

#[test]
fn a_list_is_the_union_of_its_sources_and_counts_each() {
    let config = parse(
        "  - name: l\n    sources: [{file: a}, {file: /abs/b, format: jsonl, field: ip}, {file: c, format: text}]\n",
    )
    .expect("a list of three sources");
    let list = config.lists[0]
        .build(Path::new("/dir"), &|path| match path.to_str() {
            Some("/dir/a") => Ok(b"192.0.2.1\nx\n".to_vec()),
            Some("/abs/b") => Ok(b"{\"ip\":\"192.0.2.2\"}\n{\"ip\":\"192.0.2.1\"}".to_vec()),
            Some("/dir/c") => Ok(b"0.0.0.0/0".to_vec()),
            _ => Err(io::Error::other("another path")),
        })
        .expect("the files are read");
    assert!(holds(&list, "192.0.2.1") && holds(&list, "192.0.2.2") && !holds(&list, "192.0.2.3"));
    let filled = |file: &str, entries, invalid, too_broad| Filled {
        file: Arc::from(file),
        entries,
        invalid,
        too_broad,
    };
    assert_eq!(
        list.sources,
        [
            filled("a", 1, 1, 0),
            filled("/abs/b", 2, 0, 0),
            filled("c", 0, 0, 1)
        ]
    );
    let warnings: Vec<String> = list.warnings().map(|warning| warning.to_string()).collect();
    assert_eq!(
        warnings,
        [
            r#"list "l": took 1 entries of "a", and skipped 1 that are no address or range and 0 broader than `min_prefix`"#,
            r#"list "l": took 0 entries of "c", and skipped 0 that are no address or range and 1 broader than `min_prefix`"#
        ]
    );
}

#[test]
fn a_file_that_cannot_be_read_fails_with_the_list_and_its_path() {
    let config = parse("  - name: l\n    sources: [{file: a}]\n").expect("a list");
    let error = config.lists[0]
        .build(Path::new("/dir"), &|_| Err(io::Error::other("gone")))
        .expect_err("the file is not read");
    assert_eq!(error.to_string(), r#"list "l": cannot read /dir/a: gone"#);
}

#[test]
fn a_file_that_gives_no_address_is_an_empty_list_and_warns() {
    let list = build(TEXT, b"");
    assert_eq!(counts(&list), (0, 0, 0));
    assert!(!holds(&list, "0.0.0.0") && !holds(&list, "::"));
    assert_eq!(list.warnings().count(), 1);
    // A wrong `field`.
    let list = build(JSONL, b"{\"cidr\":\"192.0.2.1\"}");
    assert_eq!(counts(&list), (0, 0, 0));
    assert_eq!(list.warnings().count(), 1);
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
// The config.

#[test]
fn a_config_without_lists_has_none() {
    let config = Config::from_yaml("bind: 127.0.0.1:1\n", Path::new("test.yaml")).expect("valid");
    assert_eq!(config.lists, []);
}

#[test]
fn a_bad_list_is_refused_with_its_name_and_line() {
    for (list, said) in [
        ("name: ''\n    sources: [{file: a}]", "empty `name`"),
        ("name: l\n    sources: []", "`sources` is an empty list"),
        (
            "name: l\n    sources: [{file: a}, {file: a, format: jsonl, field: ip}]",
            r#"`file` "a" is given twice"#,
        ),
        (
            "name: l\n    sources: [{file: a}]\n    min_prefix: {ipv4: 33}",
            "`min_prefix` is over 32",
        ),
        (
            "name: l\n    sources: [{file: a}]\n    min_prefix: {ipv6: 129}",
            "`min_prefix` is over 32 for `ipv4` or 128",
        ),
    ] {
        let error = refused(&format!("  - {list}\n"));
        assert!(error.contains(said), "{error}");
        assert!(error.contains("line 3"), "{error}");
        assert!(
            error.contains(r#"list "l""#) || error.contains(r#"list """#),
            "{error}"
        );
    }
}

#[test]
fn a_bad_source_is_refused_with_its_line() {
    for (source, said) in [
        ("{file: ''}", "`file` is an empty path"),
        ("{file: a, format: jsonl}", "needs `field`"),
        ("{file: a, field: ip}", "`field` is for `format: jsonl`"),
        ("{file: a, format: csv}", "csv"),
        ("{format: text}", "missing field `file`"),
        ("{file: }", ""),
    ] {
        let error = refused(&format!("  - name: l\n    sources:\n      - {source}\n"));
        assert!(error.contains(said), "{source}: {error}");
        assert!(error.contains("line 5"), "{source}: {error}");
    }
}

#[test]
fn a_duplicate_name_is_refused() {
    let error = refused(
        "  - {name: l, sources: [{file: a}]}\n  - {name: m, sources: [{file: a}]}\n  - {name: l, sources: [{file: b}]}\n",
    );
    assert!(error.contains(r#"list "l": defined twice"#), "{error}");
}

/// D242: these keys come with the sources they belong to.
#[test]
fn a_source_that_is_not_built_is_an_unknown_key() {
    for source in [
        "{http: 'https://lists.test/a'}",
        "{crowdsec: {url: 'http://127.0.0.1:8080'}}",
    ] {
        let error = refused(&format!("  - name: l\n    sources:\n      - {source}\n"));
        let key = source
            .trim_start_matches('{')
            .split(':')
            .next()
            .unwrap_or_default();
        assert!(
            error.contains(&format!("unknown field `{key}`")) && error.contains("line 5"),
            "{error}"
        );
    }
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

proptest! {
    #[test]
    fn a_lookup_is_a_scan_of_every_range(
        ranges in prop::collection::vec(range(), 0..40),
        probes in prop::collection::vec(probe(), 1..40),
    ) {
        let list = build(TEXT, ranges.join("\n").as_bytes());
        let parsed: Vec<Cidr> = ranges.iter().filter_map(|range| Cidr::parse(range)).collect();
        prop_assert_eq!(parsed.len(), ranges.len());
        // The ends of each range and the addresses beside them, where a search goes wrong.
        let edges = parsed.iter().flat_map(|range| match *range {
            Cidr::V4 { network, mask } => [network, network | !mask, network.wrapping_sub(1), (network | !mask).wrapping_add(1)]
                .map(|address| IpAddr::V4(Ipv4Addr::from(address))),
            Cidr::V6 { network, mask } => [network, network | !mask, network.wrapping_sub(1), (network | !mask).wrapping_add(1)]
                .map(|address| IpAddr::V6(Ipv6Addr::from(address))),
        });
        for address in probes.into_iter().chain(edges) {
            let scanned = parsed.iter().any(|range| range.contains(address));
            prop_assert_eq!(list.contains(address), scanned, "{}", address);
        }
        prop_assert!(list.v4.0.windows(2).all(|pair| pair[0].1 < pair[1].0));
        prop_assert!(list.v6.0.windows(2).all(|pair| pair[0].1 < pair[1].0));
    }
}
