// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reader against `tests/fixtures/`, whose README says what each file proves, and against files made here for what
//! no fixture holds.

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use serde_json::Value as Json;

use crate::decode::{BUDGET, Decoder};
use crate::metadata::RecordSize;
use crate::{AutonomousSystem, Code, Country, Database, FormatError, MARKER, OpenError};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// A record with none of a country's fields, and one with none of an AS's.
const NO_COUNTRY: Result<Option<Country>, FormatError> = Ok(Some(Country {
    continent: None,
    country: None,
    registered_country: None,
}));
const NO_AS: Result<Option<AutonomousSystem<'static>>, FormatError> = Ok(Some(AutonomousSystem {
    number: None,
    organisation: None,
}));

fn open(name: &str) -> Result<Database, OpenError> {
    Database::open(fs::read(Path::new(FIXTURES).join(name)).unwrap())
}

fn ip(address: &str) -> IpAddr {
    address.parse().unwrap()
}

/// Both lookups of `address` fail with `error`.
#[track_caller]
fn assert_fails(database: &Database, address: &str, error: FormatError) {
    assert_eq!(database.country(ip(address)), Err(error), "{address}");
    assert_eq!(
        database.autonomous_system(ip(address)),
        Err(error),
        "{address}"
    );
}

/// `address` has a record, and nothing in it is a field of a country or of an AS.
#[track_caller]
fn assert_other_record(database: &Database, address: &str) {
    assert_eq!(database.country(ip(address)), NO_COUNTRY, "{address}");
    assert_eq!(database.autonomous_system(ip(address)), NO_AS, "{address}");
}

#[track_caller]
fn assert_no_record(database: &Database, address: &str) {
    assert_eq!(database.country(ip(address)), Ok(None), "{address}");
    assert_eq!(
        database.autonomous_system(ip(address)),
        Ok(None),
        "{address}"
    );
}

/// The string under `ip` in the record of `address`: what upstream's tree files hold.
fn ip_field(database: &Database, address: &str) -> Result<Option<String>, FormatError> {
    let Some(mut record) = database.record(ip(address))? else {
        return Ok(None);
    };
    let mut found = None;
    Decoder::new(database.data()).map(&mut record, |decoder, key, value| {
        assert_eq!(key, b"ip");
        found = Some(String::from_utf8(decoder.string(value)?.to_vec()).unwrap());
        Ok::<_, FormatError>(())
    })?;
    Ok(found)
}

/// A network of a source file: its addresses as numbers.
#[derive(Clone, Copy)]
struct Network {
    v4: bool,
    first: u128,
    last: u128,
}

impl Network {
    fn parse(text: &str) -> Self {
        let (address, prefix) = text.split_once('/').unwrap();
        let prefix: u32 = prefix.parse().unwrap();
        let (v4, first, width) = match ip(address) {
            IpAddr::V4(address) => (true, u128::from(address.to_bits()), 32),
            IpAddr::V6(address) => (false, address.to_bits(), 128),
        };
        let hosts = u128::MAX.checked_shr(128 - width + prefix).unwrap_or(0);
        assert_eq!(first & hosts, 0, "{text} has host bits");
        Self {
            v4,
            first,
            last: first | hosts,
        }
    }

    fn address(self, bits: u128) -> IpAddr {
        if self.v4 {
            Ipv4Addr::from_bits(u32::try_from(bits).unwrap()).into()
        } else {
            Ipv6Addr::from_bits(bits).into()
        }
    }

    fn contains(self, other: Self, bits: u128) -> bool {
        self.v4 == other.v4 && (self.first..=self.last).contains(&bits)
    }
}

/// Calls `check` with the first, the last and the middle address of every network of a source file and its record, and
/// with the addresses just outside that no other network covers and `None`. Gives the number of networks.
fn each_address(source: &str, mut check: impl FnMut(IpAddr, Option<&Json>)) -> usize {
    let source = fs::read(Path::new(FIXTURES).join(source)).unwrap();
    let source: Vec<serde_json::Map<String, Json>> = serde_json::from_slice(&source).unwrap();
    let networks: Vec<(Network, &Json)> = source
        .iter()
        .flatten()
        .map(|(network, record)| (Network::parse(network), record))
        .collect();
    for (network, record) in &networks {
        let middle = network.first + (network.last - network.first) / 2;
        for bits in [network.first, middle, network.last] {
            let covering = networks
                .iter()
                .filter(|(other, _)| other.contains(*network, bits));
            assert_eq!(covering.count(), 1, "the source's networks are disjoint");
            check(network.address(bits), Some(record));
        }
        for bits in [network.first - 1, network.last + 1] {
            if !networks
                .iter()
                .any(|(other, _)| other.contains(*network, bits))
            {
                check(network.address(bits), None);
            }
        }
    }
    networks.len()
}

/// `address` as an IPv4-mapped IPv6 address, or as it is.
fn mapped(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(address) => address.to_ipv6_mapped().into(),
        IpAddr::V6(_) => address,
    }
}

#[test]
fn a_country_database_gives_the_fields_of_its_source() {
    let database = open("test-data/GeoLite2-Country-Test.mmdb").unwrap();
    assert_eq!(database.database_type(), "GeoLite2-Country");
    assert_eq!(database.build_epoch(), 1_792_695_177);
    let networks = each_address(
        "source-data/GeoLite2-Country-Test.json",
        |address, record| {
            let code = |pointer| {
                record?
                    .pointer(pointer)
                    .map(|code| code.as_str().unwrap().to_owned())
            };
            let expected = record.map(|_| {
                [
                    code("/continent/code"),
                    code("/country/iso_code"),
                    code("/registered_country/iso_code"),
                ]
            });
            for address in [address, mapped(address)] {
                let found = database.country(address).unwrap().map(|found| {
                    [found.continent, found.country, found.registered_country]
                        .map(|code| code.map(|code| code.as_str().to_owned()))
                });
                assert_eq!(found, expected, "{address}");
            }
        },
    );
    assert_eq!(networks, 244);
}

#[test]
fn an_asn_database_gives_the_fields_of_its_source() {
    let database = open("test-data/GeoLite2-ASN-Test.mmdb").unwrap();
    assert_eq!(database.database_type(), "GeoLite2-ASN");
    let networks = each_address("source-data/GeoLite2-ASN-Test.json", |address, record| {
        let expected = record.map(|record| AutonomousSystem {
            number: record
                .get("autonomous_system_number")
                .map(|number| u32::try_from(number.as_u64().unwrap()).unwrap()),
            organisation: record
                .get("autonomous_system_organization")
                .map(|organisation| organisation.as_str().unwrap()),
        });
        for address in [address, mapped(address)] {
            assert_eq!(
                database.autonomous_system(address),
                Ok(expected),
                "{address}"
            );
        }
    });
    assert_eq!(networks, 720);
}

/// The networks upstream's `WriteIPv4TestDB` and `WriteIPv6TestDB` make of their ranges: the first and the last address,
/// the first one being the record's `ip`.
const IPV4_NETWORKS: [(&str, &str); 6] = [
    ("1.1.1.1", "1.1.1.1"),
    ("1.1.1.2", "1.1.1.3"),
    ("1.1.1.4", "1.1.1.7"),
    ("1.1.1.8", "1.1.1.15"),
    ("1.1.1.16", "1.1.1.31"),
    ("1.1.1.32", "1.1.1.32"),
];
const IPV6_NETWORKS: [(&str, &str); 5] = [
    ("::1:ffff:ffff", "::1:ffff:ffff"),
    ("::2:0:0", "::2:0:3f"),
    ("::2:0:40", "::2:0:4f"),
    ("::2:0:50", "::2:0:57"),
    ("::2:0:58", "::2:0:59"),
];

#[test]
fn the_three_record_sizes_give_the_record_of_each_network() {
    for size in [24, 28, 32] {
        let name = |kind| format!("test-data/MaxMind-DB-test-{kind}-{size}.mmdb");
        let field = |database: &Database, address: &str| ip_field(database, address).unwrap();

        let ipv4 = open(&name("ipv4")).unwrap();
        let mixed = open(&name("mixed")).unwrap();
        for (first, last) in IPV4_NETWORKS {
            for address in [first, last] {
                assert_eq!(field(&ipv4, address).as_deref(), Some(first), "{size}");
                assert_eq!(
                    field(&ipv4, &format!("::ffff:{address}")).as_deref(),
                    Some(first)
                );
                let bytes = address.parse::<Ipv4Addr>().unwrap().octets();
                let [a, b, c, d] = bytes;
                let in_ipv6 = format!("::{first}");
                for alias in [
                    address.to_owned(),
                    format!("::{address}"),
                    format!("::ffff:{address}"),
                    format!("2002:{a:x}{b:02x}:{c:x}{d:02x}::"),
                ] {
                    assert_eq!(field(&mixed, &alias).as_ref(), Some(&in_ipv6), "{alias}");
                }
            }
        }
        for address in ["1.1.1.0", "1.1.1.33", "0.0.0.0", "255.255.255.255"] {
            assert_no_record(&ipv4, address);
            assert_no_record(&mixed, address);
        }

        let ipv6 = open(&name("ipv6")).unwrap();
        for (first, last) in IPV6_NETWORKS {
            for address in [first, last] {
                assert_eq!(field(&ipv6, address).as_deref(), Some(first), "{size}");
                assert_eq!(field(&mixed, address).as_deref(), Some(first), "{size}");
                assert_no_record(&ipv4, address);
            }
        }
        // The first bits are those of 1.1.1.1.
        assert_no_record(&ipv4, "101:101::");
        for address in ["::1:ffff:fffe", "::2:0:5a", "::", "1.1.1.1"] {
            assert_no_record(&ipv6, address);
        }
    }
}

/// No fixture has a tree large enough to set the first bits of a record.
#[test]
fn a_node_has_the_layout_of_its_record_size() {
    let node = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0];
    for (size, bytes, left, right) in [
        (RecordSize::Bits24, 6, 0x12_3456, 0x78_9abc),
        (RecordSize::Bits28, 7, 0x712_3456, 0x89a_bcde),
        (RecordSize::Bits32, 8, 0x1234_5678, 0x9abc_def0),
    ] {
        assert_eq!(size.node_bytes(), bytes);
        assert_eq!(size.record(&node, false), Some(left), "{size:?}");
        assert_eq!(size.record(&node, true), Some(right), "{size:?}");
        assert_eq!(size.record(&node[..bytes - 1], true), None, "{size:?}");
    }
}

#[test]
fn every_type_is_stepped_over() {
    let types = open("test-data/MaxMind-DB-test-decoder.mmdb").unwrap();
    for address in [
        "0.0.0.0",
        "1.1.1.1",
        "255.255.255.255",
        "1000::1234:1",
        "abcd::1",
    ] {
        assert_other_record(&types, address);
    }
    let pointers = open("test-data/MaxMind-DB-test-pointer-decoder.mmdb").unwrap();
    for address in ["1.0.0.0", "1.1.1.0"] {
        assert_other_record(&pointers, address);
    }
    let nested = open("test-data/MaxMind-DB-test-nested.mmdb").unwrap();
    assert_other_record(&nested, "1.1.1.1");
}

#[test]
fn a_record_that_is_no_map_is_an_error() {
    let strings = open("test-data/MaxMind-DB-string-value-entries.mmdb").unwrap();
    assert_fails(&strings, "1.1.1.1", FormatError::UnexpectedType);
    assert_no_record(&strings, "1.1.1.33");

    // The record covers `::/64`, so an IPv4 address reaches it before 96 bits are read.
    let shallow = open("test-data/MaxMind-DB-no-ipv4-search-tree.mmdb").unwrap();
    assert_fails(&shallow, "1.1.1.1", FormatError::UnexpectedType);
    assert_fails(&shallow, "::1", FormatError::UnexpectedType);
    assert_no_record(&shallow, "1::");
}

#[test]
fn metadata_may_hold_pointers() {
    let database = open("test-data/MaxMind-DB-test-metadata-pointers.mmdb").unwrap();
    assert_eq!(database.database_type(), "Lots of pointers in metadata");
}

#[test]
fn another_kind_of_database_opens_and_says_its_type() {
    let city = open("test-data/GeoLite2-City-Test.mmdb").unwrap();
    assert_eq!(city.database_type(), "GeoLite2-City");
}

#[test]
fn a_hostile_database_is_refused_or_bounded() {
    let refused = open("test-data/GeoIP2-City-Test-Invalid-Node-Count.mmdb");
    assert_eq!(refused.unwrap_err(), OpenError::TreeSize);

    let pointers = open("test-data/MaxMind-DB-test-broken-pointers-24.mmdb").unwrap();
    assert_fails(&pointers, "1.1.1.16", FormatError::Truncated);
    assert_fails(&pointers, "1.1.1.32", FormatError::Tree);
    assert_other_record(&pointers, "1.1.1.1");

    let tree = open("test-data/MaxMind-DB-test-broken-search-tree-24.mmdb").unwrap();
    assert_fails(&tree, "255.255.255.255", FormatError::Tree);
    assert_other_record(&tree, "1.1.1.1");

    for (name, error) in [
        ("pointer-decoder-dos", FormatError::UnexpectedType),
        ("pointer-decoder-dos-ipv6", FormatError::UnexpectedType),
        (
            "decoder-value-limit-pointer-heavy",
            FormatError::UnexpectedType,
        ),
        (
            "payload-amplification-dos-string",
            FormatError::UnexpectedType,
        ),
        ("decode-path-shared-budget", FormatError::Budget),
    ] {
        let database = open(&format!("test-data/MaxMind-DB-test-{name}.mmdb")).unwrap();
        assert_fails(&database, "1.2.3.4", error);
    }

    // 2,228,190 bytes for a reader that copies each string; this one keeps the 65,535 of `database_type`.
    let payload = open("test-data/MaxMind-DB-test-metadata-payload-limit.mmdb").unwrap();
    assert_eq!(payload.database_type().len(), 65_535);
}

/// What a file of `bad-data/` does: the open's error, or the lookup of an address.
enum Bad {
    Refused(OpenError),
    Fails(&'static str, FormatError),
    OtherRecord(&'static str),
    NoRecord(&'static str),
}

/// Every file of `bad-data/`, against upstream's description of it where it has one.
const BAD_DATA: [(&str, Bad); 51] = {
    use Bad::{Fails, NoRecord, OtherRecord, Refused};
    use FormatError::{Budget, Tree, Truncated, UnexpectedType, UnknownType};
    use OpenError::{Metadata, RepeatedKey, TreeSize, Version};
    [
        ("boolean-size-2", Fails("1.2.3.4", UnexpectedType)),
        ("container-type", Fails("1.2.3.4", UnknownType)),
        ("corrupt-search-tree", OtherRecord("1.2.3.4")),
        (
            "data-contains-metadata-marker",
            Fails("1.2.3.4", UnexpectedType),
        ),
        (
            "data-ends-at-metadata-marker",
            Fails("1.2.3.4", UnexpectedType),
        ),
        (
            "data-extends-into-metadata-marker",
            Fails("1.2.3.4", Truncated),
        ),
        ("data-section-1-byte", OtherRecord("1.2.3.4")),
        ("data-section-2-bytes", Fails("1.2.3.4", UnexpectedType)),
        ("data-section-empty", NoRecord("1.2.3.4")),
        ("data-section-truncated-size", Fails("1.2.3.4", Truncated)),
        ("deep-array-nesting", Fails("1.2.3.4", UnexpectedType)),
        ("deep-nesting", Fails("1.2.3.4", Budget)),
        ("empty-array-last-in-metadata", OtherRecord("1.2.3.4")),
        ("empty-map-last-in-metadata", OtherRecord("1.2.3.4")),
        ("end-marker-type", Fails("1.2.3.4", UnknownType)),
        ("extended-type-0", Fails("1.2.3.4", UnknownType)),
        ("extended-type-9", Fails("1.2.3.4", UnknownType)),
        ("major-version-3", Refused(Version(3))),
        ("metadata-marker-only", Refused(Metadata(Truncated))),
        ("metadata-truncated-size", Refused(Metadata(Truncated))),
        ("no-data-separator", Refused(TreeSize)),
        ("no-search-tree", Refused(TreeSize)),
        ("non-string-bytes-map-key", Fails("1.2.3.4", UnexpectedType)),
        (
            "non-string-description-key",
            Refused(Metadata(UnexpectedType)),
        ),
        ("non-string-map-key", Fails("1.2.3.4", UnexpectedType)),
        ("non-string-nested-map-key", OtherRecord("1.2.3.4")),
        (
            "non-string-pointer-map-key",
            Fails("1.2.3.4", UnexpectedType),
        ),
        ("offset-integer-overflow", Refused(Metadata(Truncated))),
        ("oversized-array", Fails("1.2.3.4", UnexpectedType)),
        ("oversized-map", Fails("1.2.3.4", Truncated)),
        ("pointer-into-metadata", Fails("1.2.3.4", Truncated)),
        ("pointers-to-scalars", OtherRecord("0.0.0.0")),
        ("record-points-at-metadata-marker", Fails("128.0.0.1", Tree)),
        ("repeated-description-key", Refused(RepeatedKey)),
        ("repeated-metadata-key", Refused(RepeatedKey)),
        ("repeated-node-count", Refused(RepeatedKey)),
        ("repeated-pointer-key", Refused(RepeatedKey)),
        ("search-tree-deeper-than-address", Fails("0.0.0.0", Tree)),
        ("separator-record-max-left", Fails("1.2.3.4", Tree)),
        ("separator-record-min-left", Fails("1.2.3.4", Tree)),
        ("separator-record-min-right", Fails("128.0.0.1", Tree)),
        ("short-data-separator", Refused(TreeSize)),
        ("uint64-max-epoch", OtherRecord("1.2.3.4")),
        ("cyclic-data-structure", Refused(Metadata(Truncated))),
        ("invalid-bytes-length", Refused(Metadata(Truncated))),
        (
            "invalid-data-record-offset",
            Refused(Metadata(UnexpectedType)),
        ),
        ("invalid-map-key-length", Refused(Metadata(Truncated))),
        ("invalid-string-length", Refused(Metadata(Truncated))),
        ("metadata-is-an-uint128", Refused(Metadata(Truncated))),
        ("unexpected-bytes", Refused(Metadata(Truncated))),
        ("bad-unicode-in-map-key", Fails("1.2.3.4", Tree)),
    ]
};

#[test]
fn a_bad_file_does_as_upstream_says() {
    let mut read = BTreeSet::new();
    for directory in ["libmaxminddb", "maxminddb-golang", "maxminddb-python"] {
        let directory = format!("bad-data/{directory}");
        for file in fs::read_dir(Path::new(FIXTURES).join(&directory)).unwrap() {
            let file = file.unwrap().file_name().into_string().unwrap();
            let stem = file.strip_suffix(".mmdb").unwrap();
            let name = stem.strip_prefix("libmaxminddb-").unwrap_or(stem);
            let (name, expected) = BAD_DATA
                .iter()
                .find(|(known, _)| *known == name)
                .unwrap_or_else(|| panic!("{file} is not in the table"));
            read.insert(*name);

            let opened = open(&format!("{directory}/{file}"));
            let database = match (opened, expected) {
                (Err(error), Bad::Refused(expected)) => {
                    assert_eq!(error, *expected, "{name}");
                    continue;
                }
                (Ok(database), _) => database,
                (Err(error), _) => panic!("{name} is refused: {error}"),
            };
            match expected {
                Bad::Refused(expected) => panic!("{name} opens, not {expected}"),
                Bad::Fails(address, error) => assert_fails(&database, address, *error),
                Bad::OtherRecord(address) => assert_other_record(&database, address),
                Bad::NoRecord(address) => assert_no_record(&database, address),
            }
            // Whatever else it holds, a lookup ends without a panic.
            for bits in (0..=u32::MAX).step_by(1 << 24) {
                let address = IpAddr::from(Ipv4Addr::from_bits(bits));
                let _ = database.country(address);
                let _ = database.autonomous_system(address);
            }
        }
    }
    assert_eq!(read.len(), BAD_DATA.len());
}

#[test]
fn the_edges_of_upstreams_bad_files() {
    let bad = |name| open(&format!("bad-data/libmaxminddb/libmaxminddb-{name}.mmdb")).unwrap();
    assert_eq!(bad("uint64-max-epoch").build_epoch(), u64::MAX);
    let scalars = bad("pointers-to-scalars");
    assert_no_record(&scalars, "64.0.0.0");
    assert_fails(&scalars, "128.0.0.0", FormatError::UnexpectedType);
    assert_fails(&scalars, "192.0.0.0", FormatError::UnexpectedType);
    assert_fails(
        &bad("search-tree-deeper-than-address"),
        "255.255.255.255",
        FormatError::Tree,
    );
    assert_no_record(&bad("record-points-at-metadata-marker"), "0.0.0.0");
}

// Files made here.

const BYTES: u8 = 4;
const UINT16: u8 = 5;
const UINT32: u8 = 6;
const UINT64: u8 = 9;
const MAP: u8 = 7;
const ARRAY: u8 = 11;

/// The control bytes of a value of `kind`, in the shortest form of its size.
fn control(kind: u8, size: usize) -> Vec<u8> {
    let (low, base, count) = match size {
        0..29 => (u8::try_from(size).unwrap(), size, 0),
        29..285 => (29, 29, 1),
        285..65_821 => (30, 285, 2),
        _ => (31, 65_821, 3),
    };
    let mut bytes = if kind > 7 {
        vec![low, kind - 7]
    } else {
        vec![kind << 5 | low]
    };
    let more = u32::try_from(size - base).unwrap().to_be_bytes();
    bytes.extend(&more[4 - count..]);
    bytes
}

fn value(kind: u8, payload: &[u8]) -> Vec<u8> {
    [control(kind, payload.len()), payload.to_vec()].concat()
}

fn text(text: &str) -> Vec<u8> {
    value(2, text.as_bytes())
}

fn map(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut bytes = control(MAP, entries.len());
    for (key, value) in entries {
        bytes.extend(text(key));
        bytes.extend(value);
    }
    bytes
}

/// The metadata of a tree of one node, whose records have 24 bits, of IPv4 addresses.
fn metadata() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("node_count", value(UINT32, &[1])),
        ("record_size", value(UINT16, &[24])),
        ("ip_version", value(UINT16, &[4])),
        ("database_type", text("Test")),
        ("binary_format_major_version", value(UINT16, &[2])),
        ("build_epoch", value(UINT64, &[1, 0])),
    ]
}

/// A file whose one node gives every address the record at the start of `data`.
fn file(data: &[u8], metadata: &[u8]) -> Vec<u8> {
    [&[0, 0, 17, 0, 0, 17], &[0; 16][..], data, MARKER, metadata].concat()
}

fn holding(data: &[u8]) -> Database {
    Database::open(file(data, &map(&metadata()))).unwrap()
}

fn opened(metadata: &[(&str, Vec<u8>)]) -> Result<Database, OpenError> {
    Database::open(file(&map(&[]), &map(metadata)))
}

const NUMBER: &str = "autonomous_system_number";
const ORGANISATION: &str = "autonomous_system_organization";

fn number(data: &[u8]) -> Result<Option<u32>, FormatError> {
    let database = holding(data);
    let found = database.autonomous_system(ip("1.2.3.4"))?;
    Ok(found.unwrap().number)
}

fn organisation(data: &[u8]) -> Result<Option<String>, FormatError> {
    let database = holding(data);
    let found = database.autonomous_system(ip("1.2.3.4"))?;
    Ok(found.unwrap().organisation.map(str::to_owned))
}

#[test]
fn every_form_of_a_size_is_read_and_stepped_over() {
    for size in [
        0, 28, 29, 30, 284, 285, 286, 1024, 1025, 65_820, 65_821, 65_822, 140_000,
    ] {
        let long = "é".repeat(size / 2) + &"x".repeat(size % 2);
        let mut entries = vec![
            ("bytes", value(BYTES, long.as_bytes())),
            ("text", text(&long)),
            (NUMBER, value(UINT32, &[7])),
        ];
        assert_eq!(number(&map(&entries)), Ok(Some(7)), "{size}");

        entries.push((ORGANISATION, text(&long)));
        let expected = if size <= 1024 {
            Ok(Some(long))
        } else {
            Err(FormatError::Length)
        };
        assert_eq!(organisation(&map(&entries)), expected, "{size}");
    }
}

#[test]
fn the_last_of_two_equal_keys_counts() {
    let record = map(&[
        (NUMBER, value(UINT32, &[1])),
        (ORGANISATION, text("first")),
        (NUMBER, value(UINT32, &[2])),
        (ORGANISATION, text("last")),
    ]);
    assert_eq!(number(&record), Ok(Some(2)));
    assert_eq!(organisation(&record), Ok(Some("last".to_owned())));

    let codes = map(&[("iso_code", text("GB")), ("iso_code", text("FR"))]);
    let found = holding(&map(&[("country", codes)])).country(ip("1.2.3.4"));
    assert_eq!(found.unwrap().unwrap().country.unwrap().as_str(), "FR");
}

#[test]
fn every_form_of_a_pointer_leads_to_its_offset() {
    let high: u32 = 526_336 + (1 << 24) + 5;
    for (pointer, offset) in [
        (vec![0b0010_0000, 200], 200),
        (vec![0b0010_0111, 0xff], 2047),
        (vec![0b0010_1000, 0, 0], 2048),
        (vec![0b0010_1111, 0xff, 0xff], 526_335),
        (vec![0b0011_0000, 0, 0, 0], 526_336),
        (vec![0b0011_0001, 0, 0, 5], high),
        // The three low bits say nothing in this form.
        (vec![0b0011_1111, 0, 0, 1, 0], 256),
    ] {
        // In a value and, for the number, in a key.
        let mut data = control(MAP, 2);
        data.extend(text(ORGANISATION));
        data.extend(&pointer);
        data.extend(&pointer);
        data.extend(value(UINT16, &[9]));
        data.resize(usize::try_from(offset).unwrap(), 0);
        data.extend(text(NUMBER));
        assert_eq!(organisation(&data), Ok(Some(NUMBER.to_owned())), "{offset}");
        assert_eq!(number(&data), Ok(Some(9)), "{offset}");
        // One byte less and the target is cut.
        data.pop();
        assert_eq!(number(&data), Err(FormatError::Truncated), "{offset}");
    }
}

#[test]
fn a_pointer_to_a_pointer_is_refused() {
    // The first points at the second, and the second at itself.
    let record = |key: &str| {
        map(&[
            (key, vec![0b0010_0000, 100]),
            ("other", vec![0b0010_0000, 0]),
        ])
    };
    for (key, expected) in [
        (NUMBER, Err(FormatError::PointerToPointer)),
        // Nothing asks for the value: the pointer is stepped over.
        ("else", Ok(None)),
    ] {
        let mut data = record(key);
        data.resize(100, 0);
        data.extend([0b0010_0000, 100]);
        assert_eq!(number(&data), expected, "{key}");
    }
}

#[test]
fn a_map_behind_a_pointer_leaves_the_position_after_the_pointer() {
    let mut data = map(&[
        ("country", vec![0b0010_0000, 100]),
        ("registered_country", map(&[("iso_code", text("fr"))])),
        ("continent", map(&[("code", text("EU"))])),
    ]);
    data.resize(100, 0);
    data.extend(map(&[("names", map(&[])), ("iso_code", text("GB"))]));
    let found = holding(&data).country(ip("1.2.3.4")).unwrap().unwrap();
    let codes = [found.continent, found.country, found.registered_country]
        .map(|code| code.unwrap().as_str().to_owned());
    assert_eq!(codes, ["EU", "GB", "fr"]);
}

#[test]
fn a_number_fits_its_type_and_32_bits() {
    for (kind, payload, expected) in [
        (UINT16, &[][..], Ok(Some(0))),
        (UINT16, &[1, 2], Ok(Some(258))),
        (UINT16, &[0, 0, 1], Err(FormatError::Integer)),
        (UINT32, &[1, 2, 3], Ok(Some(66_051))),
        (UINT32, &[0xff; 4], Ok(Some(u32::MAX))),
        (UINT32, &[0; 5], Err(FormatError::Integer)),
        (UINT64, &[0, 0, 0, 0, 1, 0, 0, 0], Ok(Some(1 << 24))),
        (UINT64, &[1, 0, 0, 0, 0], Err(FormatError::Integer)),
        (UINT64, &[0; 9], Err(FormatError::Integer)),
        (2, b"15169", Err(FormatError::UnexpectedType)),
        // A signed and a 128-bit integer.
        (8, &[1], Err(FormatError::UnexpectedType)),
        (10, &[1], Err(FormatError::UnexpectedType)),
    ] {
        let record = map(&[(NUMBER, value(kind, payload))]);
        assert_eq!(number(&record), expected, "{kind} {payload:?}");
    }
}

#[test]
fn a_code_is_two_letters() {
    for (code, valid) in [
        ("GB", true),
        ("gb", true),
        ("", false),
        ("G", false),
        ("GBR", false),
        ("G1", false),
        ("1G", false),
        ("é", false),
    ] {
        let record = map(&[("country", map(&[("iso_code", text(code))]))]);
        let found = holding(&record).country(ip("1.2.3.4"));
        if valid {
            let country = found.unwrap().unwrap().country.unwrap();
            assert_eq!(country.as_str(), code);
        } else {
            assert_eq!(found, Err(FormatError::Code), "{code}");
        }
    }
}

#[test]
fn an_organisation_is_utf_8_or_the_lookup_fails() {
    let record = map(&[(ORGANISATION, value(2, b"Caf\xe9"))]);
    assert_eq!(organisation(&record), Err(FormatError::Text));
}

/// The largest record of the two sources, each key and value counted, is far within the budget.
#[test]
fn the_budget_is_ten_times_the_largest_record() {
    fn values(record: &Json) -> u32 {
        match record {
            Json::Object(entries) => {
                1 + entries.values().map(|value| 1 + values(value)).sum::<u32>()
            }
            Json::Array(items) => 1 + items.iter().map(values).sum::<u32>(),
            _ => 1,
        }
    }
    let mut largest = 0;
    for source in ["GeoLite2-Country-Test", "GeoLite2-ASN-Test"] {
        each_address(&format!("source-data/{source}.json"), |_, record| {
            largest = largest.max(record.map_or(0, values));
        });
    }
    assert_eq!(largest, 99);
    assert_eq!(BUDGET / largest, 10);
}

#[test]
fn a_record_ends_at_its_budget() {
    // The map, then a key and a value for each entry.
    let most = usize::try_from(BUDGET).unwrap() / 2 - 1;
    let entries = |count| map(&vec![("", text("")); count]);
    assert_eq!(number(&entries(most)), Ok(None));
    assert_eq!(number(&entries(most + 1)), Err(FormatError::Budget));

    // An unwanted map that declares 16,843,036 pairs, and has them.
    let mut pairs = control(MAP, 1);
    pairs.extend(text("names"));
    pairs.extend(control(MAP, 16_843_036));
    pairs.resize(40_000_000, 2 << 5);
    assert_eq!(number(&pairs), Err(FormatError::Budget));

    // 1,000 arrays in each other, and the number after them: no depth, only a count.
    let mut nested = control(MAP, 2);
    nested.extend(text("names"));
    nested.extend([1, ARRAY - 7].repeat(1000));
    nested.extend(text(""));
    nested.extend(text(NUMBER));
    nested.extend(value(UINT16, &[3]));
    assert_eq!(number(&nested), Ok(Some(3)));

    let keys: Vec<String> = (0..BUDGET).map(|key| key.to_string()).collect();
    let mut many = metadata();
    many.extend(keys.iter().map(|key| (key.as_str(), text(""))));
    assert_eq!(
        opened(&many).unwrap_err(),
        OpenError::Metadata(FormatError::Budget)
    );
}

#[test]
fn metadata_lacking_a_key_or_with_a_wrong_one_is_refused() {
    assert_eq!(opened(&metadata()).unwrap().build_epoch(), 256);
    for (index, (key, _)) in metadata().iter().enumerate() {
        let mut without = metadata();
        without.remove(index);
        assert_eq!(opened(&without).unwrap_err(), OpenError::MissingKey(key));

        let mut twice = metadata();
        twice.push(without[0].clone());
        assert_eq!(opened(&twice).unwrap_err(), OpenError::RepeatedKey);

        let mut wrong = metadata();
        wrong[index].1 = map(&[]);
        let error = OpenError::Metadata(FormatError::UnexpectedType);
        assert_eq!(opened(&wrong).unwrap_err(), error);
    }
    for (key, wrong, error) in [
        (
            "record_size",
            value(UINT16, &[26]),
            OpenError::RecordSize(26),
        ),
        ("ip_version", value(UINT16, &[5]), OpenError::IpVersion(5)),
        ("node_count", value(UINT32, &[2]), OpenError::TreeSize),
        ("node_count", value(UINT64, &[0xff; 8]), OpenError::TreeSize),
        (
            "database_type",
            value(2, b"\xff"),
            OpenError::Metadata(FormatError::Text),
        ),
        (
            "binary_format_major_version",
            value(UINT16, &[1]),
            OpenError::Version(1),
        ),
    ] {
        let mut metadata = metadata();
        for (_, value) in metadata.iter_mut().filter(|(name, _)| *name == key) {
            value.clone_from(&wrong);
        }
        assert_eq!(opened(&metadata).unwrap_err(), error, "{key}");
    }
}

#[test]
fn an_unknown_type_in_the_metadata_is_refused_when_the_version_is_known() {
    let mut metadata = metadata();
    metadata.insert(0, ("new", value(16, &[])));
    assert_eq!(
        opened(&metadata).unwrap_err(),
        OpenError::Metadata(FormatError::UnknownType)
    );
}

#[test]
fn the_metadata_is_in_the_last_128_kib() {
    let mut file = file(&map(&[]), &map(&metadata()));
    let marker = file.windows(MARKER.len()).position(|at| at == MARKER);
    file.resize(marker.unwrap() + 128 * 1024, 0);
    assert_other_record(&Database::open(file.clone()).unwrap(), "1.2.3.4");
    file.push(0);
    assert_eq!(Database::open(file).unwrap_err(), OpenError::NoMetadata);
    assert_eq!(Database::open(vec![]).unwrap_err(), OpenError::NoMetadata);
}

#[test]
fn errors_and_values_say_what_they_are() {
    for (error, text) in [
        (OpenError::NoMetadata, "no MaxMind DB metadata in the file"),
        (
            OpenError::Metadata(FormatError::Budget),
            "the metadata: too many values",
        ),
        (
            OpenError::MissingKey("node_count"),
            "the metadata has no `node_count`",
        ),
    ] {
        assert_eq!(error.to_string(), text);
    }
    assert_eq!(format!("{:?}", Code::new(b"GB").unwrap()), "GB");
    let database = opened(&metadata()).unwrap();
    assert_eq!(
        format!("{database:?}"),
        "Database { database_type: \"Test\", build_epoch: 256, .. }"
    );
}
