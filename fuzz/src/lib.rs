// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Fuzz entry points: one function per parser of outside data, each fed arbitrary bytes and required never to panic
//! (D22).
//!
//! `cargo-fuzz` (nightly) reaches them through the shims in `fuzz_targets/`; `cargo test --lib` (stable,
//! `just fuzz-smoke`) replays the seeds plus mutated variants, one test per target of [`TARGETS`]. A target adds a
//! function here, a shim in `fuzz_targets/`, a `[[bin]]` in `Cargo.toml`, an entry in `targets!` and seeds in
//! `seeds/<target>/`. A target may read more seeds from the repository (`smoke::seeds`): `seclang` replays every
//! CRS configuration file, and the GeoIP targets the test databases of `crates/geoip` alone. To start libFuzzer from
//! them too, name their directories: `cargo fuzz run seclang seeds/seclang ../third_party/coreruleset/rules`.

#![forbid(unsafe_code)]

#[cfg(test)]
mod smoke;

use std::cell::Cell;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use spop::{FramePayload, SpopFrame};
use tokio_util::codec::{Decoder, Encoder};

use foulwaf_address::MinPrefix;
use foulwaf_crowdsec::Store;
use foulwaf_engine::libinjection;
use foulwaf_engine::transform::Transformation;
use foulwaf_engine::{Connection, Program, Resolver, Source, UniqueId};
use foulwaf_geoip::{Database, FormatError, OpenError};
use foulwaf_runtime::{
    Code, ConfigFile, Country, Denial, Failure, List, Location, Request, Runtime, Summary,
};
use foulwaf_spoa::ack::{Answer, FrameSize, Target};
use foulwaf_spoa::codec::{Codec, Error as CodecError};

/// A fuzz entry point.
pub type Entry = fn(&[u8]);

/// Lists the targets once, as [`TARGETS`] and as one smoke test each, `survives::<name>`, which the test harness runs
/// in parallel.
macro_rules! targets {
    ($($name:ident),+ $(,)?) => {
        /// Every target by name; `fuzz_targets/<name>.rs` and this list stay in step (checked by the smoke test).
        pub const TARGETS: &[(&str, Entry)] = &[$((stringify!($name), $name)),+];

        /// Each target on its seeds and their variants.
        #[cfg(test)]
        mod survives {
            $(
                #[test]
                fn $name() {
                    crate::smoke::survives(stringify!($name), crate::$name);
                }
            )+
        }
    };
}

targets!(
    seclang,
    transforms,
    urlencoded,
    json,
    xml,
    multipart,
    pmfile,
    detect_sqli,
    detect_xss,
    request_line,
    cookies,
    runtime_config,
    list_file,
    geoip_file,
    geoip_compare,
    crowdsec_stream,
    go_duration,
    audit_record,
    spoa_headers,
    spoa_notify,
    spoa_codec,
    spoa_accept,
    ops_rules_query,
    ip_match
);

/// Answers every include with the same small file, so that includes load and chain without the input growing.
struct Canned;

impl Resolver for Canned {
    fn resolve(&self, _name: &str) -> Option<Vec<u8>> {
        Some(b"SecMarker included\nSecRule ARGS \"@eq 1\" \"id:1,pass\"\n".to_vec())
    }
}

/// Arbitrary bytes as a SecLang configuration: it compiles or it fails with an error, and never panics.
///
/// The engine refuses a source that is not UTF-8 (D53), so a mutated byte would end most runs at the first line. The
/// bytes go through `from_utf8_lossy` first, so that they reach the parser.
pub fn seclang(data: &[u8]) {
    let text = String::from_utf8_lossy(data);
    let source = Source {
        name: "fuzz.conf",
        text: text.as_bytes(),
    };
    drop(Program::compile(&[source], &Canned));
}

/// Arbitrary bytes as the runtime's YAML configuration: it parses into typed settings or fails with an error, and
/// never panics (D30). The unknown keys and the mapping shapes are the seeds (`seeds/runtime_config/`).
///
/// The bytes up to the first NUL are the config file; the rest, if any, is what every application file it names holds
/// (D107), so that the run reads no disk. Both go through the loader's own reading, which refuses what is not UTF-8.
/// The seeds that set both parts are `*.bin`.
pub fn runtime_config(data: &[u8]) {
    std::hint::black_box(parse_runtime_config(data));
}

/// [`runtime_config`], and how many application files the config read.
fn parse_runtime_config(data: &[u8]) -> usize {
    let (config, application) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => data.split_at(at),
        None => (data, &[][..]),
    };
    let application = application.get(1..).unwrap_or_default();
    let reads = Cell::new(0);
    drop(foulwaf_runtime::ConfigFile::from_bytes_with(
        PathBuf::from("/fuzz/fuzz.yaml"),
        config.to_vec(),
        &|_| {
            reads.set(reads.get() + 1);
            Ok(application.to_vec())
        },
    ));
    reads.get()
}

/// The config of [`list_file`]: a list for each format.
const LISTS_CONFIG: &str = "bind: 127.0.0.1:1
lists:
  - {name: text, sources: [{file: a}]}
  - {name: jsonl, sources: [{file: a, format: jsonl, field: ip}]}
";

/// Arbitrary bytes as a file of a list (D81, D242), in both formats: every line is taken, skipped or counted, and
/// never a panic (D10). A line of the `text` file that `std` reads as an address is in the list.
///
/// The seeds (`seeds/list_file/`) are the files of the tests of `crates/runtime/src/list/tests.rs`: comments, ranges,
/// IPv4-mapped forms, entries too broad or that are no address, and the lines of a `jsonl` file.
///
/// # Panics
///
/// When the list does not hold an address of its file, which is the finding, or when the fixed config does not load.
pub fn list_file(data: &[u8]) {
    static CONFIG: OnceLock<ConfigFile> = OnceLock::new();
    let file = CONFIG.get_or_init(|| {
        ConfigFile::from_bytes(
            PathBuf::from("/fuzz/lists.yaml"),
            LISTS_CONFIG.as_bytes().to_vec(),
        )
        .unwrap_or_else(|error| unreachable!("the config of list_file is valid: {error}"))
    });
    let [text, jsonl] = &file.config().lists[..] else {
        unreachable!("the config of list_file has two lists");
    };
    let build = |list: &List| {
        list.build(Path::new("/fuzz"), &|_| Ok(data.to_vec()))
            .unwrap_or_else(|error| unreachable!("the file is the input: {error}"))
    };
    drop(build(jsonl));
    let text = build(text);
    for line in data.split(|byte| *byte == b'\n') {
        let address = std::str::from_utf8(line.trim_ascii())
            .ok()
            .and_then(|line| line.parse::<IpAddr>().ok());
        if let Some(address) = address {
            assert!(text.contains(address), "{address} is not in its list");
        }
    }
}

/// Arbitrary bytes as what the LAPI answers to a pull of its decision stream (D253): it is read or it is an error, and
/// never a panic (D10). Applied to an empty store and put in place of what another holds, it leaves the same bans, and
/// none once the longest duration of Go is over.
///
/// The seeds (`seeds/crowdsec_stream/`) are recorded answers of `crates/crowdsec/tests/fixtures/`, one of each form, and
/// the hostile decisions of the crate's tests.
///
/// # Panics
///
/// When the two stores differ, or a ban outlives its time: that is the finding.
pub fn crowdsec_stream(data: &[u8]) {
    let read = || foulwaf_crowdsec::Answer::read(data, MinPrefix::default());
    let (Ok(delta), Ok(startup)) = (read(), read()) else {
        return;
    };
    let now = Instant::now();
    let mut store = Store::default();
    assert!(store.apply(delta, now).is_ok(), "an answer fits in a store");
    let bans = store.addresses();
    let held: usize = store.origins().map(|(_, count)| count).sum();
    assert!(held == 0 || store.next_expiry().is_some());

    store.replace(startup, now);
    assert_eq!(store.addresses(), bans);

    let end = now + Duration::from_nanos(i64::MAX.unsigned_abs());
    assert_eq!(store.expire(end).expired, held);
    assert_eq!(store.addresses(), Store::default().addresses());
}

/// Arbitrary bytes as a duration of Go (D253): the same with a sign before it, but for the smallest, which has no
/// opposite, and never a panic (D10). The seeds (`seeds/go_duration/`) are texts of the crate's tests.
///
/// # Panics
///
/// When a sign changes more than the sign: that is the finding.
pub fn go_duration(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let read = foulwaf_crowdsec::go_duration(text);
    if !text.starts_with(['+', '-']) {
        assert_eq!(foulwaf_crowdsec::go_duration(&format!("+{text}")), read);
        let negative = foulwaf_crowdsec::go_duration(&format!("-{text}"));
        assert_eq!(
            negative.filter(|&negative| negative != i64::MIN),
            read.map(|read| -read)
        );
    }
}

/// Arbitrary bytes as the `Accept` header of a scrape of `/metrics`: an exposition chosen, and never a panic (D22,
/// D160). The seeds (`seeds/spoa_accept/`) are the headers of the `negotiate` tests of `apps/spoa/src/ops/tests.rs`.
pub fn spoa_accept(data: &[u8]) {
    std::hint::black_box(foulwaf_spoa::ops::Exposition::negotiate(data));
}

/// Arbitrary bytes as the `headers` argument of `coraza-req`, through both decoders, `req.hdrs_bin` and `req.hdrs`: a
/// whole list or an error, and never a panic (D10, D99).
///
/// The seeds (`seeds/spoa_headers/`) are the inputs of the `hdrs_bin_*` and `hdrs_text_*` tests of
/// `apps/spoa/src/headers.rs`: whole lists, the varint boundaries, and the cut, overlong and trailing forms.
pub fn spoa_headers(data: &[u8]) {
    drop(foulwaf_spoa::headers::decode_binary(data));
    drop(foulwaf_spoa::headers::decode_text(data));
}

/// Arbitrary bytes as the query of the ops port's `/debug/rules` (D190): a query or an error, and never a panic
/// (D10). They go through `from_utf8_lossy` first: hyper hands the request target over as a `str`.
///
/// The seeds (`seeds/ops_rules_query/`) are queries of the tests of `apps/spoa/src/ops/rules.rs`: whole, repeated,
/// out of range, and percent-encoded well and badly.
pub fn ops_rules_query(data: &[u8]) {
    drop(foulwaf_spoa::ops::rules::Query::parse(
        &String::from_utf8_lossy(data),
    ));
}

/// Arbitrary bytes as the file of a GeoIP database (D234, D247): it opens or is refused, the lookups of
/// [`geoip_addresses`] answer or fail, an IPv4-mapped address as its IPv4 one, and never a panic (D10).
///
/// The seeds are the databases of `crates/geoip/tests/fixtures/`.
///
/// # Panics
///
/// When an address and its mapped form have different answers: that is the finding.
pub fn geoip_file(data: &[u8]) {
    let Ok(database) = Database::open(data.to_vec()) else {
        return;
    };
    for address in geoip_addresses(data) {
        let country = database.country(address);
        let autonomous_system = database.autonomous_system(address);
        if let IpAddr::V4(v4) = address {
            let mapped = v4.to_ipv6_mapped().into();
            assert_eq!(country, database.country(mapped));
            assert_eq!(autonomous_system, database.autonomous_system(mapped));
        }
    }
}

/// The addresses to look up in the file `data`: its last 16 bytes, which a reader ignores after the metadata, as an
/// IPv6 address, and the last four as an IPv4 one; then, for the seeds, one address of each half of the IPv4
/// addresses and three that the test databases hold.
fn geoip_addresses(data: &[u8]) -> impl Iterator<Item = IpAddr> {
    let last = data.last_chunk::<16>().copied().unwrap_or_default();
    let [.., a, b, c, d] = last;
    [
        IpAddr::from(last),
        IpAddr::from([a, b, c, d]),
        IpAddr::from([1, 2, 3, 4]),
        IpAddr::from([128, 0, 0, 1]),
        IpAddr::from([2, 125, 160, 216]),
        IpAddr::from([1, 128, 0, 0]),
        IpAddr::from([0x2001, 0x218, 0, 0, 0, 0, 0, 0]),
    ]
    .into_iter()
}

/// The input of [`geoip_file`], given to the `maxminddb` crate too: when both readers answer, they give the same
/// fields, and when only `maxminddb` does, ours has one of the reasons below (D247). When only ours does, the fault is
/// in what it does not read, and nothing is compared.
///
/// # Panics
///
/// When the two differ in another way: that is the finding.
pub fn geoip_compare(data: &[u8]) {
    let Ok(theirs) = maxminddb::Reader::from_source(data) else {
        return;
    };
    let ours = match Database::open(data.to_vec()) {
        Ok(ours) => ours,
        // `maxminddb` lets a key it does not know be given twice, which the format forbids.
        Err(OpenError::RepeatedKey) => return,
        Err(error) => {
            // `maxminddb` has a budget of 65,536 values, ours of 1,024, and a value takes a byte or, behind a
            // pointer, two for two.
            assert_eq!(error, OpenError::Metadata(FormatError::Budget));
            let marker = data
                .windows(14)
                .rposition(|bytes| bytes == b"\xab\xcd\xefMaxMind.com");
            assert!(marker.is_some_and(|at| data.len() - at - 14 >= 512));
            return;
        }
    };
    assert_eq!(ours.database_type(), theirs.metadata().database_type);
    assert_eq!(ours.build_epoch(), theirs.metadata().build_epoch);
    for address in geoip_addresses(data) {
        // `maxminddb` looks a mapped address up in `::ffff:0:0/96`; ours reads it as IPv4 (D81).
        let address = address.to_canonical();
        if address.is_ipv6() && theirs.metadata().ip_version == 4 {
            // An error for `maxminddb`; for ours the database has no record of it.
            assert_eq!(ours.country(address), Ok(None));
            assert_eq!(ours.autonomous_system(address), Ok(None));
            continue;
        }
        let Ok(found) = theirs.lookup(address) else {
            continue;
        };
        if let Ok(expected) = found.decode::<GeoipCountry<'_>>() {
            match ours.country(address) {
                Ok(country) => assert_eq!(
                    country.map(|found| {
                        [found.continent, found.country, found.registered_country]
                            .map(|code| code.map(|code| code.as_str().to_owned()))
                    }),
                    expected.map(|found| found.codes().map(|code| code.map(str::to_owned))),
                    "{address}"
                ),
                // `maxminddb` takes any text as a code.
                Err(FormatError::Code) => assert!(
                    expected.is_some_and(|found| found
                        .codes()
                        .into_iter()
                        .flatten()
                        .any(|code| code.len() != 2
                            || !code.bytes().all(|b| b.is_ascii_alphabetic()))),
                    "{address}: every code has two letters"
                ),
                Err(error) => assert_over_budget(error, &found),
            }
        }
        if let Ok(expected) = found.decode::<GeoipAs<'_>>() {
            match ours.autonomous_system(address) {
                Ok(found) => assert_eq!(
                    found.map(|found| (found.number, found.organisation)),
                    expected.map(|found| (
                        found.autonomous_system_number,
                        found.autonomous_system_organization
                    )),
                    "{address}"
                ),
                // `maxminddb` has no limit of its own.
                Err(FormatError::Length) => assert!(
                    expected
                        .and_then(|found| found.autonomous_system_organization)
                        .is_some_and(|text| text.len() > 1024),
                    "{address}: the organisation is short"
                ),
                Err(error) => assert_over_budget(error, &found),
            }
        }
    }
}

/// `error` is that of our budget of 1,024 values, where `maxminddb` has 65,536, and the record at `found` can need as
/// many: a value costs one, or two behind a pointer. A record that `maxminddb` cannot decode whole is not counted.
#[track_caller]
fn assert_over_budget(error: FormatError, found: &maxminddb::LookupResult<'_, &[u8]>) {
    assert_eq!(error, FormatError::Budget, "only maxminddb answers");
    if let Ok(Some(GeoipCount(values))) = found.decode() {
        assert!(values * 2 >= 1024, "a record of {values} values");
    }
}

/// How many values a record holds, keys included, each pointer followed.
struct GeoipCount(usize);

impl<'de> serde::Deserialize<'de> for GeoipCount {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(GeoipCounter).map(Self)
    }
}

struct GeoipCounter;

/// Methods of a visitor that count one value, whatever it is.
macro_rules! count_one {
    ($($method:ident: $kind:ty),+ $(,)?) => {
        $(fn $method<E>(self, _: $kind) -> Result<usize, E> {
            Ok(1)
        })+
    };
}

impl<'de> serde::de::Visitor<'de> for GeoipCounter {
    type Value = usize;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("any value")
    }

    count_one!(
        visit_bool: bool,
        visit_i64: i64,
        visit_u64: u64,
        visit_u128: u128,
        visit_f64: f64,
        visit_str: &str,
        visit_bytes: &[u8],
    );

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut items: A) -> Result<usize, A::Error> {
        let mut values = 1;
        while let Some(GeoipCount(item)) = items.next_element()? {
            values += item;
        }
        Ok(values)
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut entries: A) -> Result<usize, A::Error> {
        let mut values = 1;
        while let Some((GeoipCount(key), GeoipCount(value))) = entries.next_entry()? {
            values += key + value;
        }
        Ok(values)
    }
}

/// The fields of D234 in a Country record, as `maxminddb` decodes them.
#[derive(serde::Deserialize)]
struct GeoipCountry<'file> {
    #[serde(borrow)]
    continent: Option<GeoipContinent<'file>>,
    #[serde(borrow)]
    country: Option<GeoipPlace<'file>>,
    #[serde(borrow)]
    registered_country: Option<GeoipPlace<'file>>,
}

#[derive(serde::Deserialize)]
struct GeoipContinent<'file> {
    code: Option<&'file str>,
}

#[derive(serde::Deserialize)]
struct GeoipPlace<'file> {
    iso_code: Option<&'file str>,
}

impl<'file> GeoipCountry<'file> {
    fn codes(&self) -> [Option<&'file str>; 3] {
        [
            self.continent.as_ref().and_then(|found| found.code),
            self.country.as_ref().and_then(|found| found.iso_code),
            self.registered_country
                .as_ref()
                .and_then(|found| found.iso_code),
        ]
    }
}

/// The fields of D234 in an ASN record, as `maxminddb` decodes them.
#[derive(serde::Deserialize)]
struct GeoipAs<'file> {
    autonomous_system_number: Option<u32>,
    autonomous_system_organization: Option<&'file str>,
}

/// The bytes up to the first NUL are an `@ipMatch` operand, the rest is a value it is matched against (D226). The
/// operand goes into a rule's quoted argument, so the bytes that would end the argument or the line (`"`, `\`, CR,
/// LF) become commas, which the list skips; the value is percent-encoded into a query argument that decodes to it.
/// The list loads or fails with an error, the value matches or does not, and never a panic (D10). When the list
/// loads, `@ipMatch` and `!@ipMatch` split every value between them, which is the one thing `!` must keep.
///
/// The seeds (`seeds/ip_match/`, `*.bin`) are `<operand> NUL <value>`: the grammar of Coraza's `ip_match.go`
/// (blocks, bare addresses, host bits, IPv4-mapped forms, zones, ports, leading zeros, empty items, a macro) and
/// values near the edges of the blocks and ones that are no address.
///
/// # Panics
///
/// When the two rules do not split a value: that is the finding.
pub fn ip_match(data: &[u8]) {
    let (operand, value) = match data.iter().position(|byte| *byte == 0) {
        Some(at) => (
            data.get(..at).unwrap_or_default(),
            data.get(at + 1..).unwrap_or_default(),
        ),
        None => (data, &[][..]),
    };
    let operand: String = String::from_utf8_lossy(operand)
        .chars()
        .map(|c| {
            if matches!(c, '"' | '\\' | '\r' | '\n') {
                ','
            } else {
                c
            }
        })
        .collect();
    let rules = format!(
        "SecRule ARGS_GET:x \"@ipMatch {operand}\" \"id:1,phase:1,pass,log\"\n\
         SecRule ARGS_GET:x \"!@ipMatch {operand}\" \"id:2,phase:1,pass,log\"\n"
    );
    let source = Source {
        name: "fuzz.conf",
        text: rules.as_bytes(),
    };
    let Ok(program) = Program::compile(&[source], &Canned) else {
        return;
    };
    let mut uri = b"/?x=".to_vec();
    for byte in value {
        uri.extend_from_slice(format!("%{byte:02X}").as_bytes());
    }
    let mut transaction = program.transaction(
        Connection {
            client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        },
        UniqueId::Absent,
        None,
    );
    transaction.request_line(b"GET", &uri, b"HTTP/1.1");
    drop(transaction.process_request_headers());
    let Ok(verdict) = transaction.process_logging() else {
        return;
    };
    let hits = |id: u32| {
        verdict
            .matched_rules
            .iter()
            .filter(|rule| rule.id == id)
            .count()
    };
    // An empty value is no argument value at all: neither rule runs.
    if !value.is_empty() {
        assert_eq!(hits(1) + hits(2), 1, "operand {operand:?} on {value:?}");
    }
}

/// Arbitrary bytes as a frame from HAProxy, through the agent's codec and, when it is a NOTIFY, the agent's reading of
/// the `coraza-req` message into a request: a request or a `BadMessage`, and never a panic (D10, D15, D100). Then the
/// ACKs the agent would send for it, with the id the frame gives and the frame's own stream and frame ids, a verdict
/// whose `rule_ids` are the input's bytes, and a location whose organisation is the input's text (D249): each must
/// encode within the negotiated `max-frame-size`, at its smallest, 256, and at 16380, the default (D98, D101). The id
/// the frame gives is the request's: the agent names the span and the ACK of a request with it (`connection::handle`).
///
/// The frame is read through the codec with a limit of 16380, HAProxy's default `max-frame-size`, where `spop`'s own
/// default is 1 MiB (`spop 0.15.0:src/lib.rs:66`): a longer frame is refused, and no ACK follows.
///
/// The seeds (`seeds/spoa_notify/`) are whole frames: the NOTIFYs of the `notify_*` tests of `apps/spoa/src/notify.rs`
/// (every argument, each type a port comes as, NULL, a STRING that is not UTF-8, the wrong types, several messages) and
/// a HAPROXY-HELLO, which is not one.
///
/// # Panics
///
/// When an ACK does not encode within the frame size, or a request's id is not the one the frame gives: that is the
/// finding.
pub fn spoa_notify(data: &[u8]) {
    let mut buf = BytesMut::from(data);
    let Ok(default_size) = FrameSize::try_from(16380) else {
        return;
    };
    let Ok(Some(frame)) = Codec::new(default_size).decode(&mut buf) else {
        return;
    };
    if let FramePayload::ListOfMessages(messages) = frame.payload() {
        let metadata = frame.metadata();
        let ids = foulwaf_spoa::notify::Ids {
            connection: 0,
            stream: metadata.stream_id,
            frame: metadata.frame_id,
        };
        let id = foulwaf_spoa::notify::id(messages, ids);
        let answered = foulwaf_spoa::notify::request(messages, ids);
        if let Ok(Some(request)) = &answered {
            assert_eq!(
                request.id, id,
                "the request's id is the one the frame gives"
            );
        }
        // The database reader gives an organisation of 1,024 bytes at most; the last character may pass it here.
        let text = String::from_utf8_lossy(data);
        let organisation: String = text.chars().take(1024).collect();
        let code = data.first_chunk::<2>().and_then(|two| Code::new(two).ok());
        let location = Location {
            country: Country {
                continent: code,
                country: code,
                registered_country: code,
            },
            asn: data.first_chunk().copied().map(u32::from_le_bytes),
            organisation: Some(organisation.into()),
        };
        let failure = Failure::Timeout;
        let summary = Summary {
            denial: Some(Denial {
                status: u16::MAX,
                rule_id: u32::MAX,
            }),
            rule_ids: data
                .as_chunks::<4>()
                .0
                .iter()
                .copied()
                .map(u32::from_le_bytes)
                .collect(),
            anomaly_score: u32::MAX,
        };
        let mut answers = vec![Answer::Verdict {
            id: &id,
            summary: &summary,
            location: &location,
        }];
        answers.push(match &answered {
            Ok(Some(request)) => Answer::Failed {
                id: &request.id,
                failure: &failure,
                location: &location,
            },
            Ok(None) => Answer::Ignored,
            Err(_) => Answer::Bad { id: &id },
        });
        for size in [256, 16380] {
            let Ok(max_frame_size) = FrameSize::try_from(size) else {
                continue;
            };
            let target = Target {
                stream: metadata.stream_id,
                frame: metadata.frame_id,
                max_frame_size,
            };
            for answer in &answers {
                let ack = foulwaf_spoa::ack::ack(target, *answer);
                let encoded =
                    Codec::new(max_frame_size).encode(Box::new(ack), &mut BytesMut::new());
                assert!(encoded.is_ok(), "an ACK over {size} bytes: {encoded:?}");
            }
        }
    }
}

/// What a frame says, in a form that compares: its type, its metadata and its payload, a KV-LIST sorted.
///
/// Mirrors `summary` in the tests of `apps/spoa/src/codec.rs`; keep them in step.
fn frame_summary(frame: &dyn SpopFrame) -> String {
    let payload = match frame.payload() {
        FramePayload::KVList(items) => {
            format!("{:?}", items.into_iter().collect::<BTreeMap<_, _>>())
        }
        other => format!("{other:?}"),
    };
    format!("{:?} {:?} {payload}", frame.frame_type(), frame.metadata())
}

/// Feeds `chunks` to the codec, decoding after each until it wants more bytes, then signals the end of the stream, and
/// says what came out: a line per frame, then the refusal if there was one.
///
/// # Panics
///
/// When a refusal has a status the codec does not give, when the codec reports an I/O error (it reads a buffer), when
/// it asks for more bytes while a whole frame is in the buffer, or when the end of the stream leaves bytes with no
/// refusal.
fn codec_run<'stream>(
    max_frame_size: FrameSize,
    chunks: impl Iterator<Item = &'stream [u8]>,
) -> Vec<String> {
    let mut codec = Codec::new(max_frame_size);
    let mut buf = BytesMut::new();
    let mut seen = Vec::new();
    for chunk in chunks.map(Some).chain(std::iter::once(None)) {
        let at_end = chunk.is_none();
        if let Some(chunk) = chunk {
            buf.extend_from_slice(chunk);
        }
        loop {
            let next = if at_end {
                codec.decode_eof(&mut buf)
            } else {
                codec.decode(&mut buf)
            };
            match next {
                Ok(Some(frame)) => seen.push(frame_summary(frame.as_ref())),
                Ok(None) => {
                    assert!(
                        !at_end || buf.is_empty(),
                        "bytes left at the end, not refused"
                    );
                    break;
                }
                Err(CodecError::Refused(refusal)) => {
                    let status = refusal.status().to_u32();
                    assert!(
                        [4, 9, 10].contains(&status),
                        "status {status} for {refusal}"
                    );
                    seen.push(format!("refused with {status}: {refusal}"));
                    return seen;
                }
                Err(CodecError::Io(error)) => unreachable!("a buffer does no I/O: {error}"),
            }
        }
        if !at_end && let Some((length, _)) = buf.split_first_chunk::<4>() {
            let whole = u64::from(u32::from_be_bytes(*length)).saturating_add(4);
            let held = u64::try_from(buf.len()).unwrap_or(u64::MAX);
            assert!(held < whole, "a whole frame is left undecoded");
        }
    }
    seen
}

/// Arbitrary bytes as the stream HAProxy sends, through the agent's codec: frames, then at most one refusal, whose
/// status is one the codec gives (D98). The stream decoded whole and cut into chunks gives the same frames and the same
/// refusal.
///
/// The first byte picks the limit (bit 0 clear: 256, the smallest negotiable; set: 16380, HAProxy's default) and the
/// chunk size (the other bits, plus one); the rest is the stream. The seeds (`seeds/spoa_codec/`) are the frames of
/// the `codec_*` tests of `apps/spoa/src/codec.rs`, after a first byte, alone and in pairs.
///
/// # Panics
///
/// When the whole and the chunked decodings differ, or as [`codec_run`] does: that is the finding.
pub fn spoa_codec(data: &[u8]) {
    let Some((&pick, stream)) = data.split_first() else {
        return;
    };
    let Ok(max_frame_size) = FrameSize::try_from(if pick & 1 == 0 { 256 } else { 16380 }) else {
        return;
    };
    let chunk = usize::from(pick >> 1).saturating_add(1);
    let whole = codec_run(max_frame_size, std::iter::once(stream));
    let chunked = codec_run(max_frame_size, stream.chunks(chunk));
    assert_eq!(whole, chunked, "chunks of {chunk} bytes");
}

/// The one rule of the `pmfile` target: the file it names is the fuzz input.
const PM_RULE: &[u8] = b"SecRule ARGS \"@pmFromFile phrases.data\" \"id:1,phase:2,pass\"\n";

/// Serves the fuzz input as the one file the rule names.
struct PhraseFile<'input>(&'input [u8]);

impl Resolver for PhraseFile<'_> {
    fn resolve(&self, _name: &str) -> Option<Vec<u8>> {
        Some(self.0.to_vec())
    }
}

/// Arbitrary bytes as a `@pmFromFile` file: it builds an automaton or fails with an error, and never panics (D10).
///
/// The seeds (`seeds/pmfile/`) hold a CRS-shaped file, comments, CRLF and bytes that are not UTF-8.
pub fn pmfile(data: &[u8]) {
    let source = Source {
        name: "fuzz.conf",
        text: PM_RULE,
    };
    drop(Program::compile(&[source], &PhraseFile(data)));
}

/// Arbitrary bytes through one of the transformations: the first byte picks it (modulo their number), the
/// rest is the value. It transforms or leaves the value alone, and never panics (D10).
///
/// The seeds (`seeds/transforms/`) hold one file per transformation, so the first byte of each is its index in
/// [`Transformation::ALL`].
pub fn transforms(data: &[u8]) {
    let Some((&pick, value)) = data.split_first() else {
        return;
    };
    let all = Transformation::ALL;
    if let Some(transformation) = all.get(usize::from(pick) % all.len()) {
        drop(transformation.apply(value));
    }
}

/// The rules the body targets run: they read what the body processor fills, so that every value it makes is looked at
/// once.
const BODY_RULES: &str = "SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit 4096\n\
SecRequestBodyLimitAction ProcessPartial\n\
SecRule ARGS|ARGS_NAMES|REQUEST_BODY|REQBODY_ERROR_MSG \"@rx .\" \"id:1,phase:2,pass,log,t:urlDecodeUni\"\n";

/// What the `json` target adds: the processor chosen as rule 200001 of `coraza.conf-recommended` does, and a depth
/// limit that a body of a few bytes reaches, so that the error is fuzzed as much as the walk.
const JSON_RULES: &str = "SecRequestBodyJsonDepthLimit 6\nSecArgumentsLimit 20\n\
SecAction \"id:2,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON\"\n";

/// What the `xml` target adds: the processor chosen as rule 200000 does, and a rule that reads the two collections the
/// processor fills, which [`BODY_RULES`] does not.
const XML_RULES: &str = "SecAction \"id:2,phase:1,pass,nolog,ctl:requestBodyProcessor=XML\"\n\
SecRule XML:/*|XML://@* \"@rx .\" \"id:3,phase:2,pass,log,t:urlDecodeUni\"\n";

/// What the `multipart` target adds: a rule that reads what the processor fills and [`BODY_RULES`] does not, and the
/// limits that a body of a few bytes reaches, so that the caps of D225 (6 parts, 96 header lines) are fuzzed as much as
/// the rest. The `Content-Type` alone selects the processor (D57).
const MULTIPART_RULES: &str = "SecArgumentsLimit 4\nSecUploadFileLimit 2\n\
SecRule FILES|FILES_NAMES|FILES_COMBINED_SIZE|MULTIPART_PART_HEADERS|MULTIPART_STRICT_ERROR \"@rx .\" \"id:3,phase:2,pass,log,t:urlDecodeUni\"\n";

/// What the `request_line` target runs: a rule that reads every variable the request line and the query string fill,
/// so that each value the parser makes is looked at once.
const REQUEST_LINE_RULES: &str = "SecRuleEngine On\n\
SecRule REQUEST_METHOD|REQUEST_LINE|REQUEST_URI|REQUEST_URI_RAW|REQUEST_FILENAME|REQUEST_BASENAME|QUERY_STRING|ARGS_GET|ARGS_GET_NAMES|ARGS|ARGS_NAMES \"@rx .\" \"id:1,phase:1,pass,log,t:urlDecodeUni\"\n";

/// What the `cookies` target runs: a rule that reads the cookies the `Cookie` header makes.
const COOKIES_RULES: &str = "SecRuleEngine On\n\
SecRule REQUEST_COOKIES|REQUEST_COOKIES_NAMES|REQUEST_HEADERS:Cookie \"@rx .\" \"id:1,phase:1,pass,log,t:urlDecodeUni\"\n";

static URLENCODED_PROGRAM: OnceLock<Option<Program>> = OnceLock::new();
static REQUEST_LINE_PROGRAM: OnceLock<Option<Program>> = OnceLock::new();
static COOKIES_PROGRAM: OnceLock<Option<Program>> = OnceLock::new();
static JSON_PROGRAM: OnceLock<Option<Program>> = OnceLock::new();
static XML_PROGRAM: OnceLock<Option<Program>> = OnceLock::new();
static MULTIPART_PROGRAM: OnceLock<Option<Program>> = OnceLock::new();

/// Arbitrary bytes as a `urlencoded` request body: the first byte picks how it arrives (one chunk or two, truncated by
/// the proxy or not), the rest is the body. It parses or is refused, and never panics (D10).
///
/// The seeds (`seeds/urlencoded/`) hold CRS test bodies and `%` pathologies.
pub fn urlencoded(data: &[u8]) {
    request_body(
        &URLENCODED_PROGRAM,
        "",
        b"application/x-www-form-urlencoded",
        data,
    );
}

/// Arbitrary bytes as a `json` request body, as for [`urlencoded`]: it flattens, fails with the error variables or
/// is cut by the argument limit, and never panics, nor recurses with the nesting (D10, D43).
///
/// The seeds (`seeds/json/`) are one document per shape the flattening has a branch for, and the ways to cut one.
pub fn json(data: &[u8]) {
    request_body(&JSON_PROGRAM, JSON_RULES, b"application/json", data);
}

/// Arbitrary bytes as an `xml` request body, as for [`urlencoded`]: it is read into `XML:/*` and `XML://@*` or fails
/// with the error variables, and never panics, nor recurses with the nesting, nor expands an entity (D10, D65).
///
/// The seeds (`seeds/xml/`) are one document per shape the reader has a branch for, the billion-laughs and
/// quadratic-blowup documents, and a deep one.
pub fn xml(data: &[u8]) {
    request_body(&XML_PROGRAM, XML_RULES, b"application/xml", data);
}

/// Arbitrary bytes as a `multipart/form-data` request body with the boundary `B`, as for [`urlencoded`]: it fills
/// `ARGS_POST`, `FILES` and `MULTIPART_PART_HEADERS` or fails with the error variables, and never panics, nor keeps a
/// file's content (D10, D68).
///
/// The seeds (`seeds/multipart/`) are one document per shape the reader has a branch for: fields and files, line ends,
/// folded and malformed part headers, RFC 2231 names, quoted-printable parts, boundary look-alikes, a header past the
/// reader's window and a thousand parts, each with its cuts; bodies at and past each cap of D225; and a file past
/// `SecUploadFileLimit`.
pub fn multipart(data: &[u8]) {
    request_body(
        &MULTIPART_PROGRAM,
        MULTIPART_RULES,
        b"multipart/form-data; boundary=B",
        data,
    );
}

/// The client of every fuzz transaction.
const CLIENT: Connection = Connection {
    client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
};

/// The program of `rules`, compiled on first use; `None` when it does not compile, which skips every input (the smoke
/// test `the_targets_rules_compile` checks that the rules of each target do compile).
fn compiled<'cell>(cell: &'cell OnceLock<Option<Program>>, rules: &str) -> Option<&'cell Program> {
    cell.get_or_init(|| {
        let source = Source {
            name: "fuzz.conf",
            text: rules.as_bytes(),
        };
        Program::compile(&[source], &Canned).ok()
    })
    .as_ref()
}

/// Arbitrary bytes as a request line, through the request-target parser (the port of Go's `ParseRequestURI`) and the
/// query-string parser: the bytes up to the first line feed are the method, the rest is the target, so the method
/// and the shape of the target both vary. They fill the request-line variables or set `URI_PARSE_ERROR`, and never
/// panic (D10).
///
/// The seeds (`seeds/request_line/`) hold the four request-target forms, escapes and separators of a query string,
/// and cut or hostile targets.
pub fn request_line(data: &[u8]) {
    let Some(program) = compiled(&REQUEST_LINE_PROGRAM, REQUEST_LINE_RULES) else {
        return;
    };
    let at = data
        .iter()
        .position(|byte| *byte == b'\n')
        .unwrap_or(data.len());
    let (method, rest) = data.split_at(at);
    let target = rest.get(1..).unwrap_or_default();
    let mut transaction = program.transaction(CLIENT, UniqueId::Absent, None);
    transaction.request_line(method, target, b"HTTP/1.1");
    drop(transaction.process_request_headers());
    drop(transaction.process_logging());
}

/// Arbitrary bytes as the value of a `Cookie` header, through the port of Go's `ParseCookies`: it fills
/// `REQUEST_COOKIES` and never panics (D10).
///
/// The seeds (`seeds/cookies/`) hold plain and quoted cookies, empty names and values, stray separators, escapes and
/// cut pairs.
pub fn cookies(data: &[u8]) {
    let Some(program) = compiled(&COOKIES_PROGRAM, COOKIES_RULES) else {
        return;
    };
    let mut transaction = program.transaction(CLIENT, UniqueId::Absent, None);
    transaction.request_line(b"GET", b"/", b"HTTP/1.1");
    transaction.request_header(b"Cookie", data);
    drop(transaction.process_request_headers());
    drop(transaction.process_logging());
}

/// Runs one POST through the program of `extra` rules after [`BODY_RULES`]: the first byte of `data` picks how the
/// body arrives, the rest is the body. The request line is fixed (`POST /`): the target and the headers have their
/// own targets, [`request_line`] and [`cookies`]. [`BODY_RULES`] set `ProcessPartial`, so the reported size never
/// reaches the `Reject` refusal (D92): the target covers the truncation call, not that refusal.
fn request_body(
    program: &OnceLock<Option<Program>>,
    extra: &str,
    content_type: &[u8],
    data: &[u8],
) {
    let Some((&pick, body)) = data.split_first() else {
        return;
    };
    let Some(program) = compiled(program, &format!("{BODY_RULES}{extra}")) else {
        return;
    };
    let mut transaction = program.transaction(CLIENT, UniqueId::Absent, None);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Content-Type", content_type);
    if transaction.process_request_headers().is_err() {
        return;
    }
    let (first, second) = body.split_at(body.len() / 2);
    drop(transaction.request_body_chunk(first));
    if pick & 1 == 1 {
        drop(transaction.request_body_chunk(second));
    }
    if pick & 2 == 2 {
        drop(transaction.request_body_truncated(u64::from(pick) << 6));
    }
    drop(transaction.process_request_body());
    drop(transaction.process_logging());
}

/// Arbitrary bytes through `@detectSQLi`: a fingerprint or none, and never a panic (D10, D11).
///
/// The seeds (`seeds/detect_sqli/`) are the `--INPUT--` of the `test-sqli` and `test-folding` vectors of libinjection
/// v4.0.3 (`third_party/libinjection/tests/`) and a few attacks.
pub fn detect_sqli(data: &[u8]) {
    std::hint::black_box(libinjection::detect_sqli(data));
}

/// Arbitrary bytes through `@detectXSS`: a verdict, and never a panic (D10, D11).
///
/// The seeds (`seeds/detect_xss/`) are the `--INPUT--` of the `test-html5` vectors of libinjection v4.0.3 and a few
/// attacks.
pub fn detect_xss(data: &[u8]) {
    std::hint::black_box(libinjection::detect_xss(data));
}

/// A target whose rules do not compile would skip every input without a sound (`compiled`).
#[cfg(test)]
#[test]
fn the_targets_rules_compile() {
    let bodies = ["", JSON_RULES, XML_RULES].map(|extra| format!("{BODY_RULES}{extra}"));
    let others = [REQUEST_LINE_RULES, COOKIES_RULES].map(str::to_owned);
    for text in bodies.iter().chain(&others) {
        let source = Source {
            name: "fuzz.conf",
            text: text.as_bytes(),
        };
        assert!(Program::compile(&[source], &Canned).is_ok(), "{text}");
    }
}

/// The two seeds that set an application file reach the reader of the application files, and so its parser.
#[cfg(test)]
#[test]
fn the_runtime_config_seeds_with_an_application_file_read_it() {
    for seed in [
        &include_bytes!("../seeds/runtime_config/application-file.bin")[..],
        &include_bytes!("../seeds/runtime_config/application-file-with-an-unknown-key.bin")[..],
    ] {
        assert_eq!(parse_runtime_config(seed), 1);
    }
}

/// The seed with every condition of a route loads; the ones with a fault in a route (D77, D239) are refused, so that
/// the fuzzer starts from both sides of each check.
#[cfg(test)]
#[test]
fn the_runtime_config_seeds_with_routes_load_or_are_refused() {
    let load = |seed: &[u8]| {
        foulwaf_runtime::ConfigFile::from_bytes(PathBuf::from("/fuzz/fuzz.yaml"), seed.to_vec())
    };
    let routes = load(include_bytes!("../seeds/runtime_config/routes.yaml"))
        .expect("the seed is a valid config");
    assert_eq!(routes.config().routes.len(), 2);
    for (seed, said) in [
        (
            &include_bytes!("../seeds/runtime_config/route-out-of-scope-key.yaml")[..],
            "unknown field `action`",
        ),
        (
            &include_bytes!("../seeds/runtime_config/route-bad-regex.yaml")[..],
            "route \"r\"",
        ),
        (
            &include_bytes!("../seeds/runtime_config/route-bad-address.yaml")[..],
            "10.0.0.0/33",
        ),
        (
            &include_bytes!("../seeds/runtime_config/route-unknown-application.yaml")[..],
            "nope",
        ),
        (
            &include_bytes!("../seeds/runtime_config/route-bad-host-pattern.yaml")[..],
            ".Example.com.:80",
        ),
    ] {
        let error = load(seed).expect_err("the seed has a fault in its route");
        assert!(error.to_string().contains(said), "{error}");
    }
}

/// The seed with every key of `lists`, `allow`, `deny` and `client_list` loads; the ones with a fault in them (D242, D243,
/// D256) are refused.
#[cfg(test)]
#[test]
fn the_runtime_config_seeds_with_lists_load_or_are_refused() {
    let load =
        |seed: &[u8]| ConfigFile::from_bytes(PathBuf::from("/fuzz/fuzz.yaml"), seed.to_vec());
    let lists = load(include_bytes!("../seeds/runtime_config/lists.yaml"))
        .expect("the seed is a valid config");
    assert_eq!(lists.config().lists.len(), 3);
    for (seed, said) in [
        (
            &include_bytes!("../seeds/runtime_config/list-unknown-source.yaml")[..],
            "unknown field `asn`",
        ),
        (
            &include_bytes!("../seeds/runtime_config/list-crowdsec-without-key-file.yaml")[..],
            "needs `api_key_file`",
        ),
        (
            &include_bytes!("../seeds/runtime_config/list-crowdsec-interval-out-of-range.yaml")[..],
            "not between 1s and 1h",
        ),
        (
            &include_bytes!("../seeds/runtime_config/list-http-userinfo.yaml")[..],
            "a user or a password",
        ),
        (
            &include_bytes!("../seeds/runtime_config/list-jsonl-without-field.yaml")[..],
            "needs `field`",
        ),
        (
            &include_bytes!("../seeds/runtime_config/list-min-prefix-out-of-range.yaml")[..],
            "`min_prefix` is over 32",
        ),
        (
            &include_bytes!("../seeds/runtime_config/route-unknown-list.yaml")[..],
            "list \"nope\"",
        ),
        (
            &include_bytes!("../seeds/runtime_config/deny-unknown-list.yaml")[..],
            "list \"nope\"",
        ),
        (
            &include_bytes!("../seeds/runtime_config/deny-log-only-alone.yaml")[..],
            "`log_only` and no `lists`, `country` or `asn`",
        ),
        (
            &include_bytes!("../seeds/runtime_config/deny-out-of-scope-key.yaml")[..],
            "unknown field `continent`",
        ),
    ] {
        let error = load(seed).expect_err("the seed has a fault");
        assert!(error.to_string().contains(said), "{error}");
    }
}

/// The seeds with both keys of `geo` and with its conditions load, and read no database; the ones with a fault in them
/// (D248, D250, D252) are refused.
#[cfg(test)]
#[test]
fn the_runtime_config_seeds_with_geo_load_or_are_refused() {
    let load =
        |seed: &[u8]| ConfigFile::from_bytes(PathBuf::from("/fuzz/fuzz.yaml"), seed.to_vec());
    let geo = load(include_bytes!("../seeds/runtime_config/geo.yaml"))
        .expect("the seed is a valid config");
    assert_ne!(geo.config().geo, foulwaf_runtime::Geo::default());
    load(include_bytes!(
        "../seeds/runtime_config/geo-conditions.yaml"
    ))
    .expect("the seed is a valid config");
    for (seed, said) in [
        (
            &include_bytes!("../seeds/runtime_config/deny-country-without-its-database.yaml")[..],
            "`deny`: `country` needs a database",
        ),
        (
            &include_bytes!("../seeds/runtime_config/allow-as-number-as-text.yaml")[..],
            "\"AS64511\" is no AS number",
        ),
        (
            &include_bytes!("../seeds/runtime_config/route-country-in-and-not-in.yaml")[..],
            "`country` takes one of `in` and `not_in`",
        ),
        (
            &include_bytes!("../seeds/runtime_config/geo-empty-path.yaml")[..],
            "empty path",
        ),
        (
            &include_bytes!("../seeds/runtime_config/geo-unknown-key.yaml")[..],
            "unknown field `city`",
        ),
        (
            &include_bytes!("../seeds/runtime_config/geo-check-interval-of-zero.yaml")[..],
            "zero",
        ),
        (
            &include_bytes!("../seeds/runtime_config/geo-without-a-value.yaml")[..],
            "geo",
        ),
    ] {
        let error = load(seed).expect_err("the seed has a fault");
        assert!(error.to_string().contains(said), "{error}");
    }
}

/// The config of [`audit_record`]: every record `verbose`, the default redaction, a rule that matches each argument,
/// cookie and header and copies its name and value into `msg` and `logdata`, and two chains whose later link reads
/// what the first matched, through `MATCHED_VAR` and through a `TX` capture.
const AUDIT_CONFIG: &str = r#"bind: 127.0.0.1:1
audit: verbose
default_application: main
applications:
  - name: main
    directives: |
      SecRuleEngine DetectionOnly
      SecRequestBodyAccess On
      SecRule ARGS|REQUEST_COOKIES|REQUEST_HEADERS "@rx ." "id:1,phase:2,pass,log,msg:'%{MATCHED_VAR}',logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR}'"
      SecRule ARGS "@rx ZQXMARK" "id:2,phase:2,pass,log,msg:'%{MATCHED_VAR}',logdata:'%{MATCHED_VAR}',chain"
          SecRule MATCHED_VAR "@rx ."
      SecRule ARGS "@rx (ZQX\w+)" "id:3,phase:2,pass,log,msg:'%{TX.1}',logdata:'%{TX.1}',capture,chain"
          SecRule TX:1 "@rx ."
"#;

/// The value of a hidden argument the target adds to the request; a record that holds it leaks (D151, D219).
const MARKER: &[u8] = b"ZQXMARK";

/// The runtime of [`audit_record`] and the audit lines its sink receives.
struct Audited {
    runtime: Runtime,
    lines: Mutex<Receiver<Vec<u8>>>,
}

/// An audit sink that sends each line it is given to the target; the writer's resync newline is not a line.
struct Tap(Sender<Vec<u8>>);

impl Write for Tap {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if buf != b"\n" {
            // A target that stopped reading no longer needs the lines.
            let _ = self.0.send(buf.to_vec());
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

static AUDITED: OnceLock<Audited> = OnceLock::new();

/// Arbitrary bytes as the parts of a request the audit record redacts (D79, D151): the target, a `Cookie`, an
/// `Authorization` and a form body, split at NULs, after a `password` in the query and a `pwd` in the body whose value
/// is [`MARKER`]. The first byte of a fifth part says how many times each is repeated, so that a small input makes a
/// record too long for a line (D260). The record is built on a worker that answers a panic with `Failure::Panicked`
/// (D37), so the target asks for the answer, then reads the line the worker wrote.
///
/// # Panics
///
/// When the worker answers `Failure::Panicked`, when the record of an answered request is missing, is not one line of at
/// most 16,384 bytes (D260), says only that it did not fit or holds the marker (a hidden argument's value shown, at any
/// level of the record), which are the findings, or when its fixed config does not load.
pub fn audit_record(data: &[u8]) {
    let audited = AUDITED.get_or_init(|| {
        let file = ConfigFile::from_bytes(
            PathBuf::from("/fuzz/audit.yaml"),
            AUDIT_CONFIG.as_bytes().to_vec(),
        )
        .unwrap_or_else(|error| unreachable!("the config of audit_record is valid: {error}"));
        let (sender, receiver) = std::sync::mpsc::channel();
        Audited {
            runtime: Runtime::start_with_audit_sink(file, Box::new(Tap(sender))).unwrap_or_else(
                |error| unreachable!("the config of audit_record compiles: {error}"),
            ),
            lines: Mutex::new(receiver),
        }
    });
    let mut parts = data.split(|byte| *byte == 0);
    let times = parts.clone().nth(4).and_then(<[u8]>::first);
    let times = times.map_or(1, |byte| usize::from(*byte));
    let mut next = || parts.next().unwrap_or_default().repeat(times);
    let parts = [next(), next(), next(), next()];
    // The marker is the target's: an input that holds it could make a record legitimately show it.
    if parts
        .iter()
        .any(|part| part.windows(MARKER.len()).any(|window| window == MARKER))
    {
        return;
    }
    let [target, cookie, authorization, form] = parts;
    let Ok(lines) = audited.lines.lock() else {
        return;
    };
    while lines.try_recv().is_ok() {}
    let with_marker = |prefix: &[u8], fuzzed: Vec<u8>| [prefix, MARKER, b"&", &fuzzed].concat();
    let request = Request {
        application: None,
        id: "fuzz".to_owned(),
        connection: CLIENT,
        client_port: 1,
        server: (Ipv4Addr::LOCALHOST, 80).into(),
        method: b"POST".to_vec(),
        uri: with_marker(b"/a?password=", target),
        proto: b"HTTP/1.1".to_vec(),
        headers: vec![
            (b"Cookie".to_vec(), cookie),
            (b"Authorization".to_vec(), authorization),
            (
                b"Content-Type".to_vec(),
                b"application/x-www-form-urlencoded".to_vec(),
            ),
        ],
        body: with_marker(b"pwd=", form),
        body_truncated: None,
    };
    let answer = audited.runtime.submit(request).reply.recv();
    assert!(
        !matches!(answer, Ok(Err(Failure::Panicked))),
        "building the audit record panicked"
    );
    if matches!(answer, Ok(Ok(_))) {
        let line = lines.recv_timeout(Duration::from_secs(10));
        assert!(line.is_ok(), "an answered request wrote no record");
        let line = line.unwrap_or_default();
        assert!(line.len() <= 16_384, "a line of {} bytes", line.len());
        assert!(
            line.starts_with(br#"{"v":1,"ts":"#),
            "a record that did not fit once cut: {}",
            String::from_utf8_lossy(&line)
        );
        assert_eq!(
            line.iter().position(|byte| *byte == b'\n'),
            line.len().checked_sub(1),
            "a record is one line"
        );
        assert!(
            !line.windows(MARKER.len()).any(|window| window == MARKER),
            "the record shows a hidden argument's value: {}",
            String::from_utf8_lossy(&line)
        );
    }
}
