// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `@ipMatch` as a rule runs it, against what Coraza v3.9.0 says (D226, D22, D28).
//!
//! Every case below was read from the oracle (`Oracle::ip_match`: `SecRule ARGS_GET:x "[!]@ipMatch <argument>"`), and
//! `the_oracle_agrees_with_the_cases` runs the same table against it again, so a drift of either side fails. The
//! value parser (ours is `std::net`, Coraza's is `net.ParseIP`) is compared on generated strings with the argument
//! `0.0.0.0/0,::/0`, which matches exactly the strings a parser accepts. Citations are paths in Coraza v3.9.0.
//!
//! The oracle is built from `oracle/` (`just oracle`) or taken from `FOULWAF_ORACLE_BIN`. Without it the oracle tests
//! skip locally and fail when `CI` is set.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use foulwaf_engine::{Connection, Outcome, Program, Resolver, Source, UniqueId};
use foulwaf_oracle_client::{Error, ErrorKind, shared};

/// The one data file a rule here names, for `@pmFromFile`.
struct OneFile;

impl Resolver for OneFile {
    fn resolve(&self, path: &str) -> Option<Vec<u8>> {
        (path == "phrases.data").then(|| b"needle\n".to_vec())
    }
}

/// `value` as a query-string value that decodes to exactly its bytes.
fn encode(value: &[u8]) -> String {
    let mut out = String::new();
    for &byte in value {
        if byte.is_ascii_alphanumeric() {
            out.push(char::from(byte));
        } else {
            write!(out, "%{byte:02X}").expect("writing to a String");
        }
    }
    out
}

fn compile(rule: &str) -> Result<Program, String> {
    let text = format!("SecRuleEngine On\n{rule}\n");
    Program::compile(
        &[Source {
            name: "rules.conf",
            text: text.as_bytes(),
        }],
        &OneFile,
    )
    .map_err(|error| error.to_string())
}

/// Whether the rule, which logs when it matches, matched a `GET` of `uri` from `client_addr`.
fn matched(program: &Program, client_addr: IpAddr, uri: &[u8]) -> bool {
    let mut transaction = program.transaction(Connection { client_addr }, UniqueId::Absent, None);
    transaction.request_line(b"GET", uri, b"HTTP/1.1");
    assert_eq!(
        transaction.process_request_headers().expect("phase 1"),
        Outcome::Continue
    );
    !transaction
        .process_logging()
        .expect("phase 5")
        .matched_rules
        .is_empty()
}

/// The program of `[!]@ipMatch <argument>` on `ARGS_GET:x`, or why it does not load.
fn on_argument(argument: &str, negated: bool) -> Result<Program, String> {
    let bang = if negated { "!" } else { "" };
    compile(&format!(
        "SecRule ARGS_GET:x \"{bang}@ipMatch {argument}\" \"id:1,phase:1,pass,log\""
    ))
}

fn verdicts(program: &Program, inputs: &[&[u8]]) -> Vec<bool> {
    inputs
        .iter()
        .map(|input| {
            matched(
                program,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                format!("/?x={}", encode(input)).as_bytes(),
            )
        })
        .collect()
}

/// An argument and, for each value, whether `@ipMatch <argument>` matches it.
type Case = (&'static str, &'static [(&'static str, bool)]);

/// Read from the oracle. `ip_match.go:48-98` builds the list, `:121-133` matches.
const CASES: &[Case] = &[
    // Items: comma-separated, white space around them cut, empty ones skipped (`:52-57`).
    ("10.0.0.0/8", &[("10.1.2.3", true), ("11.0.0.1", false)]),
    (
        "10.0.0.0/8, 192.168.1.1",
        &[
            ("10.1.2.3", true),
            ("192.168.1.1", true),
            ("192.168.1.2", false),
        ],
    ),
    (
        " 10.0.0.1 ,\t10.0.0.2\t,",
        &[("10.0.0.1", true), ("10.0.0.2", true), ("10.0.0.3", false)],
    ),
    (",10.0.0.1,", &[("10.0.0.1", true)]),
    (",,", &[("10.0.0.1", false), ("", false)]),
    ("", &[("10.0.0.1", false), ("", false)]),
    ("   ", &[("10.0.0.1", false)]),
    // A bare address is a /32 or a /128 (`:58-63`); host bits are masked (`net.ParseCIDR`); `/08` is 8.
    ("10.0.0.1", &[("10.0.0.1", true), ("10.0.0.2", false)]),
    (
        "::1",
        &[("::1", true), ("0:0:0:0:0:0:0:1", true), ("::2", false)],
    ),
    ("10.1.2.3/8", &[("10.9.9.9", true), ("11.0.0.0", false)]),
    ("10.0.0.0/08", &[("10.0.0.1", true), ("11.0.0.1", false)]),
    ("10.0.0.0/8 ", &[("10.0.0.1", true)]),
    (
        "2001:db8::1/32",
        &[("2001:db8:ffff::1", true), ("2001:db9::", false)],
    ),
    (
        "2001:DB8::/32",
        &[("2001:db8::1", true), ("2001:DB8::1", true)],
    ),
    // The whole space of one family: IPv4 `/0` takes IPv4-mapped values too, `::/0` takes neither.
    (
        "0.0.0.0/0",
        &[
            ("1.2.3.4", true),
            ("255.255.255.255", true),
            ("::ffff:1.2.3.4", true),
            ("::1", false),
            ("::", false),
        ],
    ),
    (
        "::/0",
        &[
            ("::1", true),
            ("2001:db8::1", true),
            ("1.2.3.4", false),
            ("::ffff:1.2.3.4", false),
        ],
    ),
    ("2001:db8::/0", &[("::1", true), ("10.0.0.1", false)]),
    // IPv4-mapped IPv6: an item inside `::ffff:0:0/96` is an IPv4 item (`:74-80`); a value inside it is an IPv4 value
    // (`:127-130`, `To4`).
    (
        "::ffff:10.0.0.1",
        &[
            ("10.0.0.1", true),
            ("::ffff:10.0.0.1", true),
            ("::ffff:a00:1", true),
            ("0:0:0:0:0:ffff:10.0.0.1", true),
            ("::10.0.0.1", false),
            ("::a00:1", false),
        ],
    ),
    (
        "::ffff:10.0.0.0/104",
        &[
            ("10.0.0.1", true),
            ("::ffff:10.0.0.1", true),
            ("11.0.0.1", false),
        ],
    ),
    (
        "::ffff:10.0.0.0/8",
        &[
            ("::1", true),
            ("10.0.0.1", false),
            ("::ffff:10.0.0.1", false),
            ("1.2.3.4", false),
        ],
    ),
    (
        "::ffff:0.0.0.0/96",
        &[
            ("10.0.0.1", true),
            ("::ffff:10.0.0.1", true),
            ("::1", false),
        ],
    ),
    (
        "::ffff:0.0.0.0/80",
        &[
            ("::1", true),
            ("::", true),
            ("10.0.0.1", false),
            ("::ffff:10.0.0.1", false),
        ],
    ),
    (
        "::ffff:0:0/0",
        &[("::1", true), ("2001::1", true), ("10.0.0.1", false)],
    ),
    (
        "::ffff:0:0/95",
        &[
            ("::fffe:1.2.3.4", true),
            ("10.0.0.1", false),
            ("::1", false),
            ("2001::1", false),
        ],
    ),
    (
        "::ffff:10.0.0.0/120",
        &[
            ("10.0.0.0", true),
            ("10.0.0.255", true),
            ("10.0.1.0", false),
        ],
    ),
    (
        "::ffff:10.0.0.0/97",
        &[("10.0.0.1", true), ("0.0.0.0", true), ("128.0.0.1", false)],
    ),
    (
        "10.0.0.0/8",
        &[
            ("::ffff:10.0.0.1", true),
            ("0:0:0:0:0:ffff:a00:1", true),
            ("::ffff:11.0.0.1", false),
            ("::a00:1", false),
        ],
    ),
    (
        "::/96",
        &[("::1", true), ("::10.0.0.1", true), ("0.0.0.1", false)],
    ),
    (
        "::1.2.3.4",
        &[("::1.2.3.4", true), ("::102:304", true), ("1.2.3.4", false)],
    ),
    // The value: nothing is trimmed or cut, and what `net.ParseIP` refuses matches nothing (`:122-124`).
    (
        "1.2.3.4",
        &[
            ("1.2.3.4", true),
            (" 1.2.3.4", false),
            ("1.2.3.4 ", false),
            ("1.2.3.4\n", false),
            ("1.2.3.4\t", false),
            ("1.2.3.4:80", false),
            ("1.2.3.4/32", false),
            ("1.2.3.4%eth0", false),
            ("01.2.3.4", false),
            ("1.2.3.04", false),
            ("1.2.3", false),
            ("1.2.3.4.5", false),
            ("1.2.3.256", false),
            ("1.2.3.4.", false),
            (".1.2.3.4", false),
            ("", false),
            ("0x1.2.3.4", false),
            ("16909060", false),
            ("+1.2.3.4", false),
            ("-1.2.3.4", false),
        ],
    ),
    (
        "::1",
        &[
            ("::1%eth0", false),
            ("[::1]", false),
            (" ::1", false),
            ("::1 ", false),
            ("0::1", true),
            ("00::1", true),
            ("0000:0000:0000:0000:0000:0000:0000:0001", true),
            ("00000::1", false),
            (":::1", false),
            ("::1::", false),
            ("::0:1", true),
            ("::G", false),
        ],
    ),
    (
        "1:2:3:4:5:6:7:8",
        &[
            ("1:2:3:4:5:6:7:8", true),
            ("0001:0002:0003:0004:0005:0006:0007:0008", true),
            ("1:2:3:4:5:6:7::8", false),
            ("1:2:3:4:5:6:7:8%z", false),
        ],
    ),
    (
        "1:2:3:4:5:6:7::",
        &[("1:2:3:4:5:6:7:0", true), ("1:2:3:4:5:6:7::", true)],
    ),
    (
        "fe80::/10",
        &[
            ("fe80::1", true),
            ("fe80::1%eth0", false),
            ("fe80::1%0", false),
        ],
    ),
    (
        "10.0.0.0/8",
        &[
            ("", false),
            (" ", false),
            ("\t10.0.0.1", false),
            ("\u{a0}", false),
        ],
    ),
];

/// Arguments Coraza refuses to load (`ip_match.go:64-66`), so do we. The whole rule fails, not the item.
const REFUSED: &[&str] = &[
    "garbage",
    "10.0.0.1,garbage",
    "10.0.0.0/33",
    "10.0.0.0/-1",
    "10.0.0.0/+8",
    "10.0.0.0/ 8",
    "10.0.0.0 /8",
    "10.0.0.0/",
    "10.0.0.0/8/8",
    "2001:db8::/129",
    "1.2.3.4:80",
    "[::1]",
    "[::1]/128",
    "1.2.3",
    "10",
    "010.0.0.1",
    "10.0.0.01/8",
    "fe80::1%eth0",
    "1::2:3:4:5:6:7:8",
    "1:2:3:4:5:6:7:8:9",
    "%{tx.allowed}",
    "%{tx.allowed}/8",
    "10.0.0.1,%{tx.a}",
];

#[test]
fn the_cases_match_as_coraza_does() {
    for &(argument, values) in CASES {
        let program =
            on_argument(argument, false).unwrap_or_else(|error| panic!("{argument:?}: {error}"));
        let inputs: Vec<&[u8]> = values.iter().map(|(value, _)| value.as_bytes()).collect();
        let got = verdicts(&program, &inputs);
        for ((value, want), got) in values.iter().zip(got) {
            assert_eq!(got, *want, "@ipMatch {argument:?} on {value:?}");
        }
    }
}

#[test]
fn a_negated_operator_matches_what_the_list_does_not() {
    for &(argument, values) in CASES {
        let program =
            on_argument(argument, true).unwrap_or_else(|error| panic!("{argument:?}: {error}"));
        let inputs: Vec<&[u8]> = values.iter().map(|(value, _)| value.as_bytes()).collect();
        let got = verdicts(&program, &inputs);
        for ((value, listed), got) in values.iter().zip(got) {
            assert_eq!(got, !*listed, "!@ipMatch {argument:?} on {value:?}");
        }
    }
}

/// `ip_match.go:64-66`: an item that is not an address or a CIDR block fails the load, the first thing a rule author
/// sees, where `@ipMatch` used to load and match nothing (finding 8 of the audit).
#[test]
fn what_coraza_refuses_does_not_load() {
    for argument in REFUSED {
        let error = on_argument(argument, false).expect_err(argument);
        assert!(error.contains("@ipMatch"), "{argument:?}: {error}");
    }
}

/// A value that is not an address does not match, and under `!` it does: the rule is a block list, and `!@ipMatch`
/// an allow list that blocks what it cannot read (`rule.go:886-896`).
#[test]
fn a_value_that_is_not_an_address_does_not_match() {
    let program = on_argument("10.0.0.0/8", false).expect("loads");
    assert_eq!(
        verdicts(&program, &[b"garbage", b"", b"\xff\xfe", b"10.0.0.1\0"]),
        [false; 4]
    );
    let allow = on_argument("10.0.0.0/8", true).expect("loads");
    assert_eq!(
        verdicts(
            &allow,
            &[b"garbage", b"", b"\xff\xfe", b"10.0.0.1\0", b"10.0.0.1"]
        ),
        [true, true, true, true, false]
    );
}

/// The way a rule uses it: on `REMOTE_ADDR`, `connection.client_addr` as text.
#[test]
fn remote_addr_is_matched_and_denied() {
    let deny = compile(
        "SecRule REMOTE_ADDR \"@ipMatch 10.0.0.0/8,2001:db8::/32\" \"id:1,phase:1,pass,log\"",
    )
    .expect("loads");
    let allow = compile("SecRule REMOTE_ADDR \"!@ipMatch 10.0.0.0/8\" \"id:2,phase:1,pass,log\"")
        .expect("loads");
    let from = |program: &Program, addr: IpAddr| matched(program, addr, b"/");
    let v4 = |a, b, c, d| IpAddr::V4(Ipv4Addr::new(a, b, c, d));
    let v6 = |segments: [u16; 8]| IpAddr::V6(Ipv6Addr::from(segments));
    assert!(from(&deny, v4(10, 1, 2, 3)));
    assert!(!from(&deny, v4(11, 1, 2, 3)));
    assert!(from(&deny, v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1])));
    assert!(!from(&deny, v6([0, 0, 0, 0, 0, 0, 0, 1])));
    // An IPv4-mapped client is an IPv4 one, as `To4` reads it.
    assert!(from(&deny, v6([0, 0, 0, 0, 0, 0xffff, 0x0a00, 1])));
    assert!(!from(&allow, v4(10, 1, 2, 3)));
    assert!(from(&allow, v4(192, 168, 1, 1)));
}

/// D226: with `Matcher::Deferred` gone, every operator the parser accepts (`seclang/operator.rs`'s `named`) runs:
/// each matches the value beside it, and under `!` does not. `@ipMatch` used to load and do neither.
#[test]
fn every_operator_that_loads_matches_a_value_and_its_negation_does_not() {
    let cases: [(&str, &[u8]); 19] = [
        ("@rx ^a+$", b"aaa"),
        ("@pm needle hay", b"a needle"),
        ("@pmFromFile phrases.data", b"a needle"),
        ("@ipMatch 10.0.0.0/8", b"10.1.2.3"),
        ("@validateByteRange 65-90", b"a"),
        ("@eq 3", b"3"),
        ("@ge 3", b"3"),
        ("@gt 3", b"4"),
        ("@lt 3", b"2"),
        ("@within abcdef", b"cde"),
        ("@streq abc", b"abc"),
        ("@beginsWith ab", b"abc"),
        ("@endsWith bc", b"abc"),
        ("@contains b", b"abc"),
        ("@unconditionalMatch", b"x"),
        ("@detectXSS", b"<script>alert(1)</script>"),
        ("@detectSQLi", b"1' OR '1'='1"),
        ("@validateUtf8Encoding", b"\xff"),
        ("@validateUrlEncoding", b"%zz"),
    ];
    for (operator, value) in cases {
        for negated in [false, true] {
            let bang = if negated { "!" } else { "" };
            let program = compile(&format!(
                "SecRule ARGS_GET:x \"{bang}{operator}\" \"id:1,phase:1,pass,log\""
            ))
            .unwrap_or_else(|error| panic!("{bang}{operator}: {error}"));
            assert_eq!(
                verdicts(&program, &[value]),
                [!negated],
                "{bang}{operator} on {value:?}"
            );
        }
    }
}

/// D2, D226: an operator Coraza v3.9.0 registers (`internal/operators/*.go`, `Register`) and the engine does not
/// build fails the load and names itself, negated or not: none loads and enforces nothing.
#[test]
fn every_operator_that_is_not_built_fails_the_load() {
    for name in [
        "ipMatchFromFile",
        "ipMatchF",
        "ipMatchFromDataset",
        "pmf",
        "pmFromDataset",
        "geoLookup",
        "rbl",
        "le",
        "noMatch",
        "strmatch",
        "inspectFile",
        "restpath",
        "validateNid",
        "validateSchema",
    ] {
        for bang in ["", "!"] {
            let error = compile(&format!(
                "SecRule REMOTE_ADDR \"{bang}@{name} x\" \"id:1,phase:1,deny\""
            ))
            .expect_err(name);
            assert!(
                error.contains(&format!("operator @{name}")),
                "{bang}@{name}: {error}"
            );
        }
    }
}

#[test]
fn the_oracle_agrees_with_the_cases() {
    let Some(mut oracle) = shared() else { return };
    for &(argument, values) in CASES {
        let inputs: Vec<&[u8]> = values.iter().map(|(value, _)| value.as_bytes()).collect();
        for negated in [false, true] {
            let got = oracle
                .ip_match(argument.as_bytes(), negated, &inputs)
                .unwrap_or_else(|error| panic!("{argument:?}: {error}"));
            let want: Vec<bool> = values
                .iter()
                .map(|(_, listed)| *listed != negated)
                .collect();
            assert_eq!(got, want, "Coraza on {argument:?}, negated {negated}");
        }
    }
}

#[test]
fn the_oracle_refuses_what_we_refuse() {
    let Some(mut oracle) = shared() else { return };
    for argument in REFUSED {
        match oracle.ip_match(argument.as_bytes(), false, &[b"10.0.0.1"]) {
            Err(Error::Oracle {
                kind: ErrorKind::Load,
                ..
            }) => {}
            other => panic!("Coraza on {argument:?}: {other:?}, want a load error"),
        }
    }
}

/// `SplitMix64`: a deterministic generator without a dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound).unwrap_or(u64::MAX).max(1);
        usize::try_from(self.next() % bound).unwrap_or(0)
    }
}

/// Strings near addresses: real ones with one edit, and pieces of the grammar glued at random.
fn candidates(rng: &mut Rng, count: usize) -> Vec<Vec<u8>> {
    const PIECES: &[&str] = &[
        "0", "1", "00", "01", "10", "255", "256", "1234", "ffff", "FFFF", "fffff", "a", "G", ".",
        ":", "::", ":::", "%", "%eth0", "/", " ", "\t", "-", "+", "[", "]", "ffff:", "::ffff:",
        "1.2.3.4", "0x1", "\u{661}",
    ];
    const ADDRESSES: &[&str] = &[
        "1.2.3.4",
        "::1",
        "::",
        "::ffff:1.2.3.4",
        "2001:db8::1",
        "1:2:3:4:5:6:7:8",
        "1:2:3:4:5:6:1.2.3.4",
        "::1.2.3.4",
        "1::1.2.3.4",
        "fe80::1",
        "255.255.255.255",
        "0.0.0.0",
    ];
    const ALPHABET: &[u8] = b"0123456789abcdefABCDEF:.%/ -+x[]\t\n\xff";
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut value = if rng.below(2) == 0 {
            ADDRESSES[rng.below(ADDRESSES.len())].as_bytes().to_vec()
        } else {
            let mut glued = String::new();
            for _ in 0..=rng.below(9) {
                glued.push_str(PIECES[rng.below(PIECES.len())]);
            }
            glued.into_bytes()
        };
        for _ in 0..rng.below(3) {
            let byte = ALPHABET[rng.below(ALPHABET.len())];
            let at = rng.below(value.len().saturating_add(1));
            match rng.below(3) {
                0 => value.insert(at, byte),
                1 if at < value.len() => {
                    value.remove(at);
                }
                _ => {
                    if let Some(slot) = value.get_mut(at) {
                        *slot = byte;
                    }
                }
            }
        }
        out.push(value);
    }
    out
}

/// `0.0.0.0/0,::/0` matches every address, IPv4 or IPv6, so the strings it matches are the strings `net.ParseIP`
/// accepts, and ours are the ones `std::net` does: the two parsers must accept the same strings.
#[test]
fn the_value_parser_accepts_what_go_accepts() {
    let Some(mut oracle) = shared() else { return };
    let program = on_argument("0.0.0.0/0,::/0", false).expect("loads");
    let mut rng = Rng(0xA11C_E5ED);
    let mut accepted = 0_usize;
    for _ in 0..100 {
        let batch = candidates(&mut rng, 1_000);
        let inputs: Vec<&[u8]> = batch.iter().map(Vec::as_slice).collect();
        let want = oracle
            .ip_match(b"0.0.0.0/0,::/0", false, &inputs)
            .expect("Coraza answers");
        let got = verdicts(&program, &inputs);
        for ((input, want), got) in batch.iter().zip(want).zip(got) {
            assert_eq!(
                got,
                want,
                "address parser on {:?}",
                String::from_utf8_lossy(input)
            );
            accepted += usize::from(want);
        }
    }
    // Not vacuous: a good share of the strings are addresses, and a good share are not.
    assert!(
        (10_000..90_000).contains(&accepted),
        "{accepted} of 100000 accepted"
    );
}

/// An address of few distinct pieces, so that blocks overlap, nest and meet the IPv4-mapped range.
fn address(rng: &mut Rng) -> String {
    const SEGMENTS: &[&str] = &[
        "0", "1", "2", "ff", "ffff", "a00", "a00:1", "fffe", "8000", "dead",
    ];
    fn octets(rng: &mut Rng) -> String {
        const OCTETS: &[&str] = &["0", "1", "10", "127", "128", "192", "255"];
        (0..4)
            .map(|_| OCTETS[rng.below(OCTETS.len())])
            .collect::<Vec<_>>()
            .join(".")
    }
    match rng.below(4) {
        0 => octets(rng),
        1 => format!("::ffff:{}", octets(rng)),
        2 => {
            let tail = octets(rng);
            format!("{}::{tail}", SEGMENTS[rng.below(SEGMENTS.len())])
        }
        _ => {
            let groups = (0..=rng.below(7))
                .map(|_| SEGMENTS[rng.below(SEGMENTS.len())])
                .collect::<Vec<_>>()
                .join(":");
            // `::` in the middle or at the front, as the pieces fall.
            if rng.below(2) == 0 {
                format!("::{groups}")
            } else {
                format!("{groups}::")
            }
        }
    }
}

/// Random lists, and for each one values that are, and are near, the addresses of the list: Coraza and we agree on
/// the verdict of `@ipMatch` and of `!@ipMatch`, and on whether the list loads.
#[test]
fn generated_lists_match_as_coraza_does() {
    let Some(mut oracle) = shared() else { return };
    let mut rng = Rng(0x1BAD_5EED);
    let (mut loaded, mut hits) = (0_usize, 0_usize);
    for _ in 0..300 {
        let items: Vec<String> = (0..=rng.below(5))
            .map(|_| {
                let address = address(&mut rng);
                if rng.below(3) == 0 {
                    address
                } else {
                    let width = if address.contains(':') { 128 } else { 32 };
                    format!("{address}/{}", rng.below(width + 1))
                }
            })
            .collect();
        let argument = items.join(if rng.below(2) == 0 { "," } else { " , " });
        let values: Vec<String> = (0..60)
            .map(|_| {
                let item = &items[rng.below(items.len())];
                let base = item.split('/').next().unwrap_or_default();
                if rng.below(3) == 0 {
                    address(&mut rng)
                } else {
                    base.to_owned()
                }
            })
            .collect();
        let inputs: Vec<&[u8]> = values.iter().map(String::as_bytes).collect();
        let theirs = oracle.ip_match(argument.as_bytes(), false, &inputs);
        let ours = on_argument(&argument, false);
        match (theirs, ours) {
            (Ok(theirs), Ok(program)) => {
                loaded += 1;
                let got = verdicts(&program, &inputs);
                hits += got.iter().filter(|&&hit| hit).count();
                assert_eq!(got, theirs, "@ipMatch {argument:?} on {values:?}");
                let negated = on_argument(&argument, true).expect("loads without the `!` too");
                let flipped: Vec<bool> = theirs.iter().map(|hit| !hit).collect();
                assert_eq!(
                    verdicts(&negated, &inputs),
                    flipped,
                    "!@ipMatch {argument:?}"
                );
            }
            (
                Err(Error::Oracle {
                    kind: ErrorKind::Load,
                    ..
                }),
                Err(_),
            ) => {}
            (theirs, ours) => panic!(
                "{argument:?}: Coraza {theirs:?}, ours {:?}",
                ours.map(|_| ())
            ),
        }
    }
    // Not vacuous: most lists load, and a good share of the values are in them.
    assert!(loaded > 250, "{loaded} of 300 lists loaded");
    assert!(hits > 1_000, "{hits} of {} values matched", loaded * 60);
}
