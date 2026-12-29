// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The transformations against Coraza's, through the oracle (D22, D28; plan M0.10 task 4, M1 item 1).
//!
//! Each test feeds one transformation three corpora and requires our bytes to be Coraza's:
//!
//! 1. every distinct value the CRS regression suite sends (the request line's path and query, the pieces of the
//!    query and the body, the header values), and what `urlDecodeUni` and `urlDecode` make of each, since the CRS
//!    chains them;
//! 2. a seeded random corpus of bytes mixed with the tokens each decoder reads (invalid UTF-8, NUL, high bytes);
//! 3. hand seeds: every byte, every Unicode scalar value, the edge cases of each port;
//! 4. the pathologies of the one transformation, which `pathologies` generates: the shapes its Go function has a
//!    branch for, enumerated rather than left to the random corpus.
//!
//! The oracle is built from `oracle/` (`just oracle`) or taken from `FOULWAF_ORACLE_BIN`. Without it the tests skip
//! locally and fail when `CI` is set (`foulwaf_oracle_client`).

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::collections::BTreeSet;
use std::path::Path;

use foulwaf_conformance::corpus::Corpus;
use foulwaf_conformance::request;
use foulwaf_engine::transform::Transformation;
use foulwaf_oracle_client::{assert_transform_parity, in_ci, shared};

/// The regression suite, below the workspace root.
const CORPUS_DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../third_party/coreruleset/tests/regression/tests"
);

/// How many random inputs each transformation gets. The generator is deterministic: the same seed, the same inputs.
const RANDOM_INPUTS: usize = 20_000;
const SEED: u64 = 0x0F00_1FA1_0010_0001;

/// What the decoders read, so that random inputs reach their branches.
const TOKENS: &[&[u8]] = &[
    b"%",
    b"%u",
    b"%U",
    b"%u00",
    b"%uff",
    b"%u2018",
    b"%uFF21",
    b"%41",
    b"%4",
    b"%zz",
    b"%2f",
    b"%00",
    b"+",
    b"&",
    b"&#",
    b"&#x",
    b"&#X",
    b"&#0",
    b"&#128;",
    b"&#x41;",
    b"&#1114112;",
    b"&amp",
    b"&amp;",
    b"&lt",
    b"&notit;",
    b"&NotEqualTilde;",
    b"&eacute;",
    b";",
    b"\\",
    b"/",
    b"//",
    b".",
    b"..",
    b"./",
    b"../",
    b":",
    b"::$DATA",
    b"C:",
    b" ",
    b"\t",
    b"\r\n",
    b"\x0b",
    b"\x0c",
    b"\0",
    b"\xc2\xa0",
    b"\xc2\x85",
    b"\xa0",
    b"\x85",
    b"\xff",
    b"\x80",
    b"\xc3",
    b"\xe2\x82",
    b"\xed\xa0\x80",
    b"\xf0\x9f\x98\x80",
    b"\xe2\x80\x80",
    b"\xe3\x80\x80",
    b"A",
    b"Z",
    b"a",
    b"\xc3\x89",
    b"\xc4\xb0",
    b"\xce\xa3",
    b"\xe1\xba\x9e",
    b"\xe2\x84\xaa",
    b"0",
    b"9",
    b"f",
    b"F",
    b"g",
    // The escapes of `jsDecode`, `cssDecode` and `escapeSeqDecode`.
    b"\\u",
    b"\\u{",
    b"\\u00",
    b"\\ud83d\\ude00",
    b"\\x",
    b"\\X4",
    b"\\0",
    b"\\12",
    b"\\123",
    b"\\777",
    b"\\8",
    b"\\ff01",
    b"\\1234567",
    b"\\n",
    b"\\\n",
    b"{",
    b"}",
    // The comments of `replaceComments` and `removeCommentsChar`.
    b"/*",
    b"*/",
    b"*",
    b"/*/",
    b"<!--",
    b"-->",
    b"--",
    b"-",
    b"#",
    // `cmdLine`.
    b",",
    b"\"",
    b"'",
    b"^",
    b"(",
    // `base64Decode`.
    b"=",
    b"==",
    b"QUJD",
    b"QQ==",
    b"_",
    b"\r",
    b"\n",
];

/// Whether the oracle can answer; the helper prints why not, and fails in CI.
fn oracle_available() -> bool {
    shared().is_some()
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

    /// A number below `bound`, which is not zero.
    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound).unwrap_or(u64::MAX).max(1);
        usize::try_from(self.next() % bound).unwrap_or(0)
    }
}

/// The seeded random corpus: tokens and bytes, 0 to 24 pieces each.
fn random_corpus() -> Vec<Vec<u8>> {
    let mut rng = Rng(SEED);
    (0..RANDOM_INPUTS)
        .map(|_| {
            let mut input = Vec::new();
            for _ in 0..rng.below(25) {
                if rng.below(10) < 7 {
                    input.extend_from_slice(
                        TOKENS
                            .get(rng.below(TOKENS.len()))
                            .copied()
                            .unwrap_or_default(),
                    );
                } else {
                    input.push(u8::try_from(rng.below(256)).unwrap_or(0));
                }
            }
            input
        })
        .collect()
}

/// The hand seeds: every byte alone, every byte after and before a `%`, every Unicode scalar value in chunks.
fn hand_seeds() -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = vec![
        b"".to_vec(),
        b"%".to_vec(),
        b"%%%".to_vec(),
        b"%u%u%u".to_vec(),
        b"%uD83D%uDE00".to_vec(),
        b"/../../etc/passwd".to_vec(),
        b"..\\..\\windows\\win.ini".to_vec(),
        b"C:\\Windows\\System32\\cmd.exe::$DATA".to_vec(),
        b"/a/b/c/../../..".to_vec(),
        b"/a//b///c/./d/".to_vec(),
        b"file.txt. ".to_vec(),
        b"&lt;script&gt;alert(1)&lt;/script&gt;".to_vec(),
        b"&#x3c;script&#62;".to_vec(),
        b"&#0000000000000000000065;".to_vec(),
        b"&ampampamp;".to_vec(),
        b"select\x0b1\xa0from\x85dual".to_vec(),
        b"  a \t\n b  ".to_vec(),
        b"\0a\0b\0".to_vec(),
        "\u{130}\u{3a3}\u{1e9e}\u{212a}\u{2126}".as_bytes().to_vec(),
    ];
    for byte in 0..=u8::MAX {
        seeds.push(vec![byte]);
        seeds.push(vec![b'%', byte]);
        seeds.push(vec![b'%', b'u', byte, b'0', b'0', b'0']);
        seeds.push(vec![b'a', byte, b'/', byte, b'.']);
    }
    let all: Vec<u8> = (0..=u8::MAX).collect();
    seeds.push(all);
    seeds
}

/// Every Unicode scalar value, in strings of 64: for the transformations that read characters.
fn every_scalar() -> Vec<Vec<u8>> {
    let scalars: Vec<char> = (0..=0x0010_FFFF).filter_map(char::from_u32).collect();
    scalars
        .chunks(64)
        .map(|chunk| chunk.iter().collect::<String>().into_bytes())
        .collect()
}

/// The values of the regression suite, and what the two URL decoders make of each. `None` when there is no suite.
fn regression_values() -> Option<BTreeSet<Vec<u8>>> {
    let root = Path::new(CORPUS_DIR);
    if !root.is_dir() {
        assert!(
            !in_ci(),
            "no regression suite at {CORPUS_DIR}: git submodule update --init"
        );
        eprintln!("skipped the regression corpus: no suite at {CORPUS_DIR}");
        return None;
    }
    let corpus = Corpus::load(root).expect("the suite loads");
    let mut values = BTreeSet::new();
    for test in corpus.tests() {
        for stage in &test.test.stages {
            let Ok(request) = request::build(&stage.input) else {
                continue;
            };
            let (path, query) = match request.uri.iter().position(|&byte| byte == b'?') {
                Some(question) => (
                    request.uri.get(..question).unwrap_or_default(),
                    request
                        .uri
                        .get(question.saturating_add(1)..)
                        .unwrap_or_default(),
                ),
                None => (request.uri.as_slice(), &b""[..]),
            };
            let mut candidates: Vec<&[u8]> =
                vec![request.uri.as_slice(), path, query, request.body.as_slice()];
            for part in [query, request.body.as_slice()] {
                candidates.extend(part.split(|&byte| byte == b'&'));
                candidates.extend(part.split(|&byte| byte == b'&' || byte == b'='));
            }
            candidates.extend(request.body.split(|&byte| byte == b'\n'));
            for (name, value) in &request.headers {
                candidates.push(name);
                candidates.push(value);
            }
            for candidate in candidates {
                if candidate.is_empty() {
                    continue;
                }
                values.insert(candidate.to_vec());
                // What the CRS chains feed to the next transformation.
                for decoder in [Transformation::UrlDecodeUni, Transformation::UrlDecode] {
                    let decoded = decoder.apply(candidate).value;
                    if !decoded.is_empty() {
                        values.insert(decoded.into_owned());
                    }
                }
            }
        }
    }
    Some(values)
}

/// Every `prefix`, then each of `bytes`, then each of `suffixes`, as one value.
fn shapes(
    prefixes: &[&[u8]],
    bytes: std::ops::RangeInclusive<u8>,
    suffixes: &[&[u8]],
) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for prefix in prefixes {
        for byte in bytes.clone() {
            for suffix in suffixes {
                let mut value = prefix.to_vec();
                value.push(byte);
                value.extend_from_slice(suffix);
                out.push(value);
            }
        }
    }
    out
}

/// A seeded random string over `alphabet`, `count` of them, up to `max` bytes each.
fn over_alphabet(alphabet: &[u8], count: usize, max: usize) -> Vec<Vec<u8>> {
    let mut rng = Rng(SEED ^ 0xA1FA);
    (0..count)
        .map(|_| {
            (0..rng.below(max.saturating_add(1)))
                .map(|_| {
                    alphabet
                        .get(rng.below(alphabet.len()))
                        .copied()
                        .unwrap_or(0)
                })
                .collect()
        })
        .collect()
}

/// The shapes the Go function of `transformation` has a branch for. The M0.10 ports kept to the three corpora; each
/// decoder added since, and the paths since Coraza v3.9.0 (D121), have their pathologies here.
fn pathologies(transformation: Transformation) -> Vec<Vec<u8>> {
    match transformation {
        Transformation::JsDecode => js_decode_pathologies(),
        Transformation::CssDecode => css_decode_pathologies(),
        Transformation::CmdLine => cmd_line_pathologies(),
        Transformation::EscapeSeqDecode => escape_seq_decode_pathologies(),
        Transformation::ReplaceComments | Transformation::RemoveCommentsChar => {
            comments_pathologies()
        }
        Transformation::HexEncode | Transformation::Length => sizes_pathologies(),
        Transformation::NormalizePath | Transformation::NormalizePathWin => path_pathologies(),
        Transformation::Base64Decode => base64_decode_pathologies(),
        Transformation::Utf8ToUnicode => utf8_to_unicode_pathologies(),
        Transformation::RemoveWhitespace => remove_whitespace_pathologies(),
        _ => Vec::new(),
    }
}

/// The pathologies of `js_decode`; see `pathologies`.
fn js_decode_pathologies() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    // `\uXXXX`: every 16-bit value (the high half's `ff` fold, `%u`-style halves, the low byte).
    for code in 0..=0xffff_u32 {
        out.push(format!("\\u{code:04x}").into_bytes());
    }
    for code in [0xff01_u32, 0xff5e, 0xff00, 0xff5f, 0xfeff, 0xd83d, 0xde00] {
        out.push(format!("a\\u{code:04X}b").into_bytes());
    }
    // Partial and over-long escapes, with and without the braces of the extended form.
    for digits in 0..=6 {
        for tail in ["", "g", "}", "}}", " "] {
            out.push(format!("\\u{}{tail}", "1".repeat(digits)).into_bytes());
            out.push(format!("\\u{{{}{tail}", "a".repeat(digits)).into_bytes());
            out.push(format!("\\x{}{tail}", "f".repeat(digits)).into_bytes());
            out.push(format!("\\{}{tail}", "7".repeat(digits)).into_bytes());
        }
    }
    for byte in 0..=u8::MAX {
        out.push(format!("\\x{byte:02x}").into_bytes());
        out.push(format!("\\x{byte:02X}").into_bytes());
        out.push(vec![b'\\', byte]);
        out.push(vec![b'\\', byte, b'0']);
        out.push(format!("\\{byte:o}").into_bytes());
    }
    // The extended form's leading zeros, which do not count towards its six digits (v3.9.0).
    for zeros in 0..=8 {
        for digits in 0..=8 {
            out.push(format!("\\u{{{}{}}}", "0".repeat(zeros), "f".repeat(digits)).into_bytes());
        }
    }
    out.push(b"\\ud83d\\ude00".to_vec());
    out.push(b"\\u{1234567}".to_vec());
    out.push(b"\\u\\u0\\u01\\u012\0".to_vec());
    out.push(b"abc\\".to_vec());
    out.push(b"\\\\".to_vec());
    out.extend(over_alphabet(b"\\\\ux{}0123fF9ga ", 4_000, 20));
    out
}

/// The pathologies of `css_decode`; see `pathologies`.
fn css_decode_pathologies() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let hex = b"0123456789abcdefABCDEF";
    for digits in 1..=7 {
        for after in [
            &b""[..],
            b" ",
            b"\t",
            b"\n",
            b"\r",
            b"\x0c",
            b"\r\n",
            b"g",
            b"7",
        ] {
            for digit in hex {
                let mut value = b"\\".to_vec();
                value.extend(std::iter::repeat_n(*digit, digits));
                value.extend_from_slice(after);
                out.push(value);
            }
        }
    }
    // Every value of four digits, and the edges of the fold, the surrogates and the planes.
    for code in 0..=0xffff_u32 {
        out.push(format!("\\{code:x}").into_bytes());
        out.push(format!("\\{code:04x} z").into_bytes());
    }
    for code in [
        "d800", "dfff", "110000", "10ffff", "0", "000000", "ff00", "ff01", "ff5e", "ff5f", "fffd",
    ] {
        out.push(format!("\\{code}").into_bytes());
        out.push(format!("\\{code} \\{code}").into_bytes());
    }
    out.extend(shapes(
        &[b"\\", b"a\\"],
        0..=u8::MAX,
        &[b"", b"1", b"\n", b"\r\n"],
    ));
    out.push(b"test\\".to_vec());
    out.push(b"\\\n".to_vec());
    out.push(b"\\\r\n".to_vec());
    out.extend(over_alphabet(b"\\ 0123456789abcdefFg\n\t\r\x0c", 4_000, 20));
    out
}

/// The pathologies of `cmd_line`; see `pathologies`.
fn cmd_line_pathologies() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    let alphabet = [
        b' ', b',', b';', b'\t', b'\r', b'\n', b'"', b'\'', b'\\', b'^', b'/', b'(', b'A', b'z',
        0x80,
    ];
    for &a in &alphabet {
        for &b in &alphabet {
            for &c in &alphabet {
                out.push(vec![a, b, c]);
                out.push(vec![b'x', a, b, c, b'Y']);
            }
        }
    }
    for byte in 0..=u8::MAX {
        out.push(vec![b'c', byte, b'm', byte, b'd']);
        out.push(vec![byte, b' ', b'/', b' ', byte]);
    }
    out.push(b"C:\\Windows\\System32\\cmd.exe /c \"net user\" , ; ^ ( ".to_vec());
    out.push(b"/bin/sh -c 'id'; ls  -la ,  /".to_vec());
    out
}

/// The pathologies of `escape_seq_decode`; see `pathologies`.
fn escape_seq_decode_pathologies() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for byte in 0..=u8::MAX {
        out.push(vec![b'\\', byte]);
        out.push(vec![b'a', b'\\', byte, b'b']);
        out.push(vec![b'\\', b'x', byte]);
        out.push(vec![b'\\', b'x', b'4', byte]);
        out.push(vec![b'\\', b'x', byte, b'4']);
        out.push(format!("\\x{byte:02x}").into_bytes());
        out.push(format!("\\{byte:o}").into_bytes());
        out.push(format!("\\{byte:o}7").into_bytes());
    }
    for value in 0..=0o777_u32 {
        out.push(format!("\\{value:o}").into_bytes());
        out.push(format!("\\{value:o}9").into_bytes());
    }
    for tail in [
        "\\", "\\x", "\\x4", "\\1", "\\18", "\\400", "\\\\", "\\\\\\",
    ] {
        out.push(format!("abc{tail}").into_bytes());
    }
    out.extend(over_alphabet(b"\\xX0123456789aAfFgn", 4_000, 20));
    out
}

/// The pathologies of `comments`; see `pathologies`.
fn comments_pathologies() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for value in [
        "/*",
        "*/",
        "/**/",
        "/*/",
        "/*/*/",
        "/* /* */ */",
        "*/ /*",
        "/*/**/*/",
        "a/*b",
        "a*/b",
        "/* a */ b /* c",
        "/*\0*/",
        "--",
        "---",
        "-->",
        "--->",
        "<!--",
        "<!-",
        "<!---->",
        "<!-->",
        "#",
        "##",
        "/#*",
        "/-*",
        "*-/",
        "- -",
        "a--b#c",
        "/*!50000select*/",
        "1/**/union/**/select",
        "/**/*/**/",
        "\u{e9}/*\u{e9}*/\u{e9}",
    ] {
        out.push(value.as_bytes().to_vec());
    }
    out.extend(over_alphabet(b"/*-<!>#a \n", 6_000, 16));
    out
}

/// The pathologies of `normalizePath` and `normalizePathWin`: three segments of every shape their Go has a branch for
/// (dot segments, blank ones, a drive, a stream suffix); see `pathologies`.
fn path_pathologies() -> Vec<Vec<u8>> {
    let segments: [&[u8]; 16] = [
        b"",
        b".",
        b"..",
        b" ",
        b". ",
        b"a",
        b"a.",
        b"a ",
        b"C:",
        b"C:..",
        b"c:a",
        b"a:s",
        b"a::$DATA",
        b"d::$INDEX_ALLOCATION",
        b"d:$i30:$index_allocation",
        b"d::$INDEX_ALLOCATION.",
    ];
    let mut out: Vec<Vec<u8>> = Vec::new();
    for first in segments {
        for second in segments {
            for third in segments {
                out.push([first, second, third].join(&b'/'));
            }
        }
    }
    out.extend(over_alphabet(b"/\\.: C:a$", 4_000, 12));
    out
}

/// The pathologies of `base64Decode`: every byte at every position of a group, before and after padding, since
/// Coraza v3.9.0 skips each byte outside the alphabet (D121); see `pathologies`.
fn base64_decode_pathologies() -> Vec<Vec<u8>> {
    let mut out = shapes(
        &[b"", b"Q", b"QU", b"QUJ", b"QUJD", b"QQ=", b"QQ=="],
        0..=u8::MAX,
        &[b"", b"Q", b"QU", b"QUJ", b"QUJD", b"=", b"==Q"],
    );
    out.extend(over_alphabet(b"QUJD+/=-_ \r\n.\0\xff", 4_000, 24));
    out
}

/// The pathologies of `utf8toUnicode`: every lead byte before continuation bytes at the edges of the overlong, the
/// surrogate and the out-of-range forms, since Coraza v3.9.0 keeps an invalid byte and escapes an overlong form
/// (D121); see `pathologies`.
fn utf8_to_unicode_pathologies() -> Vec<Vec<u8>> {
    let mut out = shapes(
        &[b"", b"a", b"\x80"],
        0..=u8::MAX,
        &[
            b"",
            b"a",
            b"\x80",
            b"\xbf",
            b"\x80\x80",
            b"\x9f\xbf",
            b"\xa0\x80",
            b"\x8f\xbf\xbf",
            b"\x90\x80\x80",
            b"\xbf\xbf\xbf",
            b"\x80\x80\x80\x80",
        ],
    );
    out.extend(over_alphabet(
        b"a\x80\xaf\xbf\xc0\xc1\xc3\xe0\xed\xf0\xf4\xf5\xff",
        4_000,
        16,
    ));
    out
}

/// The pathologies of `sizes`; see `pathologies`.
fn sizes_pathologies() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for len in [0, 1, 9, 10, 99, 100, 999, 1000, 1023, 1024] {
        out.push(vec![0xa5; len]);
    }
    out
}

/// The pathologies of `remove_whitespace`; see `pathologies`. Dropping a byte can join its neighbours into a
/// whitespace character that the first pass did not see (`C2 20 85` gives `C2 85`, which is U+0085), and Coraza does
/// not read the result again: each multi-byte whitespace character with a filler inserted at each gap.
fn remove_whitespace_pathologies() -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for ch in [
        '\u{85}', '\u{a0}', '\u{1680}', '\u{2000}', '\u{200a}', '\u{2028}', '\u{2029}', '\u{202f}',
        '\u{205f}', '\u{3000}',
    ] {
        let mut buffer = [0; 4];
        let bytes = ch.encode_utf8(&mut buffer).as_bytes();
        out.push(bytes.to_vec());
        for gap in 1..bytes.len() {
            let (head, tail) = bytes.split_at(gap);
            for filler in [&b" "[..], b"  ", b"\xa0", b"\t", "\u{85}".as_bytes()] {
                out.push([head, filler, tail].concat());
            }
        }
    }
    out
}

/// Compares `transformation` with Coraza's on every input, and returns how many it compared.
fn compare(
    transformation: Transformation,
    inputs: impl IntoIterator<Item = impl AsRef<[u8]>>,
) -> usize {
    let mut count = 0;
    for input in inputs {
        let input = input.as_ref();
        let ours = transformation.apply(input);
        assert_transform_parity(transformation.name(), input, &ours.value);
        count += 1;
    }
    count
}

/// Runs the three corpora through `transformation`, and `scalars` too when it reads characters.
fn parity(transformation: Transformation, scalars: bool) {
    if !oracle_available() {
        return;
    }
    let regression = regression_values().map(|values| compare(transformation, values));
    let random = compare(transformation, random_corpus());
    let hand = compare(transformation, hand_seeds());
    let pathological = compare(transformation, pathologies(transformation));
    let scalar = if scalars {
        compare(transformation, every_scalar())
    } else {
        0
    };
    eprintln!(
        "{}: {} regression values, {random} random, {hand} hand seeds, {pathological} pathologies, {scalar} scalar chunks: identical to Coraza",
        transformation.name(),
        regression.map_or_else(|| "no".to_owned(), |count| count.to_string()),
    );
}

#[test]
fn lowercase_matches_coraza() {
    parity(Transformation::Lowercase, true);
}

#[test]
fn url_decode_uni_matches_coraza() {
    parity(Transformation::UrlDecodeUni, false);
}

#[test]
fn url_decode_matches_coraza() {
    parity(Transformation::UrlDecode, false);
}

#[test]
fn remove_nulls_matches_coraza() {
    parity(Transformation::RemoveNulls, false);
}

#[test]
fn replace_nulls_matches_coraza() {
    parity(Transformation::ReplaceNulls, false);
}

#[test]
fn compress_whitespace_matches_coraza() {
    parity(Transformation::CompressWhitespace, true);
}

#[test]
fn remove_whitespace_matches_coraza() {
    parity(Transformation::RemoveWhitespace, true);
}

#[test]
fn normalize_path_matches_coraza() {
    parity(Transformation::NormalizePath, false);
}

#[test]
fn normalize_path_win_matches_coraza() {
    parity(Transformation::NormalizePathWin, false);
}

#[test]
fn html_entity_decode_matches_coraza() {
    parity(Transformation::HtmlEntityDecode, false);
}

#[test]
fn js_decode_matches_coraza() {
    parity(Transformation::JsDecode, true);
}

#[test]
fn utf8_to_unicode_matches_coraza() {
    parity(Transformation::Utf8ToUnicode, true);
}

#[test]
fn css_decode_matches_coraza() {
    parity(Transformation::CssDecode, true);
}

#[test]
fn cmd_line_matches_coraza() {
    parity(Transformation::CmdLine, false);
}

#[test]
fn replace_comments_matches_coraza() {
    parity(Transformation::ReplaceComments, false);
}

#[test]
fn escape_seq_decode_matches_coraza() {
    parity(Transformation::EscapeSeqDecode, false);
}

#[test]
fn hex_encode_matches_coraza() {
    parity(Transformation::HexEncode, false);
}

#[test]
fn length_matches_coraza() {
    parity(Transformation::Length, false);
}

#[test]
fn base64_decode_matches_coraza() {
    parity(Transformation::Base64Decode, false);
}

#[test]
fn sha1_matches_coraza() {
    parity(Transformation::Sha1, false);
}

#[test]
fn remove_comments_char_matches_coraza() {
    parity(Transformation::RemoveCommentsChar, false);
}

/// The steps of a typical CRS chain, each fed what the one before made: the inputs the later steps meet in a rule.
#[test]
fn chains_match_coraza() {
    if !oracle_available() {
        return;
    }
    let chain = [
        Transformation::UrlDecodeUni,
        Transformation::HtmlEntityDecode,
        Transformation::NormalizePathWin,
        Transformation::CompressWhitespace,
        Transformation::Lowercase,
    ];
    let mut count = 0_usize;
    for input in random_corpus().into_iter().take(2_000) {
        let mut theirs = input.clone();
        for step in chain {
            let ours = step.apply(&theirs).value.into_owned();
            assert_transform_parity(step.name(), &theirs, &ours);
            theirs = ours;
        }
        count += 1;
    }
    eprintln!("chains: {count} inputs, every step identical to Coraza");
}
