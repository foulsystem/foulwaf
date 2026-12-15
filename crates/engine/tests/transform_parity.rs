//! The ten core transformations against Coraza's, through the oracle (D22, D28; plan M0.10 task 4).
//!
//! Each test feeds one transformation three corpora and requires our bytes to be Coraza's:
//!
//! 1. every distinct value the CRS regression suite sends (the request line's path and query, the pieces of the
//!    query and the body, the header values), and what `urlDecodeUni` and `urlDecode` make of each, since the CRS
//!    chains them;
//! 2. a seeded random corpus of bytes mixed with the tokens each decoder reads (invalid UTF-8, NUL, high bytes);
//! 3. hand seeds: every byte, every Unicode scalar value, the edge cases of each port.
//!
//! The oracle is built from `oracle/` (`just oracle`) or taken from `FOULWAF_ORACLE_BIN`. Without it the tests skip
//! locally and fail when `CI` is set (`foulwaf_oracle_client`).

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
    let scalar = if scalars {
        compare(transformation, every_scalar())
    } else {
        0
    };
    eprintln!(
        "{}: {} regression values, {random} random, {hand} hand seeds, {scalar} scalar chunks: identical to Coraza",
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
