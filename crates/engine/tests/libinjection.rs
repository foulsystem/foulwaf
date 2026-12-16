//! `@detectSQLi` and `@detectXSS` against C libinjection v4.0.3 and against Coraza's operators, through the oracle
//! (D11, D22, D28).
//!
//! Our seam (`foulwaf_engine::libinjection`, on `barbacane-libinjection` 0.1.4) must answer as the C library does, bit
//! for bit: the `SQLi` verdict, the `SQLi` fingerprint and the XSS verdict. Coraza's operators, which call a Go port
//! (`corazawaf/libinjection-go` v0.3.7), are compared too, in the form a rule sees: the verdict and `TX:0`.
//!
//! The corpus is the one of `docs/research/libinjection.md`:
//!
//! 1. every value of the CRS regression suite, raw and decoded (as the transformation parity tests collect them);
//! 2. the `--INPUT--` of libinjection's own vectors, `third_party/libinjection/tests/*.txt`, raw and decoded;
//! 3. when `FOULWAF_LIBINJECTION_DATA` names a libinjection checkout's `data/` directory, its attack lines, raw and
//!    decoded (25 MB, not vendored);
//! 4. seeded mutations of all of the above: insertions, deletions and replacements from an alphabet of SQL, HTML and
//!    quote characters, NUL and `0xFF`. `FOULWAF_LIBINJECTION_MUTATIONS` sets how many; the default is a sample that
//!    keeps `just check` quick, and `just libinjection-full` runs the 2,000,000 of the research.
//!
//! The oracle is built from `oracle/` (`just oracle`; the C library needs a C compiler) or taken from
//! `FOULWAF_ORACLE_BIN`. Without it the test skips locally and fails when `CI` is set.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use foulwaf_conformance::corpus::Corpus;
use foulwaf_conformance::request;
use foulwaf_engine::libinjection::{detect_sqli, detect_xss};
use foulwaf_engine::transform::Transformation;
use foulwaf_oracle_client::{Injection, in_ci, shared};

const WORKSPACE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const SEED: u64 = 0x9E37_79B9_7F4A_7C15;
const MUTATIONS_ENV: &str = "FOULWAF_LIBINJECTION_MUTATIONS";
const DATA_ENV: &str = "FOULWAF_LIBINJECTION_DATA";
/// Mutations when the environment does not say: about 3 s of the oracle's time.
const DEFAULT_MUTATIONS: usize = 100_000;
/// Inputs per oracle request: bounds a request line to a few hundred kilobytes.
const BATCH: usize = 1_000;
/// What the mutations insert and replace with.
const ALPHABET: &[u8] =
    b"'\"`;()-#/*=<>&|!%_ \t\n\r0123456789abcdefORANDSELECTUNIONscript:onerror\\\x00\xff";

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

/// One to four edits of `input`.
fn mutate(rng: &mut Rng, input: &[u8]) -> Vec<u8> {
    let mut out = input.to_vec();
    for _ in 0..=rng.below(4) {
        let byte = ALPHABET
            .get(rng.below(ALPHABET.len()))
            .copied()
            .unwrap_or_default();
        let at = rng.below(out.len().saturating_add(1));
        match rng.below(3) {
            0 => out.insert(at, byte),
            1 if at < out.len() => {
                out.remove(at);
            }
            _ => {
                if let Some(slot) = out.get_mut(at) {
                    *slot = byte;
                }
            }
        }
    }
    out
}

/// The value, and what `urlDecode` makes of it: the CRS chains decode before it asks libinjection.
fn with_decoded(value: &[u8], into: &mut BTreeSet<Vec<u8>>) {
    into.insert(value.to_vec());
    into.insert(Transformation::UrlDecode.apply(value).value.into_owned());
}

/// The values of the regression suite. `None` when there is no suite.
fn regression_values(into: &mut BTreeSet<Vec<u8>>) -> bool {
    let root = Path::new(WORKSPACE).join("third_party/coreruleset/tests/regression/tests");
    if !root.is_dir() {
        assert!(
            !in_ci(),
            "no regression suite at {}: git submodule update --init",
            root.display()
        );
        eprintln!(
            "skipped the regression corpus: no suite at {}",
            root.display()
        );
        return false;
    }
    let corpus = Corpus::load(&root).expect("the suite loads");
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
            for candidate in candidates.into_iter().filter(|value| !value.is_empty()) {
                with_decoded(candidate, into);
            }
        }
    }
    true
}

/// The `--INPUT--` of every vector of `third_party/libinjection/tests/`, as `reader.c`'s test driver reads it: the
/// lines up to `--EXPECTED--`, joined with `\n`.
fn vector_inputs(into: &mut BTreeSet<Vec<u8>>) -> usize {
    let dir = Path::new(WORKSPACE).join("third_party/libinjection/tests");
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("the vendored vectors exist")
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.extension().is_some_and(|extension| extension == "txt"))
        .collect();
    files.sort();
    for file in &files {
        let text = fs::read(file).expect("a vector file reads");
        let mut lines = text.split(|&byte| byte == b'\n');
        if !lines
            .by_ref()
            .any(|line| line.trim_ascii_end() == b"--INPUT--")
        {
            continue;
        }
        let input: Vec<&[u8]> = lines
            .take_while(|line| line.trim_ascii_end() != b"--EXPECTED--")
            .collect();
        let input = input.join(&b'\n');
        if !input.is_empty() {
            with_decoded(&input, into);
        }
    }
    files.len()
}

/// The attack lines of a libinjection checkout's `data/`, when `FOULWAF_LIBINJECTION_DATA` names it.
fn data_lines(into: &mut BTreeSet<Vec<u8>>) -> usize {
    let Some(dir) = env::var_os(DATA_ENV).filter(|dir| !dir.is_empty()) else {
        return 0;
    };
    let before = into.len();
    for entry in fs::read_dir(&dir).expect("FOULWAF_LIBINJECTION_DATA is a directory") {
        let path = entry.expect("a directory entry reads").path();
        if path.extension().is_none_or(|extension| extension != "txt") {
            continue;
        }
        let text = fs::read(&path).expect("a data file reads");
        for line in text.split(|&byte| byte == b'\n') {
            if !line.is_empty() {
                with_decoded(line, into);
            }
        }
    }
    into.len().saturating_sub(before)
}

fn mutations() -> usize {
    match env::var(MUTATIONS_ENV) {
        Ok(count) => count
            .parse()
            .expect("FOULWAF_LIBINJECTION_MUTATIONS is a number"),
        Err(_) => DEFAULT_MUTATIONS,
    }
}

/// What the seam says of `input`, in the shape the oracle answers.
fn ours(input: &[u8]) -> Injection {
    let fingerprint = detect_sqli(input);
    Injection {
        sqli: fingerprint.is_some(),
        fingerprint: fingerprint.map_or_default(|fingerprint| fingerprint.as_bytes().to_vec()),
        xss: detect_xss(input),
    }
}

/// How many of the differences to print.
const SHOWN: usize = 8;

/// Where `corazawaf/libinjection-go` v0.3.7 departs from C libinjection v4.0.3, which we follow (D11): in the XSS
/// verdict of an input with an attribute name that is `xmlns`, `xlink` or an event handler (`on` and a name), never
/// in the `SQLi` verdict. `isBlackAttr` (`xss_helpers.go:95-127`) removes the NULs of the name, then takes it as black
/// only when all of it is `xmlns`, `xlink` or `on` and an event; C (`libinjection_xss.c:1028-1054`) keeps the NULs
/// (each one uses up one of the bytes compared) and takes a name that starts with one of them
/// (`cstrcasecmp_with_null` compares as many bytes as the shorter string has). So `xmlns:xi` and `onerrora` are black in
/// C and not in Go, and `onerr\0or` is black in Go and not in C.
fn is_known_coraza_divergence(input: &[u8], ours: &Injection, coraza: &Injection) -> bool {
    if ours.sqli != coraza.sqli || ours.fingerprint != coraza.fingerprint || ours.xss == coraza.xss
    {
        return false;
    }
    let lower = input.to_ascii_lowercase();
    let has = |needle: &[u8]| lower.windows(needle.len()).any(|window| window == needle);
    // Directional: C takes a prefix as black, so only C (ours) can say XSS on `xmlns:xi`-like names; Go compares
    // with the NULs removed, so only Go (Coraza) can say XSS on a name a NUL cuts.
    if ours.xss {
        has(b"xmlns")
            || has(b"xlink")
            || lower.windows(3).any(|window| {
                window[0] == b'o' && window[1] == b'n' && window[2].is_ascii_alphabetic()
            })
    } else {
        has(b"\0")
    }
}

/// An input and the answers that differ on it, escaped for a message.
fn show(input: &[u8], ours: &Injection, theirs: &Injection) -> String {
    let input: String = input.escape_ascii().to_string().chars().take(160).collect();
    format!("`{input}`: ours {ours:?}, theirs {theirs:?}")
}

#[test]
fn libinjection_matches_c_and_coraza() {
    let Some(mut oracle) = shared() else { return };

    let mut base = BTreeSet::new();
    let regression = regression_values(&mut base);
    let regression_count = base.len();
    let vectors = vector_inputs(&mut base);
    let vector_count = base.len().saturating_sub(regression_count);
    let data = data_lines(&mut base);
    let base: Vec<Vec<u8>> = base.into_iter().collect();

    let mut rng = Rng(SEED);
    let mutated = mutations();
    let mut inputs = base.clone();
    if !base.is_empty() {
        for _ in 0..mutated {
            let seed = base
                .get(rng.below(base.len()))
                .map_or(&[][..], Vec::as_slice);
            inputs.push(mutate(&mut rng, seed));
        }
    }

    let started = Instant::now();
    let (mut sqli_positive, mut xss_positive) = (0_usize, 0_usize);
    let (mut from_c, mut from_coraza, mut known) = (Vec::new(), Vec::new(), 0_usize);
    for batch in inputs.chunks(BATCH) {
        let answers = oracle.injection(batch).expect("the oracle answers");
        assert_eq!(answers.c.len(), batch.len());
        assert_eq!(answers.coraza.len(), batch.len());
        for ((input, c), coraza) in batch.iter().zip(&answers.c).zip(&answers.coraza) {
            let ours = ours(input);
            sqli_positive = sqli_positive.saturating_add(usize::from(c.sqli));
            xss_positive = xss_positive.saturating_add(usize::from(c.xss));
            if &ours != c {
                from_c.push(show(input, &ours, c));
            }
            if &ours != coraza {
                if is_known_coraza_divergence(input, &ours, coraza) {
                    known = known.saturating_add(1);
                } else {
                    from_coraza.push(show(input, &ours, coraza));
                }
            }
        }
    }
    drop(oracle);

    eprintln!(
        "libinjection: {} inputs ({regression_count} regression values{}, {vector_count} from {vectors} vectors, {data} from data/, {mutated} mutations), \
         {sqli_positive} SQLi and {xss_positive} XSS positives in C, {} differences from C, {known} known and {} other from Coraza, in {:.1?}",
        inputs.len(),
        if regression { "" } else { " (skipped)" },
        from_c.len(),
        from_coraza.len(),
        started.elapsed(),
    );

    for line in from_c.iter().take(SHOWN) {
        eprintln!("C differs on {line}");
    }
    for line in from_coraza.iter().take(SHOWN) {
        eprintln!("Coraza differs on {line}");
    }
    assert!(from_c.is_empty(), "{} inputs differ from C", from_c.len());
    assert!(
        from_coraza.is_empty(),
        "{} inputs differ from Coraza beyond the known divergence",
        from_coraza.len()
    );
}
