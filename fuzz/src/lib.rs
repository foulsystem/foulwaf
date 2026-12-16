//! Fuzz entry points: one function per parser of outside data, each fed arbitrary bytes and required never to panic
//! (D22).
//!
//! `cargo-fuzz` (nightly) reaches them through the shims in `fuzz_targets/`; `cargo test --lib` (stable,
//! `just fuzz-smoke`) replays the seeds plus mutated variants, one test per target of [`TARGETS`]. A target adds a
//! function here, a shim in `fuzz_targets/`, a `[[bin]]` in `Cargo.toml`, an entry in `targets!` and seeds in
//! `seeds/<target>/`. A target may read more seeds from the repository (`smoke::seeds`): `seclang` replays every
//! CRS configuration file. To start libFuzzer from them too, name their directories:
//! `cargo fuzz run seclang seeds/seclang ../third_party/coreruleset/rules`.

#![forbid(unsafe_code)]

#[cfg(test)]
mod smoke;

use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

use foulwaf_engine::libinjection;
use foulwaf_engine::transform::Transformation;
use foulwaf_engine::{Connection, Program, Resolver, Source};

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
    pmfile,
    detect_sqli,
    detect_xss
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

/// The one rule of the `pmfile` target: the file it names is the fuzz input.
const PM_RULE: &[u8] = b"SecRule ARGS \"@pmFromFile phrases.data\" \"id:1,phase:2,pass\"\n";

/// Serves the fuzz input as the one file the rule names.
struct PhraseFile<'a>(&'a [u8]);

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

static URLENCODED_PROGRAM: OnceLock<Option<Program>> = OnceLock::new();
static JSON_PROGRAM: OnceLock<Option<Program>> = OnceLock::new();
static XML_PROGRAM: OnceLock<Option<Program>> = OnceLock::new();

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

/// Runs one POST through the program of `extra` rules after [`BODY_RULES`]: the first byte of `data` picks how the
/// body arrives, the rest is the body.
fn request_body(
    program: &OnceLock<Option<Program>>,
    extra: &str,
    content_type: &[u8],
    data: &[u8],
) {
    let Some((&pick, body)) = data.split_first() else {
        return;
    };
    let Some(program) = program
        .get_or_init(|| {
            let text = format!("{BODY_RULES}{extra}");
            let source = Source {
                name: "body.conf",
                text: text.as_bytes(),
            };
            Program::compile(&[source], &Canned).ok()
        })
        .as_ref()
    else {
        return;
    };
    let mut transaction = program.transaction(Connection {
        client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        client_port: 40_000,
        server_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        server_port: 80,
    });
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
        transaction.request_body_truncated();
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

/// A body target whose rules do not compile would skip every input without a sound (`request_body`).
#[cfg(test)]
#[test]
fn the_body_targets_rules_compile() {
    for extra in ["", JSON_RULES, XML_RULES] {
        let text = format!("{BODY_RULES}{extra}");
        let source = Source {
            name: "body.conf",
            text: text.as_bytes(),
        };
        assert!(Program::compile(&[source], &Canned).is_ok(), "{extra}");
    }
}
