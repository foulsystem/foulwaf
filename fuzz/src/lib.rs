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

targets!(seclang, transforms, urlencoded, pmfile);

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

/// The rules the `urlencoded` target runs: they read what the body processor fills, so that every value it makes is
/// looked at once.
const BODY_RULES: &[u8] = b"SecRuleEngine On\nSecRequestBodyAccess On\nSecRequestBodyLimit 4096\n\
SecRequestBodyLimitAction ProcessPartial\n\
SecRule ARGS|ARGS_NAMES|REQUEST_BODY|REQBODY_ERROR_MSG \"@rx .\" \"id:1,phase:2,pass,log,t:urlDecodeUni\"\n";

static BODY_PROGRAM: OnceLock<Option<Program>> = OnceLock::new();

/// Arbitrary bytes as a `urlencoded` request body: the first byte picks how it arrives (one chunk or two, truncated by
/// the proxy or not), the rest is the body. It parses or is refused, and never panics (D10).
///
/// The seeds (`seeds/urlencoded/`) hold CRS test bodies and `%` pathologies.
pub fn urlencoded(data: &[u8]) {
    let Some((&pick, body)) = data.split_first() else {
        return;
    };
    let Some(program) = BODY_PROGRAM
        .get_or_init(|| {
            let source = Source {
                name: "body.conf",
                text: BODY_RULES,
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
    transaction.request_header(b"Content-Type", b"application/x-www-form-urlencoded");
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
