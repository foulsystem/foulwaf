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

use foulwaf_engine::transform::Transformation;
use foulwaf_engine::{Program, Resolver, Source};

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

targets!(seclang, transforms);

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

/// Arbitrary bytes through one of the ten core transformations: the first byte picks it (modulo their number), the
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
