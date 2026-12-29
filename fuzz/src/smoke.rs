// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Each target on its seeds, their truncations and single-bit flips, on stable: what `just check` runs.

use std::fs;
use std::path::{Path, PathBuf};

use crate::{Entry, TARGETS};

/// The files of `dir`, recursively, whose name contains `part`.
fn files_named(dir: &Path, part: &str, found: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display())) {
        let path = entry.expect("a readable directory").path();
        if path.is_dir() {
            files_named(&path, part, found);
        } else if path
            .file_name()
            .is_some_and(|name| name.to_string_lossy().contains(part))
        {
            found.push(path);
        }
    }
}

/// The seeds of `target` that libFuzzer reads: the files of `seeds/<target>/`, and for `seclang` every configuration
/// file of the CRS at the pin, its plugins and `coraza.conf-recommended`; for the GeoIP targets, the databases that
/// `crates/geoip` is tested against instead.
fn seeds(target: &str) -> Vec<Vec<u8>> {
    let fuzz = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files: Vec<PathBuf> = Vec::new();
    if target.starts_with("geoip_") {
        files_named(
            &fuzz.join("../crates/geoip/tests/fixtures"),
            ".mmdb",
            &mut files,
        );
        return read(&files);
    }
    let own = fuzz.join("seeds").join(target);
    for entry in fs::read_dir(&own).unwrap_or_else(|err| panic!("{}: {err}", own.display())) {
        files.push(entry.expect("a readable seed directory").path());
    }
    if target == "seclang" {
        let third_party = fuzz.join("../third_party");
        let crs = third_party.join("coreruleset");
        for dir in ["rules", "plugins", "tests/regression/plugins"] {
            // `.conf` and `.conf.example`.
            files_named(&crs.join(dir), ".conf", &mut files);
        }
        files.push(crs.join("crs-setup.conf.example"));
        files.push(third_party.join("coraza.conf-recommended"));
    }
    read(&files)
}

fn read(files: &[PathBuf]) -> Vec<Vec<u8>> {
    files
        .iter()
        .map(|path| fs::read(path).unwrap_or_else(|err| panic!("{}: {err}", path.display())))
        .collect()
}

/// How many truncations and bit flips a seed longer than `EVERY` bytes gets: enough to land in each part of a
/// CRS file without making `just check` replay a million variants of a megabyte.
const SAMPLES: usize = 48;

/// Seeds up to this long get every truncation and a flip of every bit of their first bytes.
const EVERY: usize = 512;

/// Truncations and single-bit flips of `seed`: all of them for a short seed, `SAMPLES` evenly spread for a long one.
fn variants(seed: &[u8]) -> Vec<Vec<u8>> {
    let (prefixes, flips): (Vec<usize>, Vec<usize>) = if seed.len() <= EVERY {
        ((0..seed.len()).collect(), (0..seed.len()).collect())
    } else {
        let spread: Vec<usize> = (0..SAMPLES).map(|i| i * seed.len() / SAMPLES).collect();
        (spread.clone(), spread)
    };
    let mut variants: Vec<Vec<u8>> = prefixes
        .into_iter()
        .map(|end| seed.get(..end).unwrap_or_default().to_vec())
        .collect();
    for at in flips {
        for bit in 0..8 {
            let mut flipped = seed.to_vec();
            if let Some(byte) = flipped.get_mut(at) {
                *byte ^= 1 << bit;
            }
            variants.push(flipped);
        }
    }
    variants
}

/// Runs `entry` on every seed of `target` and every variant of each: the smoke test `survives::<target>`.
pub(crate) fn survives(target: &str, entry: Entry) {
    let seeds = seeds(target);
    assert!(!seeds.is_empty(), "{target} has no seed");
    for seed in seeds {
        entry(&seed);
        for variant in variants(&seed) {
            entry(&variant);
        }
    }
}

#[test]
fn the_seclang_seeds_are_the_crs() {
    assert!(
        seeds("seclang").len() > 30,
        "the seeds hold the CRS rule files and the plugins"
    );
}

#[test]
fn targets_match_the_shims() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz_targets");
    let mut shims: Vec<String> = fs::read_dir(&dir)
        .expect("fuzz_targets/ is readable")
        .map(|entry| {
            let path = entry.expect("a readable fuzz_targets/ entry").path();
            path.file_stem()
                .expect("a shim file name")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    shims.sort();
    let mut names: Vec<&str> = TARGETS.iter().map(|(name, _)| *name).collect();
    names.sort_unstable();
    assert_eq!(shims, names);
}
