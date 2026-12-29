// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Which tests the in-process runner runs (D4, D21).
//!
//! The engine runs the request side only, so the tests of the response-phase rule files (phases 3–4) are left out,
//! by the `rule_id` of their file. Each exclusion has its reason, and the report prints it.

use std::ops::RangeInclusive;

use crate::corpus::{Corpus, TestRef};

/// A range of `rule_id`s the runner does not run, and why.
#[derive(Debug)]
pub struct Exclusion {
    /// The rule ids of the files, both ends included.
    pub rule_ids: RangeInclusive<u32>,
    /// Why they are left out.
    pub reason: &'static str,
}

/// The exclusions: the files `RESPONSE-950-*` to `RESPONSE-956-*`, `RESPONSE-959-*` and `RESPONSE-980-*` of CRS v4.32.0.
pub const EXCLUSIONS: &[Exclusion] = &[
    Exclusion {
        rule_ids: 950_000..=956_999,
        reason: "RESPONSE-950..956 data-leakage rules inspect the response, phases 3-4; the engine runs the request side only (D4)",
    },
    Exclusion {
        rule_ids: 959_000..=959_999,
        reason: "RESPONSE-959 blocking evaluation is the outbound anomaly score of phase 4; the engine runs the request side only (D4)",
    },
    Exclusion {
        rule_ids: 980_000..=980_999,
        reason: "RESPONSE-980 correlation reports the scores of both directions at the end of phase 4-5; the engine runs the request side only (D4)",
    },
];

/// How many tests an exclusion left out.
#[derive(Debug)]
pub struct Excluded {
    /// The exclusion.
    pub exclusion: &'static Exclusion,
    /// The tests of the files it covers.
    pub tests: usize,
}

/// The tests to run and the ones left out.
#[derive(Debug)]
pub struct Selection<'corpus> {
    /// The request-side tests, in corpus order.
    pub selected: Vec<TestRef<'corpus>>,
    /// What was left out, per exclusion.
    pub excluded: Vec<Excluded>,
}

/// The index in [`EXCLUSIONS`] of the exclusion that covers a file, if any.
fn exclusion_of(rule_id: u32) -> Option<usize> {
    EXCLUSIONS
        .iter()
        .position(|e| e.rule_ids.contains(&rule_id))
}

/// Splits the corpus into the request-side tests to run and the exclusions.
#[must_use]
pub fn select(corpus: &Corpus) -> Selection<'_> {
    let mut selected = Vec::new();
    let mut excluded: Vec<Excluded> = EXCLUSIONS
        .iter()
        .map(|exclusion| Excluded {
            exclusion,
            tests: 0,
        })
        .collect();
    for test in corpus.tests() {
        match exclusion_of(test.file.content.rule_id) {
            None => selected.push(test),
            // `excluded` is built from `EXCLUSIONS`, entry by entry.
            Some(index) => {
                if let Some(entry) = excluded.get_mut(index) {
                    entry.tests += 1;
                }
            }
        }
    }
    Selection { selected, excluded }
}
