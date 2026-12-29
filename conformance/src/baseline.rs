// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The pass baseline: no test that passes may stop passing (D34, D52).
//!
//! `conformance/baseline.json` holds the passes in total, per test file, and the sorted ids of the tests that pass. A
//! run that lacks any of them fails: a total or a file count below the baseline's, or a test of the baseline that no
//! longer passes (a swap inside a file keeps the counts and fails here). A run above it asks for the file to be
//! raised, in the same change as the code that raised it. Lowering is by hand (D52).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::corpus::TestId;

/// Why the baseline could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum BaselineError {
    /// The file cannot be read or written.
    #[error("cannot access {}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: io::Error,
    },
    /// The file is not a baseline.
    #[error("{} is not a baseline", path.display())]
    Parse {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: serde_json::Error,
    },
}

/// The passes of a run: in total, per test file (the path below the suite's root), and by test.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    /// The passes in total.
    pub passed: u32,
    /// The passes per test file; every selected file, the ones at zero too.
    pub files: BTreeMap<String, u32>,
    /// The tests that pass, sorted.
    pub passing: BTreeSet<TestId>,
}

/// Something that fell below the baseline.
#[derive(Debug, PartialEq, Eq)]
pub enum Regression {
    /// The passes in total.
    Total {
        /// The baseline's count.
        baseline: u32,
        /// The run's count.
        actual: u32,
    },
    /// The passes of a test file.
    File {
        /// The file, below the suite's root.
        file: String,
        /// The baseline's count.
        baseline: u32,
        /// The run's count.
        actual: u32,
    },
    /// A test that passes in the baseline and does not in the run.
    Test(TestId),
}

impl std::fmt::Display for Regression {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Total { baseline, actual } => write!(f, "total: {baseline} -> {actual}"),
            Self::File {
                file,
                baseline,
                actual,
            } => write!(f, "{file}: {baseline} -> {actual}"),
            Self::Test(id) => write!(f, "{id} no longer passes"),
        }
    }
}

impl Baseline {
    /// Reads the baseline at `path`.
    ///
    /// # Errors
    ///
    /// Returns a [`BaselineError`] if the file cannot be read or is not a baseline.
    pub fn load(path: &Path) -> Result<Self, BaselineError> {
        let text = fs::read_to_string(path).map_err(|source| BaselineError::Io {
            path: path.to_owned(),
            source,
        })?;
        serde_json::from_str(&text).map_err(|source| BaselineError::Parse {
            path: path.to_owned(),
            source,
        })
    }

    /// Writes the baseline to `path`, as `load` reads it.
    ///
    /// # Errors
    ///
    /// Returns a [`BaselineError`] if the file cannot be written.
    pub fn save(&self, path: &Path) -> Result<(), BaselineError> {
        let mut text =
            serde_json::to_string_pretty(self).map_err(|source| BaselineError::Parse {
                path: path.to_owned(),
                source,
            })?;
        text.push('\n');
        fs::write(path, text).map_err(|source| BaselineError::Io {
            path: path.to_owned(),
            source,
        })
    }

    /// What `self` lacks of the baseline: the total first, then the files, then the tests. A file the baseline has
    /// and `self` lacks counts as zero.
    #[must_use]
    pub fn regressions_against(&self, baseline: &Self) -> Vec<Regression> {
        let mut out = Vec::new();
        if self.passed < baseline.passed {
            out.push(Regression::Total {
                baseline: baseline.passed,
                actual: self.passed,
            });
        }
        for (file, &expected) in &baseline.files {
            let actual = self.files.get(file).copied().unwrap_or(0);
            if actual < expected {
                out.push(Regression::File {
                    file: file.clone(),
                    baseline: expected,
                    actual,
                });
            }
        }
        out.extend(
            baseline
                .passing
                .difference(&self.passing)
                .copied()
                .map(Regression::Test),
        );
        out
    }
}
