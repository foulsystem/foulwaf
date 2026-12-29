// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! CRS's per-engine expectations: `tests/regression/coraza-overrides.yaml` (D52).
//!
//! The file lists the tests whose expected output differs on Coraza, with the reason for each. D34 defines
//! "compatible" as parity with Coraza, so where the file replaces a test's `output`, the replacement is the
//! expectation: [`Overrides::output`] hands it to the runner in place of the stage's own.
//!
//! The structs mirror `ftw-tests-schema v3.0.1:types/overrides/types.go` (`FTWOverrides` :13, `FTWOverridesMeta` :34,
//! `TestOverride` :55) and are strict like [`crate::schema`]. The application mirrors
//! `go-ftw v2.8.0:test/types.go:39-69`: an override replaces the whole `output` of each stage it names (`stage_ids`
//! counts from 0; absent means every stage), and the last override that matches wins. `go-ftw v2.8.0` applies nothing
//! when `test_ids` is empty, although the schema's description says "all tests"; here `test_ids` is required.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::corpus::TestId;
use crate::schema::Output;

/// Why the override file could not be read.
#[derive(Debug, thiserror::Error)]
pub enum OverridesError {
    /// The file cannot be read.
    #[error("cannot read {}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: io::Error,
    },
    /// The file does not match the schema.
    #[error("{} is not an override file", path.display())]
    Parse {
        /// The file.
        path: PathBuf,
        /// The cause, with the line and the unknown key if there is one.
        source: Box<serde_saphyr::Error>,
    },
}

/// The override file: `version`, `meta` and the overrides.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverrideFile {
    /// The schema version of the file. Informational.
    pub version: String,
    /// What engine and platform the file is for.
    pub meta: Meta,
    /// The overrides, in file order.
    pub test_overrides: Vec<TestOverride>,
}

/// The `meta` block of the override file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    /// The engine the expectations are for, e.g. `coraza`.
    pub engine: String,
    /// The platform in front of it, e.g. `caddy`.
    pub platform: String,
    /// Free-form notes. The schema says a string map; the Coraza file holds a list of single-key maps, so the
    /// shape is not checked.
    pub annotations: Option<IgnoredAny>,
}

/// An override of the output of some stages of some tests of one rule.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestOverride {
    /// The `rule_id` of the test files it applies to.
    pub rule_id: u32,
    /// The tests of that rule it applies to.
    pub test_ids: Vec<u32>,
    /// The stages it applies to, from 0. Absent: every stage.
    #[serde(default)]
    pub stage_ids: Vec<u32>,
    /// Why Coraza differs.
    pub reason: String,
    /// go-ftw retries the stage once, to work around a log race. Meaningless in-process.
    pub retry_once: Option<bool>,
    /// What replaces the stage's `output`.
    pub output: Output,
}

/// The overrides of one engine, ready to apply.
#[derive(Debug, Default)]
pub struct Overrides(Vec<TestOverride>);

impl Overrides {
    /// Reads the override file at `path`.
    ///
    /// # Errors
    ///
    /// Returns an [`OverridesError`] if the file cannot be read or does not match the schema, unknown keys included.
    pub fn load(path: &Path) -> Result<Self, OverridesError> {
        let text = fs::read_to_string(path).map_err(|source| OverridesError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&text, path)
    }

    /// Parses the text of an override file; `origin` names it in errors.
    ///
    /// # Errors
    ///
    /// Returns an [`OverridesError`] if the text does not match the schema, unknown keys included.
    pub fn parse(text: &str, origin: &Path) -> Result<Self, OverridesError> {
        let file: OverrideFile =
            serde_saphyr::from_str(text).map_err(|source| OverridesError::Parse {
                path: origin.to_owned(),
                source: Box::new(source),
            })?;
        Ok(Self(file.test_overrides))
    }

    /// The output the stage at `stage` (from 0) of test `id` is judged by, if an override replaces its own.
    #[must_use]
    pub fn output(&self, id: TestId, stage: usize) -> Option<&Output> {
        let stage = u32::try_from(stage).ok();
        self.0
            .iter()
            .rfind(|o| {
                o.rule_id == id.rule_id
                    && o.test_ids.contains(&id.test_id)
                    && (o.stage_ids.is_empty() || stage.is_some_and(|s| o.stage_ids.contains(&s)))
            })
            .map(|o| &o.output)
    }

    /// Every test an override names, to check that each exists.
    pub fn targets(&self) -> impl Iterator<Item = TestId> {
        self.0.iter().flat_map(|o| {
            o.test_ids.iter().map(|&test_id| TestId {
                rule_id: o.rule_id,
                test_id,
            })
        })
    }
}
