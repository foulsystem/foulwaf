// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The skip list: tests the in-process runner cannot express, each with its reason (D34), and the tests it judges on
//! CRS's expectation instead of Coraza's override (D116).
//!
//! The list is `conformance/skip.yaml`, checked in. A skipped test is neither a pass nor a failure.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::check::Expectation;
use crate::corpus::TestId;

/// Why the skip list is unusable.
#[derive(Debug, thiserror::Error)]
pub enum SkipError {
    /// The file cannot be read.
    #[error("cannot read {}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: io::Error,
    },
    /// The file is not a skip list, or an entry's `test` is not `<rule id>-<test id>`.
    #[error("{} is not a skip list", path.display())]
    Parse {
        /// The file.
        path: PathBuf,
        /// The cause, with the line.
        source: Box<serde_saphyr::Error>,
    },
    /// An entry without a reason: D34 asks for one on every entry.
    #[error("skip list: {0} has no reason")]
    NoReason(TestId),
    /// The same test twice, in one list or in both.
    #[error("skip list: {0} is listed twice")]
    Duplicate(TestId),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    skip: Vec<Entry>,
    #[serde(default)]
    crs_expectations: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    test: TestId,
    reason: String,
}

/// The tests to skip and the tests judged on CRS's expectation, with their reasons; no test is in both.
#[derive(Debug, Default)]
pub struct SkipList {
    skip: BTreeMap<TestId, String>,
    crs_expectations: BTreeMap<TestId, String>,
}

impl SkipList {
    /// Reads the skip list at `path`.
    ///
    /// # Errors
    ///
    /// Returns a [`SkipError`] if the file cannot be read or parsed, or if an entry has no reason or is a duplicate.
    pub fn load(path: &Path) -> Result<Self, SkipError> {
        let text = fs::read_to_string(path).map_err(|source| SkipError::Io {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&text, path)
    }

    /// Parses the text of a skip list; `origin` names it in errors.
    ///
    /// # Errors
    ///
    /// Returns a [`SkipError`] if it is not a skip list, or if an entry has no reason or is a duplicate.
    pub fn parse(text: &str, origin: &Path) -> Result<Self, SkipError> {
        let file: File = serde_saphyr::from_str(text).map_err(|source| SkipError::Parse {
            path: origin.to_owned(),
            source: Box::new(source),
        })?;
        let mut list = Self::default();
        for entry in file.skip {
            list.admit(&entry)?;
            list.skip.insert(entry.test, entry.reason);
        }
        for entry in file.crs_expectations {
            list.admit(&entry)?;
            list.crs_expectations.insert(entry.test, entry.reason);
        }
        Ok(list)
    }

    /// Refuses an entry without a reason, or whose test is already listed.
    fn admit(&self, entry: &Entry) -> Result<(), SkipError> {
        let id = entry.test;
        if entry.reason.trim().is_empty() {
            return Err(SkipError::NoReason(id));
        }
        if self.skip.contains_key(&id) || self.crs_expectations.contains_key(&id) {
            return Err(SkipError::Duplicate(id));
        }
        Ok(())
    }

    /// The reason a test is skipped, if it is.
    #[must_use]
    pub fn reason(&self, id: TestId) -> Option<&str> {
        self.skip.get(&id).map(String::as_str)
    }

    /// The skipped tests in test order.
    pub fn iter(&self) -> impl Iterator<Item = (TestId, &str)> {
        self.skip.iter().map(|(id, reason)| (*id, reason.as_str()))
    }

    /// The number of skipped tests.
    #[must_use]
    pub fn len(&self) -> usize {
        self.skip.len()
    }

    /// Whether no test is skipped.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.skip.is_empty()
    }

    /// The tests judged on CRS's expectation (`crs_expectations:`), in test order (D116).
    pub fn crs_expectations(&self) -> impl Iterator<Item = (TestId, &str)> {
        self.crs_expectations
            .iter()
            .map(|(id, reason)| (*id, reason.as_str()))
    }

    /// Whose expectations a test is judged on: CRS's if `crs_expectations:` lists it, else Coraza's (D52, D116).
    #[must_use]
    pub fn expectation(&self, id: TestId) -> Expectation {
        if self.crs_expectations.contains_key(&id) {
            Expectation::Crs
        } else {
            Expectation::Coraza
        }
    }
}
