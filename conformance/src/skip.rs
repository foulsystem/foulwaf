//! The skip list: tests the in-process runner cannot express, each with its reason (D34).
//!
//! The list is `conformance/skip.yaml`, checked in. A skipped test is neither a pass nor a failure.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::Deserialize;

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
    /// The same test twice.
    #[error("skip list: {0} is listed twice")]
    Duplicate(TestId),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    skip: Vec<Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    test: TestId,
    reason: String,
}

/// The tests to skip, with their reasons.
#[derive(Debug, Default)]
pub struct SkipList(BTreeMap<TestId, String>);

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
        let mut entries = BTreeMap::new();
        for entry in file.skip {
            let id = entry.test;
            if entry.reason.trim().is_empty() {
                return Err(SkipError::NoReason(id));
            }
            if entries.insert(id, entry.reason).is_some() {
                return Err(SkipError::Duplicate(id));
            }
        }
        Ok(Self(entries))
    }

    /// The reason a test is skipped, if it is.
    #[must_use]
    pub fn reason(&self, id: TestId) -> Option<&str> {
        self.0.get(&id).map(String::as_str)
    }

    /// The entries in test order.
    pub fn iter(&self) -> impl Iterator<Item = (TestId, &str)> {
        self.0.iter().map(|(id, reason)| (*id, reason.as_str()))
    }

    /// The number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the list is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
