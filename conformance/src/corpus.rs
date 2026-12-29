// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Finding and loading the test files of the regression suite.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::schema::{self, Test, TestFile};

/// Why the corpus could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum LoadError {
    /// A directory or file could not be read.
    #[error("cannot read {}", path.display())]
    Io {
        /// What was being read.
        path: PathBuf,
        /// The cause.
        source: io::Error,
    },
    /// A test file does not match the schema.
    #[error("{} does not match the schema", path.display())]
    Parse {
        /// The test file.
        path: PathBuf,
        /// The cause, with the line and the unknown key if there is one.
        source: Box<serde_saphyr::Error>,
    },
}

/// A test file with its place in the suite.
#[derive(Debug)]
pub struct CorpusFile {
    /// The path below the suite's root, `/`-separated, e.g. `REQUEST-920-PROTOCOL-ENFORCEMENT/920100.yaml`. It names
    /// the file in the report, the baseline and the skip list.
    pub path: String,
    /// The parsed content.
    pub content: TestFile,
}

/// The identity of a test: `<rule id>-<test id>`, as go-ftw prints it (`ftw-tests-schema v3.0.1:types/types.go:218`).
/// It is a string in JSON, e.g. `920100-1`.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub struct TestId {
    /// The `rule_id` of the file.
    pub rule_id: u32,
    /// The `test_id` of the test.
    pub test_id: u32,
}

impl fmt::Display for TestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.rule_id, self.test_id)
    }
}

/// A string that is not `<rule id>-<test id>`.
#[derive(Debug, thiserror::Error)]
#[error("test id {0:?} is not <rule id>-<test id>")]
pub struct TestIdParseError(String);

impl From<TestId> for String {
    fn from(id: TestId) -> Self {
        id.to_string()
    }
}

impl TryFrom<String> for TestId {
    type Error = TestIdParseError;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl FromStr for TestId {
    type Err = TestIdParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || TestIdParseError(s.to_owned());
        let (rule, test) = s.split_once('-').ok_or_else(bad)?;
        Ok(Self {
            rule_id: rule.parse().map_err(|_| bad())?,
            test_id: test.parse().map_err(|_| bad())?,
        })
    }
}

/// One test with the file it comes from.
#[derive(Clone, Copy, Debug)]
pub struct TestRef<'corpus> {
    /// The file.
    pub file: &'corpus CorpusFile,
    /// The test.
    pub test: &'corpus Test,
}

impl TestRef<'_> {
    /// The test's identity.
    #[must_use]
    pub fn id(&self) -> TestId {
        TestId {
            rule_id: self.file.content.rule_id,
            test_id: self.test.test_id,
        }
    }
}

/// Every test file of the suite, in path order.
#[derive(Debug)]
pub struct Corpus {
    files: Vec<CorpusFile>,
    empty: Vec<String>,
}

impl Corpus {
    /// Loads every `*.yaml` and `*.yml` file below `root`, strictly. Other files (`README`, `*.py`, skeletons) are
    /// not tests.
    ///
    /// # Errors
    ///
    /// Returns the first file or directory that cannot be read, or the first file that does not match the schema.
    pub fn load(root: &Path) -> Result<Self, LoadError> {
        let mut paths = Vec::new();
        collect(root, &mut paths)?;
        paths.sort();
        let mut files = Vec::new();
        let mut empty = Vec::new();
        for path in paths {
            match load_file(root, &path)? {
                Loaded::File(file) => files.push(file),
                Loaded::Empty(path) => empty.push(path),
            }
        }
        Ok(Self { files, empty })
    }

    /// The files that hold no tests, only comments (`920539.yaml`), by path.
    #[must_use]
    pub fn empty_files(&self) -> &[String] {
        &self.empty
    }

    /// The files, in path order.
    #[must_use]
    pub fn files(&self) -> &[CorpusFile] {
        &self.files
    }

    /// Every test, in file order then test order.
    pub fn tests(&self) -> impl Iterator<Item = TestRef<'_>> {
        self.files.iter().flat_map(|file| {
            file.content
                .tests
                .iter()
                .map(move |test| TestRef { file, test })
        })
    }
}

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> LoadError {
    let path = path.to_owned();
    move |source| LoadError::Io { path, source }
}

fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), LoadError> {
    for entry in fs::read_dir(dir).map_err(io_error(dir))? {
        let path = entry.map_err(io_error(dir))?.path();
        if path.is_dir() {
            collect(&path, out)?;
        } else if path
            .extension()
            .is_some_and(|ext| ext == "yaml" || ext == "yml")
        {
            out.push(path);
        }
    }
    Ok(())
}

enum Loaded {
    File(CorpusFile),
    Empty(String),
}

fn load_file(root: &Path, path: &Path) -> Result<Loaded, LoadError> {
    let text = fs::read_to_string(path).map_err(io_error(path))?;
    let parsed = schema::parse(&text).map_err(|source| LoadError::Parse {
        path: path.to_owned(),
        source: Box::new(source),
    })?;
    let relative = path.strip_prefix(root).unwrap_or(path);
    let path = relative
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    Ok(match parsed {
        Some(content) => Loaded::File(CorpusFile { path, content }),
        None => Loaded::Empty(path),
    })
}
