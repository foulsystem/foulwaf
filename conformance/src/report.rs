// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Running the selected tests and reporting: JSON for machines, a summary for humans.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use foulwaf_engine::Program;
use serde::Serialize;

use crate::baseline::Baseline;
use crate::check::{Outcome, run_test};
use crate::corpus::{Corpus, TestId};
use crate::overrides::Overrides;
use crate::selection::{Selection, select};
use crate::skip::SkipList;

/// Why a run cannot start.
#[derive(Debug, thiserror::Error)]
pub enum RunError {
    /// A skip entry names a test the run does not select: a typo, or a test a CRS bump removed.
    #[error("skip list: {0} is not a selected test")]
    UnknownSkip(TestId),
    /// An override names a test the run does not select: a typo, or a test a CRS bump removed.
    #[error("overrides: {0} is not a selected test")]
    UnknownOverride(TestId),
    /// A test judged on CRS's expectation that no override names: there is no override to set aside, or a CRS bump
    /// removed the test or its override (D116). An override names only selected tests, so this covers an unselected
    /// one too.
    #[error("skip list: {0} is judged on CRS's expectation, but no override names it")]
    NotOverridden(TestId),
}

/// Pass, fail and skip counts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// Tests whose checked expectations held: `confirmed + vacuous`.
    pub passed: u32,
    /// Passes where a stage expected rules and the engine matched them ([`Outcome::Confirmed`]).
    pub confirmed: u32,
    /// Passes that only satisfy absences, which an engine that matches nothing satisfies too ([`Outcome::Vacuous`]).
    pub vacuous: u32,
    /// Tests that failed.
    pub failed: u32,
    /// Tests with nothing the runner can check yet (see [`Outcome::Pending`]).
    pub pending: u32,
    /// Tests on the skip list.
    pub skipped: u32,
}

impl Counts {
    fn pass(&mut self, vacuous: bool) {
        self.passed += 1;
        if vacuous {
            self.vacuous += 1;
        } else {
            self.confirmed += 1;
        }
    }

    fn add(&mut self, other: &Self) {
        self.passed += other.passed;
        self.confirmed += other.confirmed;
        self.vacuous += other.vacuous;
        self.failed += other.failed;
        self.pending += other.pending;
        self.skipped += other.skipped;
    }
}

/// What the suite holds.
#[derive(Debug, Serialize)]
pub struct CorpusCounts {
    /// Test files parsed.
    pub files: usize,
    /// Files that hold only comments.
    pub empty_files: usize,
    /// Tests parsed.
    pub tests: usize,
}

/// A group of tests left out, and why.
#[derive(Debug, Serialize)]
pub struct ExcludedReport {
    /// The `rule_id`s of the files, `first-last`.
    pub rule_ids: String,
    /// Why.
    pub reason: &'static str,
    /// How many tests.
    pub tests: usize,
}

/// A test of `conformance/skip.yaml`, skipped or judged on CRS's expectation.
#[derive(Debug, Serialize)]
pub struct EntryReport {
    /// `<rule id>-<test id>`.
    pub test: String,
    /// Why.
    pub reason: String,
}

impl EntryReport {
    fn all<'text>(entries: impl Iterator<Item = (TestId, &'text str)>) -> Vec<Self> {
        entries
            .map(|(id, reason)| Self {
                test: id.to_string(),
                reason: reason.to_owned(),
            })
            .collect()
    }
}

/// A failed test.
#[derive(Debug, Serialize)]
pub struct FailureReport {
    /// `<rule id>-<test id>`.
    pub test: String,
    /// Its file, below the suite's root.
    pub file: String,
    /// Why.
    pub reason: String,
}

/// The result of a run.
#[derive(Debug, Serialize)]
pub struct Report {
    /// What was parsed.
    pub corpus: CorpusCounts,
    /// Request-side tests, those to run or skip.
    pub selected: usize,
    /// What was left out of the selection.
    pub excluded: Vec<ExcludedReport>,
    /// The skip list, as applied.
    pub skipped: Vec<EntryReport>,
    /// The tests judged on CRS's expectation instead of Coraza's override (D116).
    pub crs_expectations: Vec<EntryReport>,
    /// The counts over the selection.
    pub total: Counts,
    /// Tests that expect a `status` the runner did not compare (D52; M0.8).
    pub status_unchecked: u32,
    /// Tests whose expectation an override replaced (see [`Overrides`]).
    pub overrides_applied: u32,
    /// The counts per test file.
    pub files: BTreeMap<String, Counts>,
    /// The failed tests.
    pub failures: Vec<FailureReport>,
    /// The tests that passed, for the baseline.
    #[serde(skip)]
    passing: BTreeSet<TestId>,
}

impl Report {
    /// Selects the tests of `corpus`, skips the ones on `skip`, and runs the rest against `program`, judged by their
    /// own expectations or those of `overrides`.
    ///
    /// # Errors
    ///
    /// Returns [`RunError::UnknownSkip`] or [`RunError::UnknownOverride`] if the skip list or the overrides name a
    /// test that is not selected, and [`RunError::NotOverridden`] if a test judged on CRS's expectation has no
    /// override.
    pub fn run(
        corpus: &Corpus,
        program: &Program,
        skip: &SkipList,
        overrides: &Overrides,
    ) -> Result<Self, RunError> {
        let Selection { selected, excluded } = select(corpus);
        let is_selected = |id: TestId| selected.iter().any(|t| t.id() == id);
        if let Some((id, _)) = skip.iter().find(|&(id, _)| !is_selected(id)) {
            return Err(RunError::UnknownSkip(id));
        }
        if let Some(id) = overrides.targets().find(|&id| !is_selected(id)) {
            return Err(RunError::UnknownOverride(id));
        }
        if let Some((id, _)) = skip
            .crs_expectations()
            .find(|&(id, _)| !overrides.targets().any(|target| target == id))
        {
            return Err(RunError::NotOverridden(id));
        }

        let mut total = Counts::default();
        let mut files: BTreeMap<String, Counts> = BTreeMap::new();
        let mut failures = Vec::new();
        let mut status_unchecked = 0;
        let mut overrides_applied = 0;
        let mut passing = BTreeSet::new();
        // The tests are independent: this loop is the one place to spread over threads.
        for test in &selected {
            let counts = files.entry(test.file.path.clone()).or_default();
            if skip.reason(test.id()).is_some() {
                counts.skipped += 1;
                total.skipped += 1;
                continue;
            }
            let result = run_test(program, *test, overrides, skip.expectation(test.id()));
            status_unchecked += u32::from(result.status_unchecked);
            overrides_applied += u32::from(result.overridden);
            match result.outcome {
                outcome @ (Outcome::Confirmed | Outcome::Vacuous) => {
                    passing.insert(test.id());
                    let vacuous = matches!(outcome, Outcome::Vacuous);
                    counts.pass(vacuous);
                    total.pass(vacuous);
                }
                Outcome::Pending => {
                    counts.pending += 1;
                    total.pending += 1;
                }
                Outcome::Fail(failure) => {
                    counts.failed += 1;
                    total.failed += 1;
                    failures.push(FailureReport {
                        test: test.id().to_string(),
                        file: test.file.path.clone(),
                        reason: failure.to_string(),
                    });
                }
            }
        }

        Ok(Self {
            corpus: CorpusCounts {
                files: corpus.files().len() + corpus.empty_files().len(),
                empty_files: corpus.empty_files().len(),
                tests: corpus.tests().count(),
            },
            selected: selected.len(),
            excluded: excluded
                .iter()
                .map(|e| ExcludedReport {
                    rule_ids: format!(
                        "{}-{}",
                        e.exclusion.rule_ids.start(),
                        e.exclusion.rule_ids.end()
                    ),
                    reason: e.exclusion.reason,
                    tests: e.tests,
                })
                .collect(),
            skipped: EntryReport::all(skip.iter()),
            crs_expectations: EntryReport::all(skip.crs_expectations()),
            total,
            status_unchecked,
            overrides_applied,
            files,
            failures,
            passing,
        })
    }

    /// The passes of this run, in the shape of the baseline file.
    #[must_use]
    pub fn baseline(&self) -> Baseline {
        Baseline {
            passed: self.total.passed,
            files: self
                .files
                .iter()
                .map(|(file, counts)| (file.clone(), counts.passed))
                .collect(),
            passing: self.passing.clone(),
        }
    }

    /// The report for people: the totals, what was left out, and the counts per CRS rule file group.
    #[must_use]
    pub fn summary(&self) -> String {
        let mut out = String::new();
        let t = &self.total;
        // `write!` to a `String` cannot fail.
        let _ = writeln!(
            out,
            "parsed {} tests in {} files ({} without tests); selected {}",
            self.corpus.tests, self.corpus.files, self.corpus.empty_files, self.selected
        );
        for e in &self.excluded {
            let _ = writeln!(
                out,
                "excluded {:>4} tests, rules {}: {}",
                e.tests, e.rule_ids, e.reason
            );
        }
        for s in &self.skipped {
            let _ = writeln!(out, "skipped {}: {}", s.test, s.reason);
        }
        for c in &self.crs_expectations {
            let _ = writeln!(out, "judged on CRS's expectation {}: {}", c.test, c.reason);
        }
        let mut groups: BTreeMap<&str, Counts> = BTreeMap::new();
        for (path, c) in &self.files {
            let group = groups
                .entry(path.split_once('/').map_or("", |(dir, _)| dir))
                .or_default();
            group.add(c);
        }
        for (group, c) in &groups {
            let _ = writeln!(
                out,
                "  {group:<45} pass {:>4} (vacuous {:>3})  fail {:>4}  pending {:>3}  skip {:>3}",
                c.passed, c.vacuous, c.failed, c.pending, c.skipped
            );
        }
        let _ = writeln!(
            out,
            "total: pass {} (confirmed {}, vacuous {})  fail {}  pending {}  skip {}  of {}",
            t.passed, t.confirmed, t.vacuous, t.failed, t.pending, t.skipped, self.selected
        );
        let _ = writeln!(
            out,
            "{} tests judged by an override; status not compared in {} tests (D52)",
            self.overrides_applied, self.status_unchecked
        );
        out
    }
}
