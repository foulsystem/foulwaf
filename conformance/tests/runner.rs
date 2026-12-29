// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Selection, the run against the engine, the skip list and the baseline.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

mod common;

use foulwaf_conformance::baseline::Baseline;
use foulwaf_conformance::baseline::Regression;
use foulwaf_conformance::check::{
    Expectation, Failure, Outcome, TestResult, evaluate, evaluate_profiled, run_test,
};
use foulwaf_conformance::corpus::{CorpusFile, TestId, TestRef};
use foulwaf_conformance::overrides::Overrides;
use foulwaf_conformance::profile::{Paranoia, Profile, RulesDir};
use foulwaf_conformance::report::{Report, RunError};
use foulwaf_conformance::request::RawRequest;
use foulwaf_conformance::schema;
use foulwaf_conformance::selection::{EXCLUSIONS, select};
use foulwaf_conformance::skip::{SkipError, SkipList};
use foulwaf_engine::{Program, Resolver, Source};
use std::collections::BTreeSet;
use std::path::Path;

fn program() -> Program {
    let root = common::root();
    let profile = Profile::load(&root, Paranoia::Pl4).expect("the rule set is readable");
    Program::compile(&profile.sources(), &RulesDir::new(&root)).expect("compiles")
}

struct NoFiles;

impl Resolver for NoFiles {
    fn resolve(&self, _path: &str) -> Option<Vec<u8>> {
        None
    }
}

/// A program with no rule: it matches nothing, so the tests of the runner's own logic need no rule set.
fn empty_program() -> Program {
    let sources = [Source {
        name: "empty.conf",
        text: b"SecRuleEngine On\n",
    }];
    Program::compile(&sources, &NoFiles).expect("compiles")
}

/// The shipped skip list.
fn shipped_skip() -> SkipList {
    SkipList::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("skip.yaml")).expect("loads")
}

/// CRS's Coraza overrides.
fn shipped_overrides() -> Overrides {
    Overrides::load(
        &common::root().join("third_party/coreruleset/tests/regression/coraza-overrides.yaml"),
    )
    .expect("loads")
}

/// Runs the only test (`1-1`) of a one-stage file whose `output` is the given YAML.
fn outcome_of(output: &str) -> Outcome {
    result_of(output, &Overrides::default()).outcome
}

fn result_of(output: &str, overrides: &Overrides) -> TestResult {
    result_with(&empty_program(), output, overrides, Expectation::Coraza)
}

fn result_with(
    program: &Program,
    output: &str,
    overrides: &Overrides,
    expectation: Expectation,
) -> TestResult {
    let mut yaml = String::from(
        "meta: {}\nrule_id: 1\ntests:\n  - test_id: 1\n    stages:\n      - input:\n          uri: /\n        output:\n",
    );
    for line in output.lines() {
        yaml.push_str("          ");
        yaml.push_str(line);
        yaml.push('\n');
    }
    let file = CorpusFile {
        path: "x.yaml".to_owned(),
        content: schema::parse(&yaml).expect("parses").expect("has tests"),
    };
    let test = TestRef {
        file: &file,
        test: &file.content.tests[0],
    };
    run_test(program, test, overrides, expectation)
}

/// A program that logs rule 942100 on the URI the tests send, `/`.
fn program_942100() -> Program {
    Program::compile(
        &[Source {
            name: "one.conf",
            text:
                b"SecRuleEngine On\nSecRule REQUEST_URI \"@streq /\" \"id:942100,phase:1,pass,log\"\n",
        }],
        &NoFiles,
    )
    .expect("compiles")
}

#[test]
fn selection_is_the_5402_request_side_tests() {
    let selection = select(common::corpus());
    assert_eq!(selection.selected.len(), 5402);
    assert!(selection.selected.iter().all(|t| {
        !EXCLUSIONS
            .iter()
            .any(|e| e.rule_ids.contains(&t.file.content.rule_id))
    }));
}

#[test]
fn exclusions_cover_the_response_files_and_say_why() {
    let selection = select(common::corpus());
    let counts: Vec<usize> = selection.excluded.iter().map(|e| e.tests).collect();
    // RESPONSE-950..956, RESPONSE-959 and RESPONSE-980.
    assert_eq!(counts, [108, 3, 3]);
    assert_eq!(counts.iter().sum::<usize>(), 5516 - 5402);
    for exclusion in EXCLUSIONS {
        assert!(exclusion.reason.contains("(D4)"), "{}", exclusion.reason);
    }
}

#[test]
fn a_program_with_no_rule_matches_nothing_so_only_negative_expectations_pass() {
    assert!(matches!(
        outcome_of("log:\n  expect_ids: [942100]"),
        Outcome::Fail(Failure::Missing(942_100))
    ));
    assert!(matches!(
        outcome_of("log:\n  no_expect_ids: [942100]"),
        Outcome::Vacuous
    ));
    assert!(matches!(
        outcome_of("log:\n  no_match_regex: '\\[id \"\\d+\"\\]'"),
        Outcome::Vacuous
    ));
}

/// A pass is confirmed only by an expected id the engine matched; an absence alone is vacuous (D52).
#[test]
fn a_pass_is_confirmed_by_an_expected_id_and_vacuous_by_an_absence_alone() {
    let program = program_942100();
    let outcome =
        |output| result_with(&program, output, &Overrides::default(), Expectation::Coraza).outcome;
    assert!(matches!(
        outcome("log:\n  expect_ids: [942100]"),
        Outcome::Confirmed
    ));
    assert!(matches!(
        outcome("log:\n  expect_ids: [942100]\n  no_expect_ids: [1]"),
        Outcome::Confirmed
    ));
    assert!(matches!(
        outcome("log:\n  no_expect_ids: [1]"),
        Outcome::Vacuous
    ));
}

#[test]
fn a_status_alone_is_pending_because_it_is_the_servers_under_detection_only() {
    assert!(matches!(outcome_of("status: 403"), Outcome::Pending));
    // An id no rule matches fails before the status matters.
    assert!(matches!(
        outcome_of("status: 403\nlog:\n  expect_ids: [1]"),
        Outcome::Fail(Failure::Missing(1))
    ));
}

/// The regexes run on the lines the runner renders (D217): `match_regex` must match one, `no_match_regex` none.
#[test]
fn the_regexes_are_run_on_the_rendered_log_lines() {
    let program = program_942100();
    let outcome =
        |output| result_with(&program, output, &Overrides::default(), Expectation::Coraza).outcome;
    // A regex alone: a match confirms, an absence is vacuous, a miss fails.
    assert!(matches!(
        outcome("log:\n  match_regex: 'Warning\\. .*\\[id \"942100\"\\]'"),
        Outcome::Confirmed
    ));
    assert!(matches!(
        outcome("log:\n  match_regex: 'found within ARGS:x'"),
        Outcome::Fail(Failure::LogMissing(_))
    ));
    assert!(matches!(
        outcome("log:\n  no_match_regex: 'found within ARGS:x'"),
        Outcome::Vacuous
    ));
    assert!(matches!(
        outcome("log:\n  no_match_regex: '\\[id \"942100\"\\]'"),
        Outcome::Fail(Failure::LogUnwanted { .. })
    ));
    // With ids: the regex is judged too.
    assert!(matches!(
        outcome("log:\n  expect_ids: [942100]\n  match_regex: 'found within ARGS:x'"),
        Outcome::Fail(Failure::LogMissing(_))
    ));
    assert!(matches!(
        outcome("log:\n  expect_ids: [1]\n  match_regex: 'found within ARGS:x'"),
        Outcome::Fail(Failure::Missing(1))
    ));
    // A pattern the `regex` crate rejects is a failure, not a pass.
    assert!(matches!(
        outcome("log:\n  no_match_regex: '(?=x)'"),
        Outcome::Fail(Failure::Regex(_))
    ));
}

#[test]
fn what_the_runner_cannot_express_fails_loudly() {
    assert!(matches!(
        outcome_of("expect_error: true"),
        Outcome::Fail(Failure::ExpectError)
    ));
}

/// A test judged on CRS's expectation is judged on its own log expectations: its override and its `expect_error` are
/// ignored (D116).
#[test]
fn a_test_judged_on_crs_expectation_drops_its_override_and_expect_error() {
    let overrides = Overrides::parse(
        "version: v1.0.0\nmeta: {engine: coraza, platform: caddy}\ntest_overrides:\n  \
         - {rule_id: 1, test_ids: [1], reason: r, output: {status: 400}}\n",
        Path::new("o.yaml"),
    )
    .expect("parses");
    let program = program_942100();
    let result = |output: &str, overrides: &Overrides, expectation: Expectation| {
        result_with(&program, output, overrides, expectation)
    };
    let own = "expect_error: true\nlog:\n  expect_ids: [942100]";
    // Coraza's: the override's status alone, pending; without the override, the transport assertion fails.
    let coraza = result(own, &overrides, Expectation::Coraza);
    assert!(matches!(coraza.outcome, Outcome::Pending));
    assert!(coraza.overridden && coraza.status_unchecked);
    assert!(matches!(
        result(own, &Overrides::default(), Expectation::Coraza).outcome,
        Outcome::Fail(Failure::ExpectError)
    ));
    // CRS's: the stage's own ids decide.
    let crs = result(own, &overrides, Expectation::Crs);
    assert!(matches!(crs.outcome, Outcome::Confirmed));
    assert!(!crs.overridden && !crs.status_unchecked);
    assert!(matches!(
        result(
            "expect_error: true\nlog:\n  expect_ids: [1]",
            &overrides,
            Expectation::Crs
        )
        .outcome,
        Outcome::Fail(Failure::Missing(1))
    ));
    assert!(matches!(
        result("expect_error: true", &overrides, Expectation::Crs).outcome,
        Outcome::Pending
    ));
}

#[test]
fn an_override_replaces_the_output_of_the_stages_it_names() {
    let text = "version: v1.0.0\nmeta: {engine: coraza, platform: caddy}\ntest_overrides:\n  \
                - {rule_id: 1, test_ids: [1], reason: r, output: {status: 400}}\n  \
                - {rule_id: 1, test_ids: [2], reason: r, stage_ids: [1], output: {status: 400}}\n";
    let overrides = Overrides::parse(text, Path::new("o.yaml")).expect("parses");
    // `1-1` expects an id no rule matches; the override replaces that with a status alone.
    let plain = result_of("log:\n  expect_ids: [942100]", &Overrides::default());
    assert!(matches!(plain.outcome, Outcome::Fail(Failure::Missing(_))));
    assert!(!plain.overridden);
    let replaced = result_of("log:\n  expect_ids: [942100]", &overrides);
    assert!(matches!(replaced.outcome, Outcome::Pending));
    assert!(replaced.overridden && replaced.status_unchecked);
    let id = |test_id| TestId {
        rule_id: 1,
        test_id,
    };
    assert!(overrides.output(id(1), 0).is_some());
    assert!(overrides.output(id(2), 0).is_none());
    assert!(overrides.output(id(2), 1).is_some());
    assert!(overrides.output(id(3), 0).is_none());
}

#[test]
fn an_override_file_is_read_strictly() {
    let parse = |text: &str| Overrides::parse(text, Path::new("o.yaml"));
    let head = "version: v1.0.0\nmeta: {engine: coraza, platform: caddy}\n";
    assert!(parse(&format!("{head}test_overrides: []\n")).is_ok());
    assert!(parse(&format!("{head}extra: 1\ntest_overrides: []\n")).is_err());
    assert!(
        parse(&format!(
            "{head}test_overrides:\n  - {{rule_id: 1, test_ids: [1], reason: r, output: {{}}, extra: 1}}\n"
        ))
        .is_err()
    );
}

#[test]
fn the_shipped_overrides_name_selected_tests() {
    let overrides = shipped_overrides();
    assert!(overrides.targets().next().is_some());
    // `Report::run` refuses an override that names no selected test.
    let report = Report::run(
        common::corpus(),
        &program(),
        &SkipList::default(),
        &overrides,
    )
    .expect("every override is selected");
    assert!(report.overrides_applied > 0);
    let unknown = Overrides::parse(
        "version: v1.0.0\nmeta: {engine: coraza, platform: caddy}\ntest_overrides:\n  - {rule_id: 1, test_ids: [1], reason: r, output: {}}\n",
        Path::new("o.yaml"),
    )
    .expect("parses");
    assert!(matches!(
        Report::run(common::corpus(), &program(), &SkipList::default(), &unknown),
        Err(RunError::UnknownOverride(_))
    ));
}

#[test]
fn the_shipped_skip_list_is_valid_and_every_entry_is_selected() {
    let skip = shipped_skip();
    assert!(!skip.is_empty());
    // `Report::run` refuses an entry that names no selected test, or a CRS expectation no override names.
    let report = Report::run(common::corpus(), &program(), &skip, &shipped_overrides())
        .expect("every entry is selected");
    assert_eq!(report.total.skipped as usize, skip.len());
    // D116: the one test judged on CRS's expectation passes.
    assert_eq!(report.crs_expectations.len(), 1);
    assert_eq!(report.crs_expectations[0].test, "920430-5");
    assert!(report.baseline().passing.contains(&id(920_430, 5)));
    assert!(
        report
            .summary()
            .contains("judged on CRS's expectation 920430-5: ")
    );
}

#[test]
fn a_crs_expectation_needs_a_reason_one_listing_and_an_override() {
    let parse = |text: &str| SkipList::parse(text, Path::new("skip.yaml"));
    let program = program();
    let run = |skip: &SkipList, overrides: &Overrides| {
        Report::run(common::corpus(), &program, skip, overrides)
    };
    assert!(matches!(
        parse("skip: []\ncrs_expectations:\n  - {test: '1-1', reason: ' '}\n"),
        Err(SkipError::NoReason(_))
    ));
    assert!(matches!(
        parse(
            "skip: []\ncrs_expectations:\n  - {test: '1-1', reason: a}\n  - {test: '1-1', reason: b}\n"
        ),
        Err(SkipError::Duplicate(_))
    ));
    // Skipped and judged at once is a contradiction.
    assert!(matches!(
        parse(
            "skip:\n  - {test: '1-1', reason: a}\ncrs_expectations:\n  - {test: '1-1', reason: b}\n"
        ),
        Err(SkipError::Duplicate(_))
    ));
    let listed =
        parse("skip: []\ncrs_expectations:\n  - {test: '920430-5', reason: a}\n").expect("parses");
    assert_eq!(listed.expectation(id(920_430, 5)), Expectation::Crs);
    assert_eq!(listed.expectation(id(920_430, 6)), Expectation::Coraza);
    assert!(listed.is_empty() && listed.reason(id(920_430, 5)).is_none());
    // The entry sets an override aside: with none, or for a test none names, the run refuses it.
    assert!(matches!(
        run(&listed, &Overrides::default()),
        Err(RunError::NotOverridden(test)) if test == id(920_430, 5)
    ));
    assert!(run(&listed, &shipped_overrides()).is_ok());
    for test in ["920430-6", "1-1"] {
        let other = parse(&format!(
            "skip: []\ncrs_expectations:\n  - {{test: '{test}', reason: a}}\n"
        ))
        .expect("parses");
        assert!(
            matches!(
                run(&other, &shipped_overrides()),
                Err(RunError::NotOverridden(_))
            ),
            "{test}"
        );
    }
}

#[test]
fn a_skip_entry_needs_a_reason_and_a_selected_test() {
    let parse = |text: &str| SkipList::parse(text, Path::new("skip.yaml"));
    let run =
        |skip: &SkipList| Report::run(common::corpus(), &program(), skip, &Overrides::default());
    assert!(matches!(
        parse("skip:\n  - test: '1-1'\n    reason: ' '\n"),
        Err(SkipError::NoReason(_))
    ));
    assert!(matches!(
        parse("skip:\n  - {test: '1-1', reason: a}\n  - {test: '1-1', reason: b}\n"),
        Err(SkipError::Duplicate(_))
    ));
    assert!(parse("skip:\n  - test: '1-1'\n").is_err());
    assert!(parse("skip:\n  - {test: 'one', reason: a}\n").is_err());
    let unknown = parse("skip:\n  - {test: '1-1', reason: a}\n").expect("parses");
    assert!(matches!(run(&unknown), Err(RunError::UnknownSkip(_))));
    // A test of an excluded file is not selected either.
    let excluded = parse("skip:\n  - {test: '980170-1', reason: a}\n").expect("parses");
    assert!(matches!(run(&excluded), Err(RunError::UnknownSkip(_))));
}

#[test]
fn the_report_adds_up() {
    let report = Report::run(
        common::corpus(),
        &program(),
        &SkipList::default(),
        &Overrides::default(),
    )
    .expect("runs");
    assert_eq!(report.corpus.tests, 5516);
    assert_eq!(report.selected, 5402);
    let t = report.total;
    assert_eq!(
        (t.passed + t.failed + t.pending + t.skipped) as usize,
        report.selected
    );
    assert_eq!(t.confirmed + t.vacuous, t.passed);
    let per_file: u32 = report.files.values().map(|c| c.passed).sum();
    assert_eq!(per_file, t.passed);
    assert_eq!(report.failures.len(), t.failed as usize);
    assert_eq!(report.baseline().passing.len(), t.passed as usize);
    let json = serde_json::to_value(&report).expect("serializes");
    assert_eq!(json["selected"], 5402);
    assert_eq!(json["total"]["vacuous"], t.vacuous);
    assert!(json["files"].is_object());
}

fn id(rule_id: u32, test_id: u32) -> TestId {
    TestId { rule_id, test_id }
}

/// A baseline of the tests `passing`, with the counts they imply per file `a`/`b` by rule id (1 is `a`, 2 is `b`).
fn baseline(passing: &[TestId]) -> Baseline {
    let mut files = std::collections::BTreeMap::new();
    for test in passing {
        *files
            .entry(if test.rule_id == 1 { "a" } else { "b" }.to_owned())
            .or_insert(0) += 1;
    }
    Baseline {
        passed: u32::try_from(passing.len()).expect("small"),
        files,
        passing: passing.iter().copied().collect::<BTreeSet<_>>(),
    }
}

#[test]
fn a_drop_in_total_or_in_a_file_is_a_regression() {
    let base = baseline(&[id(1, 1), id(1, 2), id(2, 1), id(2, 2)]);
    assert_eq!(base.regressions_against(&base).len(), 0);
    // A drop everywhere: the total, both files, and the two tests.
    let dropped = baseline(&[id(1, 1), id(2, 1)]);
    let regressions = dropped.regressions_against(&base);
    assert_eq!(regressions.len(), 5, "{regressions:?}");
    assert_eq!(
        regressions[0],
        Regression::Total {
            baseline: 4,
            actual: 2
        }
    );
    // A file that vanished counts as zero.
    let gone = baseline(&[id(1, 1), id(1, 2)]);
    assert!(gone.regressions_against(&base).contains(&Regression::File {
        file: "b".to_owned(),
        baseline: 2,
        actual: 0
    }));
}

#[test]
fn a_swap_inside_a_file_is_a_regression_that_names_the_test() {
    let base = baseline(&[id(1, 1), id(1, 2)]);
    let swapped = baseline(&[id(1, 1), id(1, 3)]);
    // The counts are equal; only the ids differ.
    assert_eq!(swapped.passed, base.passed);
    assert_eq!(swapped.files, base.files);
    assert_eq!(
        swapped.regressions_against(&base),
        [Regression::Test(id(1, 2))]
    );
    assert_eq!(
        Regression::Test(id(1, 2)).to_string(),
        "1-2 no longer passes"
    );
}

#[test]
fn a_rise_is_not_a_regression_but_it_differs() {
    let base = baseline(&[id(1, 1), id(2, 1)]);
    let better = baseline(&[id(1, 1), id(1, 2), id(2, 1)]);
    assert_eq!(better.regressions_against(&base).len(), 0);
    assert_ne!(better, base);
}

#[test]
fn the_baseline_round_trips() {
    let dir = std::env::temp_dir().join(format!("foulwaf-baseline-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("baseline.json");
    let base = baseline(&[id(1, 1), id(1, 3), id(2, 1)]);
    base.save(&path).expect("saves");
    assert_eq!(Baseline::load(&path).expect("loads"), base);
    let text = std::fs::read_to_string(&path).expect("reads");
    assert!(text.contains("\"1-1\""), "{text}");
    std::fs::write(
        &path,
        r#"{"passed": 1, "files": {}, "passing": [], "extra": 1}"#,
    )
    .expect("writes");
    assert!(Baseline::load(&path).is_err());
    std::fs::write(&path, r#"{"passed": 1, "files": {}, "passing": ["one"]}"#).expect("writes");
    assert!(Baseline::load(&path).is_err());
    std::fs::remove_dir_all(&dir).expect("cleanup");
}

#[test]
fn the_shipped_baseline_is_what_the_engine_scores() {
    // The binary is the gate (`just conformance`); this keeps the file honest when only `cargo test` runs.
    let report = Report::run(
        common::corpus(),
        &program(),
        &shipped_skip(),
        &shipped_overrides(),
    )
    .expect("runs");
    let shipped = Baseline::load(&Path::new(env!("CARGO_MANIFEST_DIR")).join("baseline.json"))
        .expect("loads");
    assert_eq!(report.baseline().regressions_against(&shipped).len(), 0);
    assert_eq!(
        report.baseline(),
        shipped,
        "run `just conformance --update-baseline`"
    );
}

/// The benchmarks' profiled evaluation gives the verdict of the unprofiled one, and counts the rule it ran (D190).
#[test]
fn a_profiled_evaluation_gives_the_same_verdict_and_counts_the_rule() {
    let program = program_942100();
    let request = RawRequest {
        method: b"GET".to_vec(),
        uri: b"/".to_vec(),
        proto: b"HTTP/1.1".to_vec(),
        headers: Vec::new(),
        body: Vec::new(),
    };
    let mut profile = program.rule_profile();
    let profiled = evaluate_profiled(&program, &request, &mut profile).expect("evaluates");
    assert_eq!(profiled, evaluate(&program, &request).expect("evaluates"));
    let matched: Vec<u32> = profiled.matched_rules.iter().map(|rule| rule.id).collect();
    assert_eq!(matched, [942_100]);
    let evaluations: Vec<(u32, u64)> = profile
        .costs()
        .map(|cost| (cost.rule_id, cost.evaluations))
        .collect();
    assert_eq!(evaluations, [(942_100, 1)]);
}

/// The binary fails, with exit code 2, on a root that holds no rule set.
#[test]
fn the_binary_fails_on_a_root_without_the_rule_set() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_foulwaf-conformance"))
        .args(["--root", "/nonexistent"])
        .output()
        .expect("the binary runs");
    assert_eq!(
        output.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}
