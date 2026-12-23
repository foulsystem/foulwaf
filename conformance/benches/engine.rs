//! The engine's instruction counts and allocations (D112), under gungraun: `just gungraun`.
//!
//! - `compile`: CRS's compile, the profile of the regression tests (D21) blocking at paranoia level 1 or 4.
//! - `evaluate`: a clean request and an attack, both requests of CRS's regression tests, through every phase of a
//!   transaction of that compile, as the conformance runner sends them.
//! - `evaluate_profiled`: the same, with a rule profile to fill (D190), which costs what `evaluate` does not.
//!
//! What is not measured is in the setup: reading the rule set, compiling it for `evaluate`, building the request, and
//! one evaluation of the same request first, which checks what it matches and leaves the engine as a running agent's
//! is (regex caches filled). The setup leaks what the measured function borrows, so that no drop is measured either.
#![expect(missing_docs, reason = "gungraun's macros generate undocumented items")]

use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};

use foulwaf_conformance::check::{self, Failure};
use foulwaf_conformance::profile::{Paranoia, Profile, RulesDir};
use foulwaf_conformance::request::{self, RawRequest};
use foulwaf_conformance::schema;
use foulwaf_engine::{CompileError, Program, RuleProfile, Source, Verdict};
use gungraun::Dhat;
use gungraun::prelude::*;

/// A request of CRS's regression tests (`tests/regression/tests/` at the pin of `third_party/coreruleset`), its first
/// stage, and the rule the setup's evaluation must see it match.
#[derive(Debug)]
struct Fixture {
    /// The test file, below `tests/regression/tests/`.
    file: &'static str,
    /// The `test_id` in it.
    test: u32,
    /// The rule it must match; `None`: no rule may match.
    matches: Option<u32>,
}

/// `920100-1`, "Standard GET request": `GET /get` with go-ftw's headers, which no rule matches, at PL4 either.
const CLEAN: Fixture = Fixture {
    file: "REQUEST-920-PROTOCOL-ENFORCEMENT/920100.yaml",
    test: 1,
    matches: None,
};

/// `942100-2`, "Simple SQL injection": `POST /post` with the form body `var=-1839' or '1'='1`, which libinjection
/// finds (942100).
const ATTACK: Fixture = Fixture {
    file: "REQUEST-942-APPLICATION-ATTACK-SQLI/942100.yaml",
    test: 2,
    matches: Some(942_100),
};

/// The workspace root, where the CRS checkout is.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// The rule set, read, and where its data files are.
#[derive(Debug)]
struct Rules {
    sources: Vec<Source<'static>>,
    resolver: RulesDir,
}

/// Reads the rule set blocking at `paranoia`.
fn rules(paranoia: Paranoia) -> &'static Rules {
    let root = root();
    let profile: &'static Profile = Box::leak(Box::new(
        Profile::load(&root, paranoia).expect("the rule set is readable"),
    ));
    Box::leak(Box::new(Rules {
        sources: profile.sources(),
        resolver: RulesDir::new(&root),
    }))
}

#[library_benchmark(setup = rules)]
#[bench::pl1(Paranoia::Pl1)]
#[bench::pl4(Paranoia::Pl4)]
fn compile(rules: &'static Rules) -> Result<Program, CompileError> {
    black_box(Program::compile(black_box(&rules.sources), &rules.resolver))
}

/// A compiled rule set and a request to evaluate against it.
#[derive(Debug)]
struct Case {
    program: Program,
    request: RawRequest,
}

/// Compiles the rule set at `paranoia`, builds the request of `fixture`, and evaluates it once, which must match what
/// the fixture says.
fn case(paranoia: Paranoia, fixture: &Fixture) -> &'static Case {
    let rules = rules(paranoia);
    let program = Program::compile(&rules.sources, &rules.resolver).expect("the rule set compiles");
    let path = root()
        .join("third_party/coreruleset/tests/regression/tests")
        .join(fixture.file);
    let yaml = fs::read_to_string(&path).expect("the test file is readable");
    let file = schema::parse(&yaml)
        .expect("the test file parses")
        .expect("the test file holds tests");
    let test = file
        .tests
        .iter()
        .find(|test| test.test_id == fixture.test)
        .expect("the test is in its file");
    let input = &test.stages.first().expect("the test has a stage").input;
    let case = Case {
        program,
        request: request::build(input).expect("the request builds"),
    };
    let verdict = check::evaluate(&case.program, &case.request).expect("the request is evaluated");
    let matched: Vec<u32> = verdict.matched_rules.iter().map(|rule| rule.id).collect();
    match fixture.matches {
        Some(id) => assert!(matched.contains(&id), "{fixture:?} matched {matched:?}"),
        None => assert!(matched.is_empty(), "{fixture:?} matched {matched:?}"),
    }
    Box::leak(Box::new(case))
}

#[library_benchmark(setup = case)]
#[bench::clean_pl1(Paranoia::Pl1, &CLEAN)]
#[bench::attack_pl1(Paranoia::Pl1, &ATTACK)]
#[bench::clean_pl4(Paranoia::Pl4, &CLEAN)]
#[bench::attack_pl4(Paranoia::Pl4, &ATTACK)]
fn evaluate(case: &'static Case) -> Result<Verdict, Failure> {
    black_box(check::evaluate(
        black_box(&case.program),
        black_box(&case.request),
    ))
}

/// A case and the profile its evaluations fill.
#[derive(Debug)]
struct Profiled {
    case: &'static Case,
    profile: RuleProfile,
}

/// The case of `paranoia` and `fixture`, and a profile of its program that one evaluation already filled.
fn profiled(paranoia: Paranoia, fixture: &Fixture) -> &'static mut Profiled {
    let case = case(paranoia, fixture);
    let mut profile = case.program.rule_profile();
    check::evaluate_profiled(&case.program, &case.request, &mut profile)
        .expect("the request is evaluated");
    Box::leak(Box::new(Profiled { case, profile }))
}

#[library_benchmark(setup = profiled)]
#[bench::clean_pl1(Paranoia::Pl1, &CLEAN)]
#[bench::attack_pl1(Paranoia::Pl1, &ATTACK)]
fn evaluate_profiled(profiled: &'static mut Profiled) -> Result<Verdict, Failure> {
    black_box(check::evaluate_profiled(
        black_box(&profiled.case.program),
        black_box(&profiled.case.request),
        &mut profiled.profile,
    ))
}

library_benchmark_group!(
    name = crs,
    benchmarks = [compile, evaluate, evaluate_profiled]
);

main!(
    config = LibraryBenchmarkConfig::default().tool(Dhat::default()),
    library_benchmark_groups = crs
);
