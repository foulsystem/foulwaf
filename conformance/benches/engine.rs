// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The engine's instruction counts and allocations (D112), under gungraun: `just gungraun`.
//!
//! - `compile`: CRS's compile, the profile of the regression tests (D21) blocking at paranoia level 1 or 4.
//! - `evaluate`: a clean request and an attack, both requests of CRS's regression tests, and four requests of a body
//!   built here (a JSON body, an urlencoded form, one of non-ASCII text, one of sentences with punctuation), through
//!   every phase of a transaction of that compile, as the conformance runner sends them.
//! - `evaluate_profiled`: the clean request and the attack, with a rule profile to fill (D190), which costs what
//!   `evaluate` does not.
//!
//! What is not measured is in the setup: reading the rule set, compiling it for `evaluate`, building the request, and
//! one evaluation of the same request first, which checks what it matches and leaves the engine as a running agent's
//! is (regex caches filled). The setup leaks what the measured function borrows, so that no drop is measured either.
#![expect(missing_docs, reason = "gungraun's macros generate undocumented items")]
#![expect(
    clippy::expect_used,
    reason = "a benchmark whose setup fails has nothing to measure"
)]

use std::collections::BTreeMap;
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};

use foulwaf_conformance::check::{self, Failure};
use foulwaf_conformance::profile::{Paranoia, Profile, RulesDir};
use foulwaf_conformance::request::{self, RawRequest};
use foulwaf_conformance::schema::{self, Input};
use foulwaf_engine::{CompileError, Program, RuleProfile, Source, Verdict};
use gungraun::Dhat;
use gungraun::prelude::*;

/// Where a fixture's request comes from.
#[derive(Debug)]
enum Origin {
    /// The first stage of a test of CRS's regression tests (`tests/regression/tests/` at the pin of
    /// `third_party/coreruleset`).
    Crs {
        /// The test file, below `tests/regression/tests/`.
        file: &'static str,
        /// The `test_id` in it.
        test: u32,
    },
    /// A `POST /post` of a body built here, with the headers of `CLEAN` and a `Content-Type`; the runner's request
    /// builder adds `Connection` and `Content-Length`, and encodes a form as go-ftw does.
    Body {
        /// The `Content-Type`.
        content_type: &'static str,
        /// The body, before the builder encodes a form: the same text at every call.
        build: fn() -> String,
    },
}

/// What the setup's evaluation must see a request match.
#[derive(Debug)]
enum Matches {
    /// These rules, no more and no fewer, ascending.
    Exactly(&'static [u32]),
    /// This rule, and the others the paranoia level lets it trip: CRS's test for an attack names one rule.
    Includes(u32),
}

/// A request, and the rules it must match.
#[derive(Debug)]
struct Fixture {
    /// The request.
    origin: Origin,
    /// The rules it must match.
    matches: Matches,
}

/// `920100-1`, "Standard GET request": `GET /get` with go-ftw's headers, which no rule matches, at PL4 either.
const CLEAN: Fixture = Fixture {
    origin: Origin::Crs {
        file: "REQUEST-920-PROTOCOL-ENFORCEMENT/920100.yaml",
        test: 1,
    },
    matches: Matches::Exactly(&[]),
};

/// `942100-2`, "Simple SQL injection": `POST /post` with the form body `var=-1839' or '1'='1`, which libinjection
/// finds (942100).
const ATTACK: Fixture = Fixture {
    origin: Origin::Crs {
        file: "REQUEST-942-APPLICATION-ATTACK-SQLI/942100.yaml",
        test: 2,
    },
    matches: Matches::Includes(942_100),
};

/// A JSON body of 85 objects of 7 fields, 595 arguments (D204). The profile's length limit makes 920390 match.
const JSON: Fixture = Fixture {
    origin: Origin::Body {
        content_type: "application/json",
        build: json_body,
    },
    matches: Matches::Exactly(&[920_390, 949_110, 980_170]),
};

/// An urlencoded form of 4 arguments of English prose (D204). The profile's length limit makes 920370 match.
const FORM: Fixture = Fixture {
    origin: Origin::Body {
        content_type: "application/x-www-form-urlencoded",
        build: form_body,
    },
    matches: Matches::Exactly(&[920_370, 949_110, 980_170]),
};

/// An urlencoded form of 32 arguments of accented, Japanese and full-width text, which D148's regexes that read
/// characters run on (D204). No rule matches it.
const FORM_UTF8: Fixture = Fixture {
    origin: Origin::Body {
        content_type: "application/x-www-form-urlencoded",
        build: form_utf8_body,
    },
    matches: Matches::Exactly(&[]),
};

/// An urlencoded form of 40 arguments of 4 sentences, 11 KB. The words of the other bodies have no punctuation, which
/// most `@rx` need a byte of, so they never reach the regexes that ordinary text does (D265). The profile's length limit
/// makes 920390 match.
const PROSE: Fixture = Fixture {
    origin: Origin::Body {
        content_type: "application/x-www-form-urlencoded",
        build: prose_body,
    },
    matches: Matches::Exactly(&[920_390, 949_110, 980_170]),
};

/// The words of the bodies' text.
const WORDS: [&str; 16] = [
    "plain", "garden", "wooden", "table", "with", "four", "sturdy", "legs", "and", "a", "smooth",
    "oak", "finish", "for", "the", "kitchen",
];

/// `count` words, in an order that depends on `seed` alone.
fn words(seed: usize, count: usize) -> String {
    let picked: Vec<&str> = (0..count)
        .map(|k| WORDS[(seed * 7 + k * 5) % WORDS.len()])
        .collect();
    picked.join(" ")
}

/// `{"items":[...]}`: 85 objects of `id`, `sku`, `name`, `description`, `price`, `stock` and `category`.
fn json_body() -> String {
    let items: Vec<String> = (1..=85)
        .map(|i| {
            format!(
                r#"{{"id":{i},"sku":"SKU-{i:05}","name":"product {i}","description":"{}","price":{}.{:02},"stock":{},"category":"{}"}}"#,
                words(i, 14),
                10 + i * 7 % 90,
                i * 37 % 100,
                i * 13 % 200,
                WORDS[i % WORDS.len()],
            )
        })
        .collect();
    format!(r#"{{"items":[{}]}}"#, items.join(","))
}

/// `title`, `body`, `comment` and `notes`: 22 sentences each, with commas and full stops.
fn form_body() -> String {
    let prose = |seed: usize| -> String {
        let sentences: Vec<String> = (0..22)
            .map(|s| format!("{}, {}.", words(seed + s, 6), words(seed + s + 3, 5)))
            .collect();
        sentences.join(" ")
    };
    let fields: Vec<String> = ["title", "body", "comment", "notes"]
        .iter()
        .enumerate()
        .map(|(n, name)| format!("{name}={}", prose(n * 5)))
        .collect();
    fields.join("&")
}

/// `champ1` to `champ32`: French and Japanese text, and full-width text in every fourth.
fn form_utf8_body() -> String {
    let fields: Vec<String> = (1..=32)
        .map(|n| {
            let tail = if n % 4 == 0 {
                " Ｔｏｋｙｏ １２３"
            } else {
                ""
            };
            format!("champ{n}=réservation été à Orléans {n} — 日本語{tail}")
        })
        .collect();
    fields.join("&")
}

/// `field_1` to `field_40`: 4 sentences each.
fn prose_body() -> String {
    const SENTENCES: [&str; 7] = [
        "The table arrived on Monday, two days early, and the box was intact.",
        "We live on the third floor (no lift), but the driver carried it up.",
        "Is the oak finish safe for hot plates? The leaflet does not say.",
        "My sister's kitchen has the same one, in white - it still looks new!",
        "Assembly took 40 minutes: eight screws, four legs and a spare key.",
        "The care guide is at https://example.com/care/oak-table.html.",
        "For parts, write to support@example.com; they answered in a day.",
    ];
    let fields: Vec<String> = (1..=40)
        .map(|n| {
            let text: Vec<&str> = (0..4)
                .map(|k| SENTENCES[(n + k * 3) % SENTENCES.len()])
                .collect();
            format!("field_{n}={}", text.join(" "))
        })
        .collect();
    fields.join("&")
}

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

/// The request of `fixture`.
fn request(fixture: &Fixture) -> RawRequest {
    match &fixture.origin {
        Origin::Crs { file, test } => {
            let path = root()
                .join("third_party/coreruleset/tests/regression/tests")
                .join(file);
            let yaml = fs::read_to_string(&path).expect("the test file is readable");
            let file = schema::parse(&yaml)
                .expect("the test file parses")
                .expect("the test file holds tests");
            let test = file
                .tests
                .iter()
                .find(|candidate| candidate.test_id == *test)
                .expect("the test is in its file");
            let input = &test.stages.first().expect("the test has a stage").input;
            request::build(input).expect("the request builds")
        }
        Origin::Body {
            content_type,
            build,
        } => {
            // The headers go-ftw sends for `CLEAN`, and the `Content-Type`; the builder adds the others.
            let headers = [
                (
                    "Accept",
                    "text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,text/plain;q=0.8,image/png,*/*;q=0.5",
                ),
                ("Content-Type", content_type),
                ("Host", "localhost"),
                ("User-Agent", "OWASP CRS test agent"),
            ];
            let input = Input {
                dest_addr: None,
                port: None,
                method: Some("POST".to_owned()),
                uri: Some("/post".to_owned()),
                version: None,
                headers: Some(
                    headers
                        .into_iter()
                        .map(|(name, value)| (name.to_owned(), value.to_owned()))
                        .collect::<BTreeMap<_, _>>(),
                ),
                data: Some(build()),
                encoded_request: None,
                autocomplete_headers: None,
                stop_magic: None,
            };
            request::build(&input).expect("the request builds")
        }
    }
}

/// Compiles the rule set at `paranoia`, builds the request of `fixture`, and evaluates it once, which must match what
/// the fixture says.
fn case(paranoia: Paranoia, fixture: &Fixture) -> &'static Case {
    let rules = rules(paranoia);
    let program = Program::compile(&rules.sources, &rules.resolver).expect("the rule set compiles");
    let case = Case {
        program,
        request: request(fixture),
    };
    let verdict = check::evaluate(&case.program, &case.request).expect("the request is evaluated");
    let mut matched: Vec<u32> = verdict.matched_rules.iter().map(|rule| rule.id).collect();
    matched.sort_unstable();
    matched.dedup();
    match fixture.matches {
        Matches::Exactly(ids) => assert_eq!(matched, ids, "{fixture:?}"),
        Matches::Includes(id) => assert!(matched.contains(&id), "{fixture:?} matched {matched:?}"),
    }
    Box::leak(Box::new(case))
}

#[library_benchmark(setup = case)]
#[bench::clean_pl1(Paranoia::Pl1, &CLEAN)]
#[bench::attack_pl1(Paranoia::Pl1, &ATTACK)]
#[bench::clean_pl4(Paranoia::Pl4, &CLEAN)]
#[bench::attack_pl4(Paranoia::Pl4, &ATTACK)]
#[bench::json_pl1(Paranoia::Pl1, &JSON)]
#[bench::form_pl1(Paranoia::Pl1, &FORM)]
#[bench::form_utf8_pl1(Paranoia::Pl1, &FORM_UTF8)]
#[bench::prose_pl1(Paranoia::Pl1, &PROSE)]
fn evaluate(case: &'static Case) -> Result<Verdict, Failure> {
    black_box(check::evaluate(
        black_box(&case.program),
        black_box(&case.request),
    ))
}

/// A case and the profile its evaluations fill, both leaked by the setup. The benchmark takes it by value:
/// `library_benchmark` calls it from a closure (`gungraun-macros 0.10.2:src/lib_bench.rs:2038-2050`), which would
/// reborrow a `&'static mut` argument for less than `'static`.
#[derive(Debug)]
struct Profiled {
    case: &'static Case,
    profile: &'static mut RuleProfile,
}

/// The case of `paranoia` and `fixture`, and a profile of its program that one evaluation already filled.
fn profiled(paranoia: Paranoia, fixture: &Fixture) -> Profiled {
    let case = case(paranoia, fixture);
    let mut profile = case.program.rule_profile();
    check::evaluate_profiled(&case.program, &case.request, &mut profile)
        .expect("the request is evaluated");
    Profiled {
        case,
        profile: Box::leak(Box::new(profile)),
    }
}

#[library_benchmark(setup = profiled)]
#[bench::clean_pl1(Paranoia::Pl1, &CLEAN)]
#[bench::attack_pl1(Paranoia::Pl1, &ATTACK)]
fn evaluate_profiled(profiled: Profiled) -> Result<Verdict, Failure> {
    black_box(check::evaluate_profiled(
        black_box(&profiled.case.program),
        black_box(&profiled.case.request),
        profiled.profile,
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
