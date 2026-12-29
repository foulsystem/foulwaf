// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Score parity with Coraza under the CRS, through the oracle's `score` op (D34 check 3, D22, D42; plan M1 item 10).
//!
//! Each request goes through the engine and through Coraza, both at paranoia level 4 with `SecRuleEngine On`, and
//! four answers are compared: the inbound anomaly score, the logged rules in the order they matched, and the rule
//! and status of the interruption. The oracle drives Coraza as coraza-spoa does and stops at the first
//! interruption; the feed here stops at it too.
//!
//! Two corpora:
//!
//! 1. every request of the CRS regression suite, as the runner builds it (D52) and with the protocol `HTTP/1.1` the
//!    oracle always sends;
//! 2. D42's matrix: every distinct value of those requests (a *payload*), each of [`Mutation::ALL`] applied once
//!    with a generator seeded by the payload and the mutation, each result in every [`Placement`] that can carry
//!    it. `FOULWAF_SCORE_SAMPLE=<n>` keeps one combination in `n`, picked by a hash of its seed, so a sample is
//!    the same on every run; `just score-full` sets it to 1.
//!
//! A difference is explained when an entry of the skip list covers it (the Rust table of `skip.rs`); any other fails the test. The
//! truncated JSON bodies D34 leaves out (D35) are not sent: every body here is whole.
//!
//! The oracle is built from `oracle/` (`just oracle`) or taken from `FOULWAF_ORACLE_BIN`. Without it, or without the
//! CRS, the tests skip locally and fail when `CI` is set.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

mod mutate;
mod payload;
mod place;
mod sampling;
mod skip;
#[path = "../common/xss.rs"]
mod xss;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;

use foulwaf_engine::{Connection, Outcome, Program, Resolver, Source, UniqueId};
use foulwaf_oracle_client::{Error, ErrorKind, ScoreRequest, in_ci, shared};

use mutate::{Mutation, Rng};
use payload::{Payload, Stage};
use place::{Placement, Request};

const WORKSPACE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const SEED: u64 = 0x5C0E_9A41_7D42_0010;
const SAMPLE_ENV: &str = "FOULWAF_SCORE_SAMPLE";
/// One combination in this many when the environment does not say: about 5,300 requests, 20 seconds.
const DEFAULT_SAMPLE: u64 = 40;
/// How many differences of a class to print.
const SHOWN: usize = 3;
const SHOWN_ENV: &str = "FOULWAF_SCORE_SHOWN";

/// The connection the oracle's runs have: the wire carries none (`oracle/harness/score.go`).
const CLIENT: Connection = Connection {
    client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
};

/// The oracle's profile, in the engine's terms: `oracle/harness/score.go` loads `coraza.conf-recommended`'s request
/// side with `SecRuleEngine On`, then this `SecAction`, then `crs-setup.conf.example` and `rules/*.conf`.
const OVERRIDES: &str = r#"SecRuleEngine On
SecAction "id:900005,phase:1,nolog,pass,setvar:tx.blocking_paranoia_level=4,setvar:tx.crs_validate_utf8_encoding=1,setvar:tx.arg_name_length=100,setvar:tx.arg_length=400,setvar:tx.total_arg_length=64000,setvar:tx.max_num_args=255,setvar:tx.max_file_size=64100,setvar:tx.combined_file_sizes=65535"
"#;

struct Rules(PathBuf);

impl Resolver for Rules {
    fn resolve(&self, path: &str) -> Option<Vec<u8>> {
        if path.is_empty() || path.contains(['/', '\\']) || path == ".." {
            return None;
        }
        fs::read(self.0.join(path)).ok()
    }
}

/// The program: compiled once for the process.
fn program() -> &'static Program {
    static PROGRAM: OnceLock<Program> = OnceLock::new();
    PROGRAM.get_or_init(|| compile(OVERRIDES))
}

/// The oracle's profile with `overrides` for its second file.
fn compile(overrides: &str) -> Program {
    let root = Path::new(WORKSPACE);
    let crs = root.join("third_party/coreruleset");
    let read = |path: &Path| fs::read(path).expect("a profile file reads");
    let mut files = vec![
        (
            "coraza.conf-recommended".to_owned(),
            read(&root.join("third_party/coraza.conf-recommended")),
        ),
        ("overrides.conf".to_owned(), overrides.as_bytes().to_vec()),
        (
            "crs-setup.conf.example".to_owned(),
            read(&crs.join("crs-setup.conf.example")),
        ),
    ];
    let mut rules: Vec<PathBuf> = fs::read_dir(crs.join("rules"))
        .expect("the rules directory reads")
        .map(|entry| entry.expect("an entry reads").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "conf"))
        .collect();
    rules.sort();
    for path in rules {
        files.push((
            path.file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
            read(&path),
        ));
    }
    let sources: Vec<Source<'_>> = files
        .iter()
        .map(|(name, text)| Source { name, text })
        .collect();
    Program::compile(&sources, &Rules(crs.join("rules"))).expect("the profile compiles")
}

/// The rules of `RESPONSE-980-CORRELATION.conf`, which run in phase 5. The oracle ends the transaction after phase 2
/// as coraza-spoa does (`oracle/harness/score.go`), so Coraza never runs them; the engine does (D4), and the only one
/// that logs is 980170.
const PHASE_5: std::ops::Range<u32> = 980_000..981_000;

/// What a request scored: the answer that is compared.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Answer {
    score: i64,
    matched: Vec<u32>,
    /// The rule and the status.
    interruption: Option<(u32, u16)>,
}

/// The engine's answer, without an id: the CRS reads `UNIQUE_ID` only to sample, which this profile does not.
fn ours(request: &Request) -> Answer {
    answer(program(), request, UniqueId::Absent)
}

/// The answer of `program` to the request `id`, fed as coraza-spoa feeds Coraza: no body after an interruption in
/// phase 1.
fn answer(program: &Program, request: &Request, id: UniqueId<'_>) -> Answer {
    let mut transaction = program.transaction(CLIENT, id, None);
    transaction.request_line(&request.method, &request.uri, b"HTTP/1.1");
    for (name, value) in &request.headers {
        transaction.request_header(name, value);
    }
    let stopped = matches!(
        transaction.process_request_headers().expect("phase 1 runs"),
        Outcome::Interrupted(_)
    );
    if !stopped && transaction.request_body_chunk(&request.body).is_ok() {
        let _ = transaction.process_request_body().expect("phase 2 runs"); // in the Verdict
    }
    let verdict = transaction.process_logging().expect("the transaction ends");
    Answer {
        score: i64::from(verdict.blocking_anomaly_score),
        matched: verdict
            .matched_rules
            .iter()
            .map(|rule| rule.id)
            .filter(|id| !PHASE_5.contains(id))
            .collect(),
        interruption: verdict
            .interruption
            .map(|interruption| (interruption.rule_id, interruption.status)),
    }
}

/// Coraza's answer, from the oracle, under an id it draws. `None` when the oracle leaves the request out of the
/// comparison.
fn theirs(request: &Request) -> Result<Option<Answer>, Error> {
    ask(&ScoreRequest {
        method: request.method.clone(),
        uri: request.uri.clone(),
        headers: request.headers.clone(),
        body: request.body.clone(),
        ..ScoreRequest::default()
    })
}

/// Coraza's answer to `asked`. `None` when the oracle leaves the request out of the comparison.
fn ask(asked: &ScoreRequest) -> Result<Option<Answer>, Error> {
    let Some(mut oracle) = shared() else {
        return Ok(None);
    };
    match oracle.score(asked) {
        Ok(score) => Ok(Some(Answer {
            score: score.inbound_score,
            matched: score.matched_rules,
            interruption: score
                .interruption
                .map(|interruption| (interruption.rule_id, interruption.status)),
        })),
        Err(Error::Oracle {
            kind: ErrorKind::Excluded,
            ..
        }) => Ok(None),
        Err(error) => Err(error),
    }
}

/// A request both engines answered differently.
struct Difference {
    /// How the request was made: the test it comes from, the mutation and the placement.
    case: Case,
    request: Request,
    ours: Answer,
    theirs: Answer,
}

/// Where a request comes from.
#[derive(Clone, Debug)]
struct Case {
    /// The `<rule>-<test>` of the regression test the request or the payload comes from.
    test: String,
    mutation: &'static str,
    placement: &'static str,
}

/// Runs the cases through both engines and returns how many were compared and the differences.
fn compare(cases: impl IntoIterator<Item = (Case, Request)>) -> (usize, Vec<Difference>) {
    let mut compared = 0_usize;
    let mut differences = Vec::new();
    for (case, request) in cases {
        let theirs = theirs(&request)
            .map_err(|error| format!("oracle score of {request:?}: {error}"))
            .expect("the oracle answers");
        let Some(theirs) = theirs else {
            continue;
        };
        let ours = ours(&request);
        compared = compared.saturating_add(1);
        if ours != theirs {
            differences.push(Difference {
                case,
                request,
                ours,
                theirs,
            });
        }
    }
    (compared, differences)
}

/// The rule that compares the score with the threshold: it follows from the score, which is compared on its own.
const BLOCKING_EVALUATION: u32 = 949_110;

/// How two answers differ.
#[derive(Debug)]
pub(crate) struct Gap {
    /// The rules only the engine logged, one entry per extra match.
    pub(crate) only_ours: Vec<u32>,
    /// The rules only Coraza logged.
    pub(crate) only_theirs: Vec<u32>,
    pub(crate) score: bool,
    pub(crate) interruption: bool,
}

impl Gap {
    fn of(ours: &Answer, theirs: &Answer) -> Self {
        let rules = |a: &Answer, b: &Answer| {
            let mut rest = b.matched.clone();
            let mut out = Vec::new();
            for id in a.matched.iter().filter(|id| **id != BLOCKING_EVALUATION) {
                match rest.iter().position(|other| other == id) {
                    Some(at) => {
                        rest.remove(at);
                    }
                    None => out.push(*id),
                }
            }
            out.sort_unstable();
            out
        };
        Self {
            only_ours: rules(ours, theirs),
            only_theirs: rules(theirs, ours),
            score: ours.score != theirs.score,
            interruption: ours.interruption != theirs.interruption,
        }
    }

    /// The class a gap is printed under.
    fn class(&self) -> String {
        format!(
            "ours only {:?}, theirs only {:?}{}{}",
            self.only_ours,
            self.only_theirs,
            if self.score { ", score" } else { "" },
            if self.interruption {
                ", interruption"
            } else {
                ""
            },
        )
    }
}

fn escape(bytes: &[u8]) -> String {
    bytes.escape_ascii().to_string().chars().take(240).collect()
}

fn describe(difference: &Difference) -> String {
    let headers: String = difference
        .request
        .headers
        .iter()
        .filter(|(name, _)| {
            !matches!(
                name.as_slice(),
                b"Host" | b"User-Agent" | b"Accept" | b"Accept-Language" | b"Connection"
            )
        })
        .flat_map(|(name, value)| {
            [" [", &escape(name), ": ", &escape(value), "]"].map(str::to_owned)
        })
        .collect();
    format!(
        "{} {}-{}: {} {}{headers} body {}\n    ours   {:?}\n    theirs {:?}",
        difference.case.test,
        difference.case.mutation,
        difference.case.placement,
        escape(&difference.request.method),
        escape(&difference.request.uri),
        escape(&difference.request.body),
        difference.ours,
        difference.theirs,
    )
}

/// Prints the differences by class and fails on those no skip entry covers; returns how many were explained.
fn judge(name: &str, compared: usize, differences: &[Difference], started: Instant) {
    let mut unexplained: BTreeMap<String, Vec<&Difference>> = BTreeMap::new();
    let mut explained: BTreeMap<String, usize> = BTreeMap::new();
    for difference in differences {
        let gap = Gap::of(&difference.ours, &difference.theirs);
        match skip::explain(
            &gap,
            &difference.ours,
            &difference.theirs,
            &difference.request,
        ) {
            Some(entry) => *explained.entry(entry).or_default() += 1,
            None => unexplained.entry(gap.class()).or_default().push(difference),
        }
    }
    eprintln!(
        "{name}: {compared} requests compared, {} differ, {} explained by the skip list, {} not, in {:.1?}",
        differences.len(),
        explained.values().sum::<usize>(),
        unexplained.values().map(Vec::len).sum::<usize>(),
        started.elapsed(),
    );
    for (entry, count) in &explained {
        eprintln!("  explained {count:>6}  {entry}");
        for name in entry.split(" + ") {
            eprintln!("    {name}: {}", skip::reason(name).unwrap_or_default());
        }
    }
    for (class, found) in &unexplained {
        eprintln!("  UNEXPLAINED {:>6}  {class}", found.len());
        let shown = env::var(SHOWN_ENV)
            .ok()
            .and_then(|shown| shown.parse().ok())
            .unwrap_or(SHOWN);
        for difference in found.iter().take(shown) {
            eprintln!("    {}", describe(difference));
        }
    }
    assert!(
        unexplained.is_empty(),
        "{} differences from Coraza that the skip list does not explain",
        unexplained.values().map(Vec::len).sum::<usize>()
    );
}

fn stages() -> Option<&'static [Stage]> {
    static STAGES: OnceLock<Option<Vec<Stage>>> = OnceLock::new();
    STAGES.get_or_init(|| payload::stages(WORKSPACE)).as_deref()
}

/// Whether the oracle and the CRS are there; fails in CI when not.
fn ready() -> bool {
    let Some(oracle) = shared() else {
        return false;
    };
    if oracle.has_crs() {
        return true;
    }
    assert!(!in_ci(), "no CRS directory: set FOULWAF_CRS_DIR");
    eprintln!("skipped: no CRS directory (set FOULWAF_CRS_DIR)");
    false
}

fn sample() -> u64 {
    match env::var(SAMPLE_ENV) {
        Ok(sample) => sample
            .parse::<u64>()
            .ok()
            .filter(|sample| *sample > 0)
            .expect("FOULWAF_SCORE_SAMPLE is a number above 0"),
        Err(_) => DEFAULT_SAMPLE,
    }
}

/// A seed for a payload and a mutation; and the draw of a combination.
fn mix(parts: &[u64]) -> u64 {
    let mut rng = Rng::new(SEED);
    for part in parts {
        rng = Rng::new(rng.next() ^ part);
    }
    rng.next()
}

#[test]
fn regression_requests_score_as_coraza_scores_them() {
    let Some(stages) = stages() else { return };
    if !ready() {
        return;
    }
    let started = Instant::now();
    eprintln!("regression: {} requests", stages.len());
    let cases = stages.iter().map(|stage| {
        (
            Case {
                test: stage.test.clone(),
                mutation: "as-sent",
                placement: "as-sent",
            },
            Request {
                method: stage.request.method.clone(),
                uri: stage.request.uri.clone(),
                headers: stage.request.headers.clone(),
                body: stage.request.body.clone(),
            },
        )
    });
    let (compared, differences) = compare(cases);
    judge("regression", compared, &differences, started);
}

/// D148: the requests on which Coraza's `@rx` reads characters where the byte regexes alone did not match, which the
/// sample of `just check` misses: 942330's ``^(?:.?["'`]$`` on a full-width quote before an apostrophe (942330-1's
/// payload, full-width mutation, `%EF%BC%82%27`), and 932237's `pip[^\s\x0b]{1,10}\b` on a full-width
/// `java.io.PipedReader` in the path (a payload of 944130's tests). Coraza matches each rule, so the test is not vacuous.
#[test]
fn values_read_as_characters_score_as_coraza_scores_them() {
    if !ready() {
        return;
    }
    let cases = [
        (942_330, Placement::Query, "＂'"),
        (932_237, Placement::Path, "java.io.PipｅｄＲｅader"),
    ];
    for (rule, placement, value) in cases {
        let request = placement
            .request(value.as_bytes())
            .expect("the placement carries the value");
        let theirs = theirs(&request)
            .expect("the oracle answers")
            .expect("the oracle compares the request");
        assert!(theirs.matched.contains(&rule), "Coraza matches {rule}");
        assert_eq!(ours(&request), theirs, "{rule} on {value}");
    }
}

/// The suffix of the `User-Agent` that rule 905110 reads.
const DUMMY: &[u8] = b" (internal dummy connection)";

/// D226: 905110 (`REQUEST-905-COMMON-EXCEPTIONS.conf`) removes every CRS rule for Apache's internal dummy connection
/// from `127.0.0.1`, the client of both sides here, and `@ipMatch` is what lets it. The request carries an attack
/// in `User-Agent`; with the dummy-connection suffix, the exact request line `GET / HTTP/1.1` or `OPTIONS * HTTP/1.1`
/// and the loopback client, Coraza scores nothing, and in each of the three requests that fail one condition it scores.
/// (905100 needs the request line `GET /` with no protocol, which the oracle never sends: the test cannot reach it.)
#[test]
fn the_loopback_exception_scores_as_coraza_scores_it() {
    if !ready() {
        return;
    }
    let attack = b"<script>alert(1)</script>";
    let request = |method: &[u8], uri: &[u8], suffix: &[u8]| Request {
        method: method.to_vec(),
        uri: uri.to_vec(),
        headers: vec![
            (b"Host".to_vec(), b"localhost".to_vec()),
            (b"User-Agent".to_vec(), [attack.as_slice(), suffix].concat()),
        ],
        body: Vec::new(),
    };
    let removed = [
        request(b"GET", b"/", DUMMY),
        request(b"OPTIONS", b"*", DUMMY),
    ];
    let kept = [
        request(b"GET", b"/", b""),
        request(b"GET", b"/index", DUMMY),
        request(b"POST", b"/", DUMMY),
    ];
    for (request, is_removed) in removed
        .iter()
        .map(|r| (r, true))
        .chain(kept.iter().map(|r| (r, false)))
    {
        let theirs = theirs(request)
            .expect("the oracle answers")
            .expect("the oracle compares the request");
        assert_eq!(
            theirs.matched.is_empty(),
            is_removed,
            "Coraza on {request:?}: {theirs:?}"
        );
        assert_eq!(ours(request), theirs, "{request:?}");
    }
}

/// The matrix: payloads, mutations and placements, a sample of them; and how many (payload, mutation) pairs were
/// dropped because the mutation left the value as it was (the identity is kept).
fn matrix(payloads: &[Payload], sample: u64) -> (Vec<(Case, Request)>, usize) {
    let mut out = Vec::new();
    let mut dropped = 0_usize;
    for (p, payload) in payloads.iter().enumerate() {
        for (m, mutation) in Mutation::ALL.iter().enumerate() {
            let mut rng = Rng::new(mix(&[p as u64, m as u64]));
            let value = mutation.apply(&mut rng, &payload.value);
            if *mutation != Mutation::Identity && value == payload.value {
                dropped = dropped.saturating_add(1);
                continue;
            }
            for (l, placement) in Placement::ALL.iter().enumerate() {
                if !mix(&[p as u64, m as u64, l as u64]).is_multiple_of(sample) {
                    continue;
                }
                if let Some(request) = placement.request(&value) {
                    out.push((
                        Case {
                            test: payload.test.clone(),
                            mutation: mutation.name(),
                            placement: placement.name(),
                        },
                        request,
                    ));
                }
            }
        }
    }
    (out, dropped)
}

#[test]
fn mutated_payloads_in_every_placement_score_as_coraza_scores_them() {
    let Some(stages) = stages() else { return };
    if !ready() {
        return;
    }
    let started = Instant::now();
    let payloads = payload::payloads(stages);
    let sample = sample();
    let (cases, dropped) = matrix(&payloads, sample);
    eprintln!(
        "matrix: {} payloads x {} mutations x {} placements, one in {sample}: {} requests ({dropped} payload x mutation \
         pairs dropped: the mutation left the value as it was)",
        payloads.len(),
        Mutation::ALL.len(),
        Placement::ALL.len(),
        cases.len()
    );
    let (compared, differences) = compare(cases);
    judge("matrix", compared, &differences, started);
}
