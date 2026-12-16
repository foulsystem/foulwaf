//! The body intake and the `urlencoded` processor against Coraza's, through the oracle (D22, D28; plan M0.11 task 6).
//!
//! Two corpora go to both engines as one POST each, driven through a real [`Transaction`] on one side and the oracle
//! on the other, and the same things are compared: the processor chosen, `ARGS_POST`, `REQUEST_BODY` and its length,
//! the error and limit flags, and the interruption the intake raised, in full: rule id and status (`transaction.go:948-955`).
//!
//! 1. every request of the CRS regression suite that has a body, as the runner sends it;
//! 2. a seeded random corpus of bodies (the bytes the parser reads), `Content-Type` headers (none, one, two, with
//!    Unicode space in front) and limits, a third of them written in two chunks.
//!
//! The oracle is built from `oracle/` (`just oracle`) or taken from `FOULWAF_ORACLE_BIN`. Without it the test skips
//! locally and fails when `CI` is set (`foulwaf_oracle_client`).
//!
//! Three things differ by design (D59):
//!
//! - Coraza keeps `ARGS_POST` in a map by lower-cased name and loses all but one of the names that differ only in
//!   case (`same_args`): the test accepts that, and this engine keeps them all.
//! - Only `URLENCODED` is parsed here. The intake does not depend on the processor, so the interruption and
//!   `INBOUND_DATA_ERROR` are compared for every `Content-Type`; but for `XML`, `JSON` and `MULTIPART` Coraza parses
//!   bodies this engine does not yet, and its rules 200002 and 200003 may interrupt for what the parse finds, with a
//!   rule id other than 0: only the intake interruption (rule id 0) is compared there, and the comparison stops at
//!   the name of the processor, or before it for `XML` and `JSON`, whose names the rules choose.
//! - `RAW`, which Coraza has and CRS never selects, is not in the corpus: `Content-Type` cannot choose it.

use std::collections::BTreeMap;
use std::path::Path;

use foulwaf_conformance::corpus::Corpus;
use foulwaf_conformance::request;
use foulwaf_oracle_client::{
    BodyOutcome, BodyRequest, Error, LimitAction as OracleAction, in_ci, shared,
};

use super::*;
use crate::program::{Program, Resolver, Source};
use crate::transaction::Connection;
use crate::transform::Transformation;

struct NoFiles;

impl Resolver for NoFiles {
    fn resolve(&self, _path: &str) -> Option<Vec<u8>> {
        None
    }
}

/// The regression suite, below the workspace root.
const CORPUS_DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../third_party/coreruleset/tests/regression/tests"
);

/// How many random requests are compared. The generator is deterministic: the same seed, the same requests.
const RANDOM_REQUESTS: usize = 4_000;
const SEED: u64 = 0x0F00_1FA1_0011_0001;

/// What the parser reads, so that random bodies reach its branches.
const TOKENS: &[&[u8]] = &[
    b"a",
    b"b",
    b"key",
    b"Key",
    b"KEY",
    b"=",
    b"==",
    b"&",
    b"&&",
    b";",
    b"+",
    b"%",
    b"%%",
    b"%4",
    b"%41",
    b"%zz",
    b"%2",
    b"%25",
    b"%00",
    b"%3D",
    b"%26",
    b"%u0041",
    b"%ff",
    b"%e9",
    b" ",
    b"\t",
    b"\r\n",
    b"\0",
    b"\xc3\xa9",
    b"\xff",
    b"\x80",
    b"<script>",
    b"1",
    b"=1&",
    b"a=1",
    b"x=%",
    b"&a=",
    b"[",
    b"]",
    b"a[b]=c",
];

/// The `Content-Type` headers the random requests send, each as the list of its values in order: what selects the
/// processor, and what does not. Only the first of several selects it (`transaction.go:395-415`); `\xc2\xa0` is
/// U+00A0, `\xe3\x80\x80` U+3000 and `\xe2\x80\xa8` U+2028: space to `strings.TrimSpace`, though not to ASCII.
const CONTENT_TYPES: &[&[&[u8]]] = &[
    &[b"application/x-www-form-urlencoded"],
    &[b"application/x-www-form-urlencoded"],
    &[b"application/x-www-form-urlencoded"],
    &[b"Application/X-WWW-Form-Urlencoded; charset=UTF-8"],
    &[b"  application/x-www-form-urlencoded"],
    &[b"\xc2\xa0application/x-www-form-urlencoded"],
    &[b"\xe3\x80\x80\xe2\x80\xa8application/x-www-form-urlencoded"],
    &[b"\xc2\xa0multipart/form-data; boundary=x"],
    &[b"application/x-www-form-urlencoded-x"],
    &[b"x application/x-www-form-urlencoded"],
    &[b"text/plain"],
    &[b"application/octet-stream"],
    &[b"application/json"],
    &[b"text/xml"],
    &[b"multipart/form-data; boundary=x"],
    &[b"text/plain", b"application/x-www-form-urlencoded"],
    &[b"application/x-www-form-urlencoded", b"text/plain"],
    &[b"application/x-www-form-urlencoded", b"application/json"],
    &[b""],
    &[],
];

/// The limits the random requests set, in bytes: `None` keeps the default, which no body reaches.
const LIMITS: &[Option<usize>] = &[None, None, None, Some(1), Some(5), Some(16), Some(64)];

/// `SplitMix64`: a deterministic generator without a dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number below `bound`, which is not zero.
    fn below(&mut self, bound: usize) -> usize {
        let bound = u64::try_from(bound).unwrap_or(u64::MAX).max(1);
        usize::try_from(self.next() % bound).unwrap_or(0)
    }
}

/// One POST both engines get.
struct Case {
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<u8>,
    limit: Option<usize>,
    action: LimitAction,
    /// The body goes in two chunks, the first this long, when that falls inside the body.
    split: Option<usize>,
}

impl Case {
    fn to_request(&self) -> BodyRequest {
        BodyRequest {
            headers: self.headers.clone(),
            body: self.body.clone(),
            limit: self.limit,
            action: Some(match self.action {
                LimitAction::Reject => OracleAction::Reject,
                LimitAction::ProcessPartial => OracleAction::ProcessPartial,
            }),
            split: self.split,
        }
    }

    /// The chunks of the body, as the oracle writes them: two when `split` is inside the body, else one.
    fn chunks(&self) -> Vec<&[u8]> {
        match self.split.and_then(|at| self.body.split_at_checked(at)) {
            Some((first, second)) if !first.is_empty() && !second.is_empty() => vec![first, second],
            _ => vec![&self.body],
        }
    }
}

/// What this engine made of a [`Case`], in the terms of a [`BodyOutcome`].
struct Ours {
    processor: String,
    args_post: Vec<(Vec<u8>, Vec<u8>)>,
    request_body: Vec<u8>,
    request_body_length: Vec<u8>,
    reqbody_error: bool,
    reqbody_error_msg: Vec<u8>,
    arguments_limit_reached: bool,
    inbound_data_error: bool,
    /// The rule id and the status of the interruption phase 2 returned.
    interruption: Option<(u32, u16)>,
}

/// Runs `case` through a [`Transaction`] of a program with the limit and the action of the case, as the integration
/// would: the headers, each chunk, then phase 2. A chunk that is refused ends the writes, as the oracle's do.
fn ours(case: &Case) -> Ours {
    let limit = case.limit.map_or_else(String::new, |limit| {
        format!("SecRequestBodyLimit {limit}\n")
    });
    let action = match case.action {
        LimitAction::Reject => "Reject",
        LimitAction::ProcessPartial => "ProcessPartial",
    };
    let text = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n{limit}SecRequestBodyLimitAction {action}\n"
    );
    let sources = [Source {
        name: "body.conf",
        text: text.as_bytes(),
    }];
    let program = Program::compile(&sources, &NoFiles).expect("the directives compile");
    let mut transaction = program.transaction(Connection {
        client_addr: "192.0.2.1".parse().expect("an address"),
        client_port: 51000,
        server_addr: "198.51.100.7".parse().expect("an address"),
        server_port: 80,
    });
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    for (name, value) in &case.headers {
        transaction.request_header(name, value);
    }
    transaction.process_request_headers().expect("phase 1");
    for chunk in case.chunks() {
        if transaction.request_body_chunk(chunk).is_err() {
            break;
        }
    }
    let interruption = transaction
        .process_request_body()
        .expect("phase 2")
        .map(|interruption| (interruption.rule_id, interruption.status));
    let c = transaction.collections();
    let bytes = |variable| {
        c.scalar(variable)
            .map_or_default(|stored| stored.value.to_vec())
    };
    let flag = |variable| bytes(variable) == b"1";
    let args_post: Vec<(Vec<u8>, Vec<u8>)> = c
        .args_post
        .iter()
        .map(|entry| (entry.name.to_vec(), entry.value.to_vec()))
        .collect();
    Ours {
        processor: String::from_utf8_lossy(&bytes(Variable::ReqbodyProcessor)).into_owned(),
        args_post,
        request_body: bytes(Variable::RequestBody),
        request_body_length: bytes(Variable::RequestBodyLength),
        reqbody_error: flag(Variable::ReqbodyError),
        reqbody_error_msg: bytes(Variable::ReqbodyErrorMsg),
        arguments_limit_reached: flag(Variable::ArgumentsLimitReached),
        inbound_data_error: flag(Variable::InboundDataError),
        interruption,
    }
}

/// Whether Coraza's `ARGS_POST` is ours, up to what Coraza loses (D59).
///
/// The `urlencoded` processor parses into a map by the *exact* name, then `Set`s each name into the case-insensitive
/// collection (`coraza 4e7f9751:internal/bodyprocessors/urlencoded.go:31-33`, `internal/collections/map.go:161-178`),
/// and `Set` replaces what the lower-cased name already holds. So of the names that differ only in case, a random
/// one survives, with all its values; the others are gone, which hides an argument from the rules. This engine keeps
/// them all. The test accepts Coraza's side when each lower-cased name is there with exactly the values of one of
/// the exact names behind it.
fn same_args(ours: &[(Vec<u8>, Vec<u8>)], theirs: &[(Vec<u8>, Vec<u8>)]) -> bool {
    let ours = by_lowercase_name(ours);
    let theirs = by_lowercase_name(theirs);
    ours.keys().eq(theirs.keys())
        && ours.iter().all(|(lower, ours)| {
            let Some(theirs) = theirs.get(lower) else {
                return false;
            };
            // The values of one exact name, in order: what survives.
            ours.iter().any(|(survivor, _)| {
                let one: Group<'_> = ours
                    .iter()
                    .filter(|(name, _)| name == survivor)
                    .copied()
                    .collect();
                one == *theirs
            })
        })
}

/// The pairs of one lower-cased name, in order.
type Group<'p> = Vec<(&'p [u8], &'p [u8])>;

fn by_lowercase_name(pairs: &[(Vec<u8>, Vec<u8>)]) -> BTreeMap<Vec<u8>, Group<'_>> {
    let mut groups: BTreeMap<Vec<u8>, Group<'_>> = BTreeMap::new();
    for (name, value) in pairs {
        groups
            .entry(go_lowercase(name))
            .or_default()
            .push((name.as_slice(), value.as_slice()));
    }
    groups
}

/// Go's `strings.ToLower`, which `collections.Map` keys by: a byte that is not UTF-8 becomes U+FFFD, so names that
/// differ in such bytes share a key (`coraza 4e7f9751:internal/collections/map.go:162-165`). This is the engine's own
/// `lowercase`, which `tests/transform_parity.rs` holds to Go's.
fn go_lowercase(name: &[u8]) -> Vec<u8> {
    Transformation::Lowercase.apply(name).value.into_owned()
}

/// The differences between this engine and the oracle on `case`; empty when there are none.
fn differences(case: &Case, theirs: &BodyOutcome) -> Vec<String> {
    let ours = ours(case);
    let mut found = Vec::new();
    let mut check = |what: &str, same: bool, ours: String, theirs: String| {
        if !same {
            found.push(format!("{what}: ours {ours}, Coraza {theirs}"));
        }
    };
    let their_processor = String::from_utf8_lossy(&theirs.processor).into_owned();
    // The intake does not depend on the processor: the interruption (status 413, rule id 0) and the flag are compared
    // for every `Content-Type`. Where Coraza parses a body this engine does not yet, its rules 200002 and 200003 may
    // interrupt for what the parse finds (D59), with a rule id other than 0: those are not the intake's.
    let parsed_by_coraza_only = matches!(their_processor.as_str(), "XML" | "JSON" | "MULTIPART");
    let their_interruption = theirs
        .interruption
        .as_ref()
        .map(|interruption| (interruption.rule_id, interruption.status))
        .filter(|(rule_id, _)| !parsed_by_coraza_only || *rule_id == 0);
    check(
        "interruption",
        ours.interruption == their_interruption,
        format!("{:?}", ours.interruption),
        format!("{:?}", theirs.interruption),
    );
    check(
        "INBOUND_DATA_ERROR",
        ours.inbound_data_error == theirs.inbound_data_error,
        ours.inbound_data_error.to_string(),
        theirs.inbound_data_error.to_string(),
    );
    // `XML` and `JSON` come from rules 200000, 200001 and 200006 of `coraza.conf-recommended`, which this harness
    // does not run (`state/request.rs` picks forms and multipart by prefix, as `AddRequestHeader` does).
    if matches!(their_processor.as_str(), "XML" | "JSON") {
        return found;
    }
    check(
        "processor",
        ours.processor == their_processor,
        ours.processor.clone(),
        their_processor.clone(),
    );
    // A refused body stops before the processor: what the processor sets is not compared.
    if ours.interruption.is_some() || ours.processor != "URLENCODED" {
        return found;
    }
    check(
        "ARGS_POST",
        same_args(&ours.args_post, &theirs.args_post),
        format!("{:?}", ours.args_post),
        format!("{:?}", theirs.args_post),
    );
    check(
        "REQUEST_BODY",
        ours.request_body == theirs.request_body,
        format!("{:?}", ours.request_body),
        format!("{:?}", theirs.request_body),
    );
    check(
        "REQUEST_BODY_LENGTH",
        ours.request_body_length == theirs.request_body_length,
        format!("{:?}", ours.request_body_length),
        format!("{:?}", theirs.request_body_length),
    );
    check(
        "REQBODY_ERROR",
        ours.reqbody_error == theirs.reqbody_error,
        ours.reqbody_error.to_string(),
        theirs.reqbody_error.to_string(),
    );
    check(
        "REQBODY_ERROR_MSG",
        ours.reqbody_error_msg == theirs.reqbody_error_msg,
        format!("{:?}", ours.reqbody_error_msg),
        format!("{:?}", theirs.reqbody_error_msg),
    );
    check(
        "URLENCODED_ERROR",
        !theirs.urlencoded_error,
        "never".to_owned(),
        theirs.urlencoded_error.to_string(),
    );
    check(
        "ARGUMENTS_LIMIT_REACHED",
        ours.arguments_limit_reached == theirs.arguments_limit_reached,
        ours.arguments_limit_reached.to_string(),
        theirs.arguments_limit_reached.to_string(),
    );
    found
}

/// Runs every case through the oracle and returns how many it compared; fails on the first one that differs.
fn compare(cases: impl IntoIterator<Item = Case>) -> usize {
    let Some(mut oracle) = shared() else {
        return 0;
    };
    let mut count = 0;
    for case in cases {
        let theirs = match oracle.body(&case.to_request()) {
            Ok(theirs) => theirs,
            Err(Error::Oracle { message, .. }) => {
                panic!("the oracle refused {:?}: {message}", case.body)
            }
            Err(error) => panic!("oracle body on {:?}: {error}", case.body),
        };
        let found = differences(&case, &theirs);
        assert!(
            found.is_empty(),
            "body {:?} with headers {:?}, limit {:?} {:?}, split {:?}:\n{}",
            String::from_utf8_lossy(&case.body),
            case.headers,
            case.limit,
            case.action,
            case.split,
            found.join("\n")
        );
        count += 1;
    }
    count
}

/// Every request of the suite with a body, as the runner builds it. `None` when there is no suite.
fn regression_cases() -> Option<Vec<Case>> {
    let root = Path::new(CORPUS_DIR);
    if !root.is_dir() {
        assert!(
            !in_ci(),
            "no regression suite at {CORPUS_DIR}: git submodule update --init"
        );
        eprintln!("skipped the regression corpus: no suite at {CORPUS_DIR}");
        return None;
    }
    let corpus = Corpus::load(root).expect("the suite loads");
    let mut cases = Vec::new();
    for test in corpus.tests() {
        for stage in &test.test.stages {
            let Ok(request) = request::build(&stage.input) else {
                continue;
            };
            if request.body.is_empty() {
                continue;
            }
            cases.push(Case {
                headers: request.headers,
                body: request.body,
                limit: None,
                action: LimitAction::Reject,
                split: None,
            });
        }
    }
    Some(cases)
}

/// Seeded bodies, `Content-Type` values and limits.
fn random_cases() -> Vec<Case> {
    let mut rng = Rng(SEED);
    (0..RANDOM_REQUESTS)
        .map(|_| {
            let mut body = Vec::new();
            for _ in 0..rng.below(14) {
                if rng.below(10) < 8 {
                    body.extend_from_slice(
                        TOKENS
                            .get(rng.below(TOKENS.len()))
                            .copied()
                            .unwrap_or_default(),
                    );
                } else {
                    body.push(u8::try_from(rng.below(256)).unwrap_or(0));
                }
            }
            let headers = CONTENT_TYPES
                .get(rng.below(CONTENT_TYPES.len()))
                .copied()
                .unwrap_or_default()
                .iter()
                .map(|value| (b"Content-Type".to_vec(), value.to_vec()))
                .collect();
            let limit = LIMITS.get(rng.below(LIMITS.len())).copied().flatten();
            let action = if rng.below(2) == 0 {
                LimitAction::Reject
            } else {
                LimitAction::ProcessPartial
            };
            // One body in three goes in two chunks, cut anywhere (an end leaves one chunk).
            let split = (rng.below(3) == 0).then(|| rng.below(body.len().saturating_add(1)));
            Case {
                headers,
                body,
                limit,
                action,
                split,
            }
        })
        .collect()
}

#[test]
fn the_regression_suite_bodies_parse_as_coraza_parses_them() {
    if shared().is_none() {
        return;
    }
    if let Some(cases) = regression_cases() {
        let count = compare(cases);
        eprintln!("compared {count} regression requests");
    }
}

#[test]
fn random_bodies_parse_as_coraza_parses_them() {
    let count = compare(random_cases());
    eprintln!("compared {count} random requests");
}
