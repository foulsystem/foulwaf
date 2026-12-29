// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The body intake and the `urlencoded`, `json`, `xml` and `multipart` processors against Coraza's, through the
//! oracle (D22, D28; plan M0.11 task 6, M1 items 3 and 4, M2 item 1).
//!
//! Twelve corpora go to both engines as one POST each, driven through a real [`Transaction`] on one side and the oracle
//! on the other, and the same things are compared: the processor chosen, `ARGS_POST`, `REQUEST_BODY` and its length,
//! the error and limit flags, and the interruption, in full: rule id and status (`transaction.go:1163-1170`). Both run
//! the request side of `coraza.conf-recommended` that chooses the processor and reads the flags: rule 200000 chooses
//! `XML`, 200001 and 200006 choose `JSON`, 200005 and 200002 deny on the argument limit and on a body error, 200010
//! and 200011 on the charset. For `XML`
//! the two collections `XML://@*` and `XML:/*` are compared too, in order.
//!
//! 1. every request of the CRS regression suite that has a body, as the runner sends it;
//! 2. a seeded random corpus of bodies (the bytes the parser reads), `Content-Type` headers (none, one, two, with
//!    Unicode space in front) and limits, a third of them written in two chunks;
//! 3. JSON documents of every shape the flattening has a branch for, each cut at every byte, and written in two
//!    chunks at every byte;
//! 4. nesting around the default depth limit of 1024;
//! 5. a seeded random corpus of JSON text, with `Content-Type` values that choose `JSON` and those that do not,
//!    and the argument, depth and body limits;
//! 6. XML documents of every shape the reader has a branch for (D65), each cut at every byte, and written in two
//!    chunks at every byte;
//! 7. the XML documents under every `Content-Type` and body limit;
//! 8. XML nesting a hundred thousand deep, closed and not, and the billion-laughs and quadratic-blowup documents;
//! 9. a seeded random corpus of XML text under the `Content-Type` values that choose `XML` and those that do not;
//! 10. the `multipart` corpora of [`multipart`]: documents of every shape the reader has a branch for (D68), each cut
//!     at every byte and written in two chunks at every byte, under every `Content-Type` and body limit, and a
//!     seeded random corpus;
//! 11. the random corpus of 2 again, with this engine given a prefix of the body and the whole length through
//!     `request_body_truncated` (D92), Coraza the whole body: only the refusal and `INBOUND_DATA_ERROR` are compared,
//!     since a prefix does not parse as the whole does;
//! 12. the corpora of 2 and 11 again under `SecRuleEngine DetectionOnly`, which makes `Reject` `ProcessPartial` (D135).
//!
//! The oracle is built from `oracle/` (`just oracle`) or taken from `FOULWAF_ORACLE_BIN`. Without it the test skips
//! locally and fails when `CI` is set (`foulwaf_oracle_client`).
//!
//! Two things differ by design (D59):
//!
//! - `RAW`, which Coraza has and CRS never selects, is not in the corpus: `Content-Type` cannot choose it.
//! - `REQBODY_PROCESSOR_ERROR` and its message are no variable of this engine (D2, D43): they are held to follow from
//!   `REQBODY_ERROR` and its message, in Coraza's own answer.

use std::collections::BTreeMap;
use std::path::Path;

use foulwaf_conformance::corpus::Corpus;
use foulwaf_conformance::request;
use foulwaf_oracle_client::{
    BodyOutcome, BodyRequest, Error, LimitAction as OracleAction, in_ci, shared,
};

mod multipart;

use super::*;
use crate::compile::DEFAULT_BODY_LIMIT;
use crate::program::{Program, Resolver, Source};
use crate::state::entries::Entries;
use crate::transaction::{Connection, Outcome, UniqueId};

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
const RANDOM_JSON_REQUESTS: usize = 6_000;
const RANDOM_XML_REQUESTS: usize = 8_000;
const RANDOM_MULTIPART_REQUESTS: usize = 12_000;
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
/// processor, and what does not. Only the first of several selects it (`transaction.go:464-488`); `\xc2\xa0` is
/// U+00A0, `\xe3\x80\x80` U+3000 and `\xe2\x80\xa8` U+2028: space to `strings.TrimSpace`, though not to ASCII.
const CONTENT_TYPES: &[&[&[u8]]] = &[
    &[b"application/x-www-form-urlencoded"],
    &[b"application/x-www-form-urlencoded"],
    &[b"application/x-www-form-urlencoded"],
    &[b"Application/X-WWW-Form-Urlencoded; charset=UTF-8"],
    &[b"application/x-www-form-urlencoded; charset=\"utf-7\""],
    &[b"application/x-www-form-urlencoded; charset=utf-8; charset=utf-8"],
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

/// The request side of `coraza.conf-recommended` that reads and sets what the processors do, and the charset rules
/// 200010 and 200011 that deny on the `Content-Type` the corpora send (the oracle's copy of the file is
/// `oracle/harness/score.go`; its body runner removes rule 200013, so that requests with several `Content-Type`
/// headers still reach the processors).
const RULES: &str = r#"
SecRule REQUEST_HEADERS:Content-Type "^[^a-z]*(?:application(?:/soap\+|/)|text/)xml" \
    "id:'200000',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=XML"
SecRule REQUEST_HEADERS:Content-Type "^[^a-z]*application/json" \
    "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule REQUEST_HEADERS:Content-Type "^[^a-z]*application/[^\s;,]*[+]json" \
    "id:'200006',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" \
    "id:'200005',phase:2,t:none,log,deny,status:400,msg:'Argument limit reached; request rejected (request body)'"
SecRule REQBODY_ERROR "!@eq 0" \
    "id:'200002',phase:2,t:none,log,deny,status:400,msg:'Failed to parse request body.',logdata:'%{reqbody_error_msg}',severity:2"
SecRule REQUEST_HEADERS:Content-Type "@rx charset" \
    "id:'200010',phase:2,t:none,t:lowercase,log,deny,status:400, \
    msg:'Request body charset is not allowed.',logdata:'%{MATCHED_VAR}',severity:2,chain"
    SecRule REQUEST_HEADERS:Content-Type "!@rx charset\s*=\s*\"?(?:utf-8|utf8|us-ascii|iso-8859-1|iso-8859-15|windows-1252)\"?\s*(?:;|$)" \
        "t:none,t:lowercase"
SecRule REQUEST_HEADERS:Content-Type "@rx charset.*charset" \
    "id:'200011',phase:2,t:none,t:lowercase,log,deny,status:400, \
    msg:'Request body charset is declared more than once.',logdata:'%{MATCHED_VAR}',severity:2"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" \
    "id:'200003',phase:2,t:none,log,deny,status:400,msg:'Multipart request body failed strict validation.'"
"#;

/// One POST both engines get.
struct Case {
    headers: Vec<(Vec<u8>, Vec<u8>)>,
    body: Vec<u8>,
    limit: Option<usize>,
    action: LimitAction,
    /// The body goes in two chunks, the first this long, when that falls inside the body.
    split: Option<usize>,
    /// `SecArgumentsLimit`; `None` keeps the 1000 of `coraza.conf-recommended`.
    arguments_limit: Option<usize>,
    /// `SecRequestBodyJsonDepthLimit`; `None` keeps the 1024 of `coraza.conf-recommended`.
    json_depth_limit: Option<usize>,
    /// This engine is given only this many bytes of the body, in one chunk, then `request_body_truncated` with the
    /// whole length (D92); the oracle gets the whole body. `None` gives both the whole body.
    kept: Option<usize>,
    /// `SecRuleEngine DetectionOnly` after the `On` of both sides (D135).
    detection_only: bool,
}

impl Case {
    /// A POST of `body` with one `Content-Type`, and the defaults of `coraza.conf-recommended`.
    fn json(content_type: &[u8], body: &[u8]) -> Self {
        Self {
            headers: vec![(b"Content-Type".to_vec(), content_type.to_vec())],
            body: body.to_vec(),
            limit: None,
            action: LimitAction::Reject,
            split: None,
            arguments_limit: None,
            json_depth_limit: None,
            kept: None,
            detection_only: false,
        }
    }

    /// The size `SecRequestBodyLimit` has in the oracle: Coraza's default when the case sets none, `DEFAULT_BODY_LIMIT`.
    fn limit_or_default(&self) -> usize {
        self.limit.unwrap_or(DEFAULT_BODY_LIMIT.get())
    }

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
            arguments_limit: self.arguments_limit,
            json_depth_limit: self.json_depth_limit,
            detection_only: self.detection_only,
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
#[expect(
    clippy::struct_excessive_bools,
    reason = "it mirrors the flags of the oracle's answer, one for one"
)]
struct Ours {
    processor: String,
    args_post: Vec<(Vec<u8>, Vec<u8>)>,
    /// The entries `XML://@*` and `XML:/*` hold, in order.
    xml_attributes: Vec<Vec<u8>>,
    xml_content: Vec<Vec<u8>>,
    files: Vec<(Vec<u8>, Vec<u8>)>,
    files_names: Vec<Vec<u8>>,
    files_combined_size: Vec<u8>,
    part_headers: Vec<(Vec<u8>, Vec<u8>)>,
    strict_error: bool,
    duplicate_part_header: bool,
    invalid_quoting: bool,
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
/// would: the headers, each chunk, then phase 2. A chunk that is refused ends the writes, as the oracle's do. For a
/// case that [`Case::kept`], the one chunk is the prefix, and the call that reports the whole length follows it. Each
/// program is compiled once and kept in `programs` under its directives: the cases share a few, and a compile per case
/// outlasted the test's timeout under coverage once `@rx` built its twins (D148).
fn ours(case: &Case, programs: &mut BTreeMap<String, Program>) -> Ours {
    let limit = case.limit.map_or_else(String::new, |limit| {
        format!("SecRequestBodyLimit {limit}\n")
    });
    let action = match case.action {
        LimitAction::Reject => "Reject",
        LimitAction::ProcessPartial => "ProcessPartial",
    };
    let arguments = case
        .arguments_limit
        .map_or_else(String::new, |limit| format!("SecArgumentsLimit {limit}\n"));
    let depth = case.json_depth_limit.map_or_else(String::new, |limit| {
        format!("SecRequestBodyJsonDepthLimit {limit}\n")
    });
    let mode = if case.detection_only {
        "SecRuleEngine DetectionOnly\n"
    } else {
        ""
    };
    let text = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\n{limit}SecRequestBodyLimitAction {action}\n{arguments}{depth}{mode}{RULES}"
    );
    let program = programs.entry(text).or_insert_with_key(|text| {
        let sources = [Source {
            name: "body.conf",
            text: text.as_bytes(),
        }];
        Program::compile(&sources, &NoFiles).expect("the directives compile")
    });
    let mut transaction = program.transaction(
        Connection {
            client_addr: "192.0.2.1".parse().expect("an address"),
        },
        UniqueId::Absent,
        None,
    );
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    for (name, value) in &case.headers {
        transaction.request_header(name, value);
    }
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    if let Some(kept) = case.kept {
        let prefix = case.body.get(..kept).unwrap_or(&case.body);
        if transaction.request_body_chunk(prefix).is_ok() {
            let whole = u64::try_from(case.body.len()).expect("a length");
            let _ = transaction.request_body_truncated(whole); // in the Verdict
        }
    } else {
        for chunk in case.chunks() {
            if transaction.request_body_chunk(chunk).is_err() {
                break;
            }
        }
    }
    let interruption = match transaction.process_request_body().expect("phase 2") {
        Outcome::Interrupted(interruption) => Some((interruption.rule_id, interruption.status)),
        Outcome::Continue | Outcome::DeadlineExceeded => None,
    };
    let c = transaction.collections();
    let bytes = |variable| {
        c.scalar(variable)
            .map_or_default(|stored| stored.value.to_vec())
    };
    let flag = |variable| bytes(variable) == b"1";
    let pairs = |entries: &Entries<'_>| -> Vec<(Vec<u8>, Vec<u8>)> {
        entries
            .iter()
            .map(|entry| (entry.name.to_vec(), entry.value.to_vec()))
            .collect()
    };
    let args_post = pairs(&c.args_post);
    let xml = |name: &[u8]| -> Vec<Vec<u8>> {
        c.xml
            .iter()
            .filter(|entry| &*entry.name == name)
            .map(|entry| entry.value.to_vec())
            .collect()
    };
    Ours {
        processor: String::from_utf8_lossy(&bytes(Variable::ReqbodyProcessor)).into_owned(),
        args_post,
        xml_attributes: xml(b"//@*"),
        xml_content: xml(b"/*"),
        files: pairs(&c.files),
        files_names: c
            .files_names
            .iter()
            .map(|entry| entry.value.to_vec())
            .collect(),
        files_combined_size: bytes(Variable::FilesCombinedSize),
        part_headers: pairs(&c.part_headers),
        strict_error: flag(Variable::MultipartStrictError),
        duplicate_part_header: flag(Variable::MultipartDuplicatePartHeader),
        invalid_quoting: flag(Variable::MultipartInvalidQuoting),
        request_body: bytes(Variable::RequestBody),
        request_body_length: bytes(Variable::RequestBodyLength),
        reqbody_error: flag(Variable::ReqbodyError),
        reqbody_error_msg: bytes(Variable::ReqbodyErrorMsg),
        arguments_limit_reached: flag(Variable::ArgumentsLimitReached),
        inbound_data_error: flag(Variable::InboundDataError),
        interruption,
    }
}

/// Whether Coraza's `ARGS_POST` is ours, up to the order of the names. Every processor `Add`s each entry
/// (`coraza v3.9.0:internal/bodyprocessors/urlencoded.go:30-36`, `json.go:50-57`, `multipart.go:373-375`), so every
/// name keeps all its values, in order, and names that differ only in case all stay (D124). Coraza lists the values
/// grouped by lower-cased name (`internal/collections/map.go:191-215`), this engine in the order they came: only the
/// values of one exact name are in order on both sides.
fn same_args(ours: &[(Vec<u8>, Vec<u8>)], theirs: &[(Vec<u8>, Vec<u8>)]) -> bool {
    fn by_name(pairs: &[(Vec<u8>, Vec<u8>)]) -> BTreeMap<&[u8], Vec<&[u8]>> {
        let mut groups: BTreeMap<&[u8], Vec<&[u8]>> = BTreeMap::new();
        for (name, value) in pairs {
            groups.entry(name).or_default().push(value);
        }
        groups
    }
    by_name(ours) == by_name(theirs)
}

/// Whether the two variables Coraza sets besides `REQBODY_ERROR` and its message follow from them, as D63 relies on.
/// `REQBODY_ERROR_MSG` holds the reasons, each after the processor's name and joined by `; `: the argument limit's
/// first, then the processor's failure (`coraza v3.9.0:internal/corazawaf/transaction.go:1435-1453`, `:2169-2196`).
/// `REQBODY_PROCESSOR_ERROR` is 1 exactly when the processor failed, and its message is that failure's bare reason.
fn processor_error_derives(theirs: &BodyOutcome, processor: &str) -> bool {
    let prefix = [processor.as_bytes(), b": "].concat();
    let limit = [prefix.as_slice(), b"SecArgumentsLimit exceeded"].concat();
    let message = theirs.reqbody_error_msg.as_slice();
    let failure = match message.strip_prefix(limit.as_slice()) {
        Some([]) => &[][..],
        Some(rest) => rest.strip_prefix(b"; ").unwrap_or(message),
        None => message,
    };
    let processor_error = if failure.is_empty() {
        !theirs.reqbody_processor_error && theirs.reqbody_processor_error_msg.is_empty()
    } else {
        theirs.reqbody_processor_error
            && failure == [prefix.as_slice(), &theirs.reqbody_processor_error_msg].concat()
    };
    theirs.reqbody_error != message.is_empty() && processor_error
}

/// The differences between this engine and the oracle on `case`; empty when there are none.
fn differences(
    case: &Case,
    theirs: &BodyOutcome,
    programs: &mut BTreeMap<String, Program>,
) -> Vec<String> {
    let ours = ours(case, programs);
    let mut found = Vec::new();
    let mut check = |what: &str, same: bool, ours: String, theirs: String| {
        if !same {
            found.push(format!("{what}: ours {ours}, Coraza {theirs}"));
        }
    };
    if case.kept.is_some() {
        // A prefix does not parse as the whole body does: only what the size alone decides is compared (D92). The
        // refusal is the interruption of no rule, and the flag is set by a size that reaches the limit, as for a
        // chunk; below it this engine sets the flag for the truncation, and Coraza has none.
        let refusal =
            |interruption: Option<(u32, u16)>| interruption.filter(|(rule, _)| *rule == 0);
        let theirs_refusal = theirs
            .interruption
            .as_ref()
            .map(|interruption| (interruption.rule_id, interruption.status));
        check(
            "refusal",
            refusal(ours.interruption) == refusal(theirs_refusal),
            format!("{:?}", ours.interruption),
            format!("{:?}", theirs.interruption),
        );
        if case.body.len() >= case.limit_or_default() {
            check(
                "INBOUND_DATA_ERROR",
                ours.inbound_data_error == theirs.inbound_data_error,
                ours.inbound_data_error.to_string(),
                theirs.inbound_data_error.to_string(),
            );
        }
        return found;
    }
    let their_processor = String::from_utf8_lossy(&theirs.processor).into_owned();
    // The intake does not depend on the processor: the interruption (status 413, rule id 0) and the flag are compared
    // for every `Content-Type`.
    let their_interruption = theirs
        .interruption
        .as_ref()
        .map(|interruption| (interruption.rule_id, interruption.status));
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
    check(
        "processor",
        ours.processor == their_processor,
        ours.processor.clone(),
        their_processor.clone(),
    );
    // A body the intake refused (rule id 0) stops before the processor: what the processor sets is not compared.
    if matches!(ours.interruption, Some((0, _)))
        || !matches!(
            ours.processor.as_str(),
            "URLENCODED" | "JSON" | "XML" | "MULTIPART"
        )
    {
        return found;
    }
    check(
        "REQBODY_PROCESSOR_ERROR",
        processor_error_derives(theirs, &their_processor),
        "derived".to_owned(),
        format!(
            "{} {:?} for REQBODY_ERROR {} {:?}",
            theirs.reqbody_processor_error,
            theirs.reqbody_processor_error_msg,
            theirs.reqbody_error,
            theirs.reqbody_error_msg
        ),
    );
    check(
        "ARGS_POST",
        same_args(&ours.args_post, &theirs.args_post),
        format!("{:?}", ours.args_post),
        format!("{:?}", theirs.args_post),
    );
    check(
        "XML://@*",
        ours.xml_attributes == theirs.xml_attributes,
        format!("{:?}", ours.xml_attributes),
        format!("{:?}", theirs.xml_attributes),
    );
    check(
        "XML:/*",
        ours.xml_content == theirs.xml_content,
        format!("{:?}", ours.xml_content),
        format!("{:?}", theirs.xml_content),
    );
    let sorted = |pairs: &[(Vec<u8>, Vec<u8>)]| {
        let mut pairs = pairs.to_vec();
        pairs.sort();
        pairs
    };
    check(
        "FILES",
        ours.files == theirs.files,
        format!("{:?}", ours.files),
        format!("{:?}", theirs.files),
    );
    check(
        "FILES_NAMES",
        ours.files_names == theirs.files_names,
        format!("{:?}", ours.files_names),
        format!("{:?}", theirs.files_names),
    );
    check(
        "FILES_COMBINED_SIZE",
        ours.files_combined_size == theirs.files_combined_size,
        format!("{:?}", ours.files_combined_size),
        format!("{:?}", theirs.files_combined_size),
    );
    // Go ranges over a part's headers in a random order, and over the names of the collection too: a multiset.
    check(
        "MULTIPART_PART_HEADERS",
        sorted(&ours.part_headers) == sorted(&theirs.multipart_part_headers),
        format!("{:?}", sorted(&ours.part_headers)),
        format!("{:?}", sorted(&theirs.multipart_part_headers)),
    );
    // What is not random is the order of the names: Coraza's `Map` lists a name's lines together, names by first arrival
    // (`coraza v3.9.0:internal/collections/map.go:191-215`, D141, D143), as `Entries::group` does.
    let names = |pairs: &[(Vec<u8>, Vec<u8>)]| {
        let mut names: Vec<Vec<u8>> = pairs
            .iter()
            .map(|(name, _)| crate::transform::fold_key(name).into_owned())
            .collect();
        names.dedup();
        names
    };
    check(
        "MULTIPART_PART_HEADERS names",
        names(&ours.part_headers) == names(&theirs.multipart_part_headers),
        format!("{:?}", names(&ours.part_headers)),
        format!("{:?}", names(&theirs.multipart_part_headers)),
    );
    check(
        "MULTIPART_STRICT_ERROR",
        ours.strict_error == theirs.multipart_strict_error,
        ours.strict_error.to_string(),
        theirs.multipart_strict_error.to_string(),
    );
    check(
        "MULTIPART_DUPLICATE_PART_HEADER",
        ours.duplicate_part_header == theirs.multipart_duplicate_part_header,
        ours.duplicate_part_header.to_string(),
        theirs.multipart_duplicate_part_header.to_string(),
    );
    check(
        "MULTIPART_INVALID_QUOTING",
        ours.invalid_quoting == theirs.multipart_invalid_quoting,
        ours.invalid_quoting.to_string(),
        theirs.multipart_invalid_quoting.to_string(),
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
    let mut programs = BTreeMap::new();
    let mut count = 0;
    for case in cases {
        let theirs = match oracle.body(&case.to_request()) {
            Ok(theirs) => theirs,
            Err(Error::Oracle { message, .. }) => {
                panic!("the oracle refused {:?}: {message}", case.body)
            }
            Err(error) => panic!("oracle body on {:?}: {error}", case.body),
        };
        let found = differences(&case, &theirs, &mut programs);
        assert!(
            found.is_empty(),
            "body {:?} with headers {:?}, limit {:?} {:?}, split {:?}, kept {:?}, detection only {}:\n{}",
            String::from_utf8_lossy(&case.body),
            case.headers,
            case.limit,
            case.action,
            case.split,
            case.kept,
            case.detection_only,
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
                ..Case::json(b"", b"")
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
                ..Case::json(b"", b"")
            }
        })
        .collect()
}

/// The random corpus of [`random_cases`], with this engine given a prefix of each body and the whole length (D92).
/// The prefix is cut anywhere, the ends included, from the same seed so that the cuts are reproducible.
fn truncated_random_cases() -> Vec<Case> {
    let mut rng = Rng(SEED ^ 0x92);
    random_cases()
        .into_iter()
        .map(|case| {
            let kept = rng.below(case.body.len().saturating_add(1));
            Case {
                split: None,
                kept: Some(kept),
                ..case
            }
        })
        .collect()
}

/// The `Content-Type` values the JSON corpora send: what rules 200001 and 200006 choose `JSON` for, and what they
/// do not (`coraza.conf-recommended`: `^[^a-z]*application/json` and `^[^a-z]*application/[^\s;,]*[+]json`, on the
/// lower-cased value, so a prefix is enough, and neither white space in front nor a parameter matters).
const JSON_CONTENT_TYPES: &[&[u8]] = &[
    b"application/json",
    b"application/json",
    b"application/json",
    b"Application/JSON; charset=utf-8",
    b"application/jsonx",
    b"application/vnd.api+json",
    b"application/ld+json; profile=x",
    b"application/x.y-z+json",
    b"application/+json",
    b"application/a_b+json",
    b"application/a+jsonx",
    b"text/json",
    b" application/json",
    b"text/plain+json",
];

/// JSON documents, one per branch of the flattening (D43, D127): nesting, arrays with and without elements, members
/// holding an empty container, names used twice, dotted names, names that differ in case and names that fold, escapes
/// and the ways they are cut short, numbers, tokens, a root that is no container, text before and after the root, and
/// bytes that are not UTF-8.
const JSON_DOCUMENTS: &[&[u8]] = &[
    br#"{"data":{"name":"John","age":30,"tags":["a","b"]},"ok":true}"#,
    br#"[{"a":[1,{"b":null}]},[],{}]"#,
    br#"{"a":[[1,2],[3,[4,[5]]]],"b":{"c":{"d":{"e":"deep"}}}}"#,
    br#"{"a":1,"a":2,"A":3,"a.b":4,"a":{"b":5}}"#,
    br#"{"":1,"\u0000":2," ":3,".":4,"a.":5}"#,
    br#"{"n":[0,-0,1.50,1e5,1E+5,-1.5e-3,12345678901234567890,0.1e1]}"#,
    br#"{"t":true,"f":false,"z":null,"s":"","e":[],"o":{}}"#,
    br#"{"u":"\u00e9\u00E9\ud83d\ude00\ud83d\u0041\ude00\ud800\u0000x"}"#,
    br#"{"x":"\n\t\r\b\f\/\\\"","y":"\q\z","w":"a\u12"}"#,
    br#"{"\u0061\n":"k","\ud83d\ude00":1}"#,
    b"{\"raw\":\"\xc3\xa9 \xff \x80 \xe2\x82\",\"\xff\":1}",
    br#"  { "a" : [ 1 , 2 ] , "b" : { } }  "#,
    b"\t\r\n{\"a\":1}\r\n",
    b"5",
    b"-1.5e3",
    br#""just a string""#,
    b"true",
    b"null",
    b"[]",
    b"{}",
    b"[1,2,3]",
    b"[[[[[]]]]]",
    b"[\"a\",[\"b\"],{\"c\":\"d\"}]",
    br#"{"a":1}"b":2"#,
    br#"{"a":1}{"b":2}"#,
    br#"{"a":1,}"#,
    b"[1,]",
    b"{a:1}",
    b"{'a':1}",
    br#"{"a":01}"#,
    br#"{"a":.5,"b":1.}"#,
    br#"{"a":tru,"b":nul}"#,
    br#"{"a":"x""b":1}"#,
    br#"{"a" 1}"#,
    br#"{"a"::1}"#,
    b"[1 2]",
    b"[1,,2]",
    b"[,]",
    b"{,}",
    br#"{"a":[1,2}"#,
    br#"[{"a":1]"#,
    b"]",
    b"}",
    br#"{"a":"x	y"}"#,
    b"\xef\xbb\xbf{\"bom\":1}",
    b"",
    b"   ",
    b"a=1&b=2",
    b"<a><b>1</b></a>",
    br#"{"a":(1),"b":[(2)]}"#,
    br#"{"a":"(","b":")"}"#,
    br#"["]","[","}","{"]"#,
    br#"{"a":{"b":{"c":{"d":1}}},"e":[[[[2]]]]}"#,
    br#"{"a":{},"b":[],"c":{"$nin":[]},"d":[{},[]],"e":{"f":{}}}"#,
    "{\"i\u{17f}\":[1,{\"to\u{212a}en\":2}],\"\\u017f\\u212a\":{},\"\u{3c2}\":3}".as_bytes(),
];

/// Each of `documents`, cut at every byte, as the body of a request with `content_type`.
fn truncated_documents(documents: &[&[u8]], content_type: &'static [u8]) -> Vec<Case> {
    documents
        .iter()
        .flat_map(|document| {
            (0..=document.len())
                .map(|end| Case::json(content_type, document.get(..end).unwrap_or_default()))
        })
        .collect()
}

/// Each of `documents` written in two chunks, cut at every byte.
fn split_documents(documents: &[&[u8]], content_type: &'static [u8]) -> Vec<Case> {
    documents
        .iter()
        .flat_map(|document| {
            (1..document.len()).map(|at| Case {
                split: Some(at),
                ..Case::json(content_type, document)
            })
        })
        .collect()
}

/// Each [`JSON_DOCUMENTS`] entry under every `Content-Type` and under each combination of the limits: argument limit
/// 1, 2, 3 and 1000; depth limit 1 to 5 and 1024; and the body limit, with each action.
fn limited_documents() -> Vec<Case> {
    let mut cases = Vec::new();
    for document in JSON_DOCUMENTS {
        for content_type in JSON_CONTENT_TYPES {
            cases.push(Case::json(content_type, document));
        }
        for arguments in [1, 2, 3, 1000] {
            for depth in [1, 2, 3, 4, 5, 1024] {
                cases.push(Case {
                    arguments_limit: Some(arguments),
                    json_depth_limit: Some(depth),
                    ..Case::json(b"application/json", document)
                });
            }
        }
        for limit in [1, 2, 8, 16, 32] {
            for action in [LimitAction::Reject, LimitAction::ProcessPartial] {
                cases.push(Case {
                    limit: Some(limit),
                    action,
                    ..Case::json(b"application/json", document)
                });
            }
        }
    }
    cases
}

/// Nesting around the default depth limit of 1024, closed and not, as arrays and as objects, and the limit set to the
/// depth and one less.
fn deep_documents() -> Vec<Case> {
    let mut cases = Vec::new();
    for depth in [1023, 1024, 1025, 1100] {
        let arrays = format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
        let objects = format!("{}1{}", "{\"k\":".repeat(depth), "}".repeat(depth));
        let open = "[".repeat(depth);
        for body in [arrays, objects, open] {
            cases.push(Case::json(b"application/json", body.as_bytes()));
            for limit in [depth - 1, depth] {
                cases.push(Case {
                    json_depth_limit: Some(limit),
                    ..Case::json(b"application/json", body.as_bytes())
                });
            }
        }
    }
    cases
}

/// Flattened forms past the byte budget and under it (`coraza v3.9.0:internal/bodyprocessors/json.go:144-149`): a long
/// name repeated per element, per nesting level and per leaf, and a list of short values over eight times its body
/// (`json_test.go:663-680`, `:750-756`), under the arguments limit that caps the budget and not.
fn budget_documents() -> Vec<Case> {
    let long = "a".repeat(1000);
    let leaves: Vec<String> = (0..200).map(|i| format!(r#""{i}":1"#)).collect();
    let ids: Vec<String> = (1..=250).map(|id| id.to_string()).collect();
    let bodies = [
        format!(r#"{{"{long}":[{}0]}}"#, "0,".repeat(99)),
        format!(r#"{{"{long}":{}{}}}"#, "[".repeat(200), "]".repeat(200)),
        format!(
            "{}{{{}}}{}",
            format!(r#"{{"{}":"#, "k".repeat(40)).repeat(50),
            leaves.join(","),
            "}".repeat(50)
        ),
        format!(r#"{{"selected_product_ids":[{}]}}"#, ids.join(",")),
    ];
    let mut cases = Vec::new();
    for body in bodies {
        for arguments_limit in [None, Some(10), Some(100)] {
            cases.push(Case {
                arguments_limit,
                ..Case::json(b"application/json", body.as_bytes())
            });
        }
    }
    cases
}

/// What the random JSON text is made of: the syntax, the tokens, the escapes, and what is neither.
const JSON_TOKENS: &[&[u8]] = &[
    b"{",
    b"{",
    b"}",
    b"}",
    b"[",
    b"[",
    b"]",
    b"]",
    b",",
    b",",
    b":",
    b":",
    b"\"a\"",
    b"\"b\"",
    b"\"A\"",
    b"\"a.b\"",
    b"\"\"",
    b"\"x\\ny\"",
    b"\"\\u00e9\"",
    b"\"\\ud83d\\ude00\"",
    b"\"\\ud800\"",
    b"\"\\q\"",
    b"\"\\u12\"",
    "\"\u{17f}\"".as_bytes(),
    b"\"\\u212a\"",
    b"\"(\"",
    b"\"]\"",
    b"\"",
    b"\\",
    b"\\u",
    b"1",
    b"-0",
    b"1.5e3",
    b"01",
    b"1.",
    b"-",
    b"true",
    b"false",
    b"null",
    b"nul",
    b" ",
    b"\t",
    b"\n",
    b"(",
    b")",
    b"/",
    b"\0",
    b"\xc3\xa9",
    b"\xff",
    b"x",
];

/// Seeded JSON-like text under the `Content-Type` values, the three limits and chunking.
fn random_json_cases() -> Vec<Case> {
    let mut rng = Rng(SEED ^ 0x4A53_4F4E);
    (0..RANDOM_JSON_REQUESTS)
        .map(|_| {
            let mut body = Vec::new();
            for _ in 0..rng.below(40) {
                body.extend_from_slice(
                    JSON_TOKENS
                        .get(rng.below(JSON_TOKENS.len()))
                        .copied()
                        .unwrap_or_default(),
                );
            }
            // Mostly a content type that chooses `JSON`.
            let content_type = if rng.below(8) == 0 {
                JSON_CONTENT_TYPES
                    .get(rng.below(JSON_CONTENT_TYPES.len()))
                    .copied()
                    .unwrap_or_default()
            } else {
                b"application/json"
            };
            let pick = |rng: &mut Rng, values: &[Option<usize>]| {
                values.get(rng.below(values.len())).copied().flatten()
            };
            let arguments_limit = pick(&mut rng, &[None, None, Some(1), Some(2), Some(3), Some(5)]);
            let json_depth_limit = pick(
                &mut rng,
                &[None, None, Some(1), Some(2), Some(3), Some(4), Some(8)],
            );
            let limit = pick(&mut rng, &[None, None, None, None, Some(8), Some(32)]);
            let action = if rng.below(2) == 0 {
                LimitAction::Reject
            } else {
                LimitAction::ProcessPartial
            };
            let split = (rng.below(3) == 0).then(|| rng.below(body.len().saturating_add(1)));
            Case {
                limit,
                action,
                split,
                arguments_limit,
                json_depth_limit,
                ..Case::json(content_type, &body)
            }
        })
        .collect()
}

/// The `Content-Type` values the XML corpora send: what rule 200000 chooses `XML` for (`^(?:application(?:/soap\+|/)|
/// text/)xml` on the lower-cased value, so a prefix is enough), and what it does not.
const XML_CONTENT_TYPES: &[&[u8]] = &[
    b"application/xml",
    b"application/xml",
    b"application/xml",
    b"text/xml",
    b"Text/XML; charset=utf-8",
    b"application/soap+xml",
    b"application/soap+xml; action=x",
    b"application/xmlx",
    b"text/xml-external-parsed-entity",
    b"application/rss+xml",
    b"application/atom+xml",
    b"application/soap-xml",
    b"text/html+xml",
    b" text/xml",
    b"text/plain",
];

/// XML documents, one per branch of the reader (D65): text, attributes with and without quotes or values, CDATA,
/// comments, processing instructions, declarations the decoder checks, directives with entities, references (known,
/// HTML, numeric, undefined, malformed), names with namespaces, elements that close themselves, end tags that do not
/// match, bytes that are no UTF-8 or no XML character, and the payloads the CRS rules 941100-7 and 942100-15 send.
const XML_DOCUMENTS: &[&[u8]] = &[
    br#"<a x="1"><b y='two'>hello</b> world <c/></a>"#,
    br#"<?xml version="1.0" encoding="UTF-8"?><root><item id="1">one</item><item id="2">two</item></root>"#,
    b"<?xml version=\"1.0\" encoding=\"utf-8\" standalone=\"yes\"?>\n<a>\n  <b>  x y  </b>\n</a>\n",
    br"<?xml version='1.1'?><a>x</a>",
    br#"<?xml version="1.0" encoding="ISO-8859-1"?><a>x</a>"#,
    br#"<?xml encoding="latin1"?><a>x</a>"#,
    br"<?xml version=1.0?><a>x</a>",
    br"<?xml?><a>x</a>",
    // An invalid byte, or a UTF-8 sequence cut short, at the end of a quoted value that `%q` prints (D65).
    b"<?xml version=\"1.0\xde\"?><a>x</a>",
    b"<?xml version=\"1.0\xe2\x82\"?><a>x</a>",
    b"<?xml version=\"1.0\" encoding=\"UTF-8\xd7\"?><a>x</a>",
    b"<?xml version=\"\xff1.0\"?><a>x</a>",
    br#"<?xmlfoo version="9"?><a>x</a>"#,
    br"<a><?pi data?>x<?pi2?></a>",
    br"<a><?pi x</a>",
    br"<a>1<!-- c -->2<!-- c2 --></a>",
    br"<a><!-- unterminated </a>",
    br"<a><!-- x -- y --></a>",
    br"<a><![CDATA[ <script>alert(1)</script> ]]>tail</a>",
    br"<a><![CDATA[]]></a>",
    br"<a><![CDATA[x]]]]><![CDATA[>y]]></a>",
    br"<a><![CDATA[ unterminated </a>",
    br"<a><![CDAT[x]]></a>",
    br"<a>&lt;&gt;&amp;&apos;&quot;</a>",
    br"<a>&#x41;&#65;&#x1F600;&#0;&#xD800;&#xFFFE;&#99999999;&#x;&#;</a>",
    br"<a>&eacute;&nbsp;&copy;&hearts;&Eacute;&NOPE;&amp&lt</a>",
    br"<a>&undefined;&a.b;&-x;&;&&amp;&#xZZ;</a>",
    br#"<a x="&lt;&amp;&#x41;&undefined;" y='&quot;'/>"#,
    br#"<a x="a&b" y="&"/>"#,
    br#"<!DOCTYPE a [<!ENTITY x "boom">]><a>&x;</a>"#,
    br#"<!DOCTYPE a SYSTEM "file:///etc/passwd"><a>x</a>"#,
    br#"<!DOCTYPE a [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><a>&xxe;</a>"#,
    br#"<!DOCTYPE a [<!-- c > --><!ENTITY x "a>b"><!ELEMENT a (#PCDATA)>]><a>x</a>"#,
    br#"<!DOCTYPE a [<!ENTITY % p "<!ENTITY y 'z'>"> %p;]><a>&y;</a>"#,
    br#"<!DOCTYPE a [<!ENTITY x 'it"s'>]><a>x</a>"#,
    br"<!DOCTYPE a><a>x</a>",
    br"<!DOCTYPE a [<!a [<!b>]>]><a>x</a>",
    br"<!DOCTYPE a [ unterminated",
    br#"<!DOCTYPE a [<!ENTITY x "unterminated>]><a>x</a>"#,
    br"<!><a>x</a>",
    br"<!x><a>x</a>",
    br"<!-><a>x</a>",
    br#"<a:b xmlns:a="urn:x" a:c="1" xmlns="urn:y">t</a:b>"#,
    br#"<a:b:c d:e:f="1">x</a:b:c>"#,
    br#"<:a :b="1">x</:a>"#,
    br"<a:>x</a:>",
    br#"<a xmlns:x="u"><x:b>1</x:b></a>"#,
    br"<a><b></a></b>",
    br"<a><b>x</c></b></a>",
    br#"<a xmlns:x="u"><b></a>x</b>"#,
    br"<a></a></b>",
    br"</a>",
    br"<a></a>x",
    br"x<a></a>",
    br"<a></a><b></b>",
    br"<a>1</a><!-- after --><?pi?>",
    br"<a><b></b></a>",
    br"<p>a<br>b<img src=x>c<hr>d</p>",
    br"<ul><li>a<li>b</ul>",
    br"<br></br>",
    br"<BR>x</BR>",
    br#"<input disabled value=x-1_ name="n" checked>"#,
    br"<a x=1 y=2>t</a>",
    br"<a x=1/>",
    br"<a x= 1>t</a>",
    br#"<a x = "1" >t</a >"#,
    br#"<a x="1"y="2">t</a>"#,
    br#"<a x="1" x="2">t</a>"#,
    br#"<a x="<b>">t</a>"#,
    br#"<a x='"'>t</a>"#,
    br#"<a x=">t</a>"#,
    br"<a x>t</a>",
    br#"<a ="1">t</a>"#,
    br"<a b/c>t</a>",
    br"<a/ >t",
    br"< a>t</a>",
    br"<1a>t</1a>",
    br"<a<b>t</a>",
    br"<a>t</ a>",
    br"<a>t</a b>",
    br"<a>5 < 6 > 4 & 3</a>",
    br"<a>5 &lt; 6</a>",
    br"<a>]]></a>",
    b"<a>\t\r\n x \r\n</a>\r\n",
    b"<a>x\ry\r\nz</a>",
    b"<a>\xc2\xa0nbsp\xc2\xa0</a>",
    b"<a>\xe3\x80\x80ideographic\xe2\x80\xa8</a>",
    b"<a>\xe2\x80\x8bzero width\xe2\x80\x8b</a>",
    b"\xef\xbb\xbf<a>bom</a>",
    b"<a>\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80</a>",
    b"<a>\xff</a>",
    b"<a>\xc3</a>",
    b"<a>\xe2\x82</a>",
    b"<a>\xc0\x80</a>",
    b"<a>\xed\xa0\x80</a>",
    b"<a>x\xe2\x82",
    b"<a x=\"\xff\">t</a>",
    b"<a\xff>t</a\xff>",
    b"<\xc3\xa9>t</\xc3\xa9>",
    b"<a \xc3\xa9=\"1\">t</a>",
    b"<a>\x00</a>",
    b"<a>\x01</a>",
    b"<a>\x0b</a>",
    b"<a>\x7f\x1f</a>",
    b"<a>\xef\xbf\xbe</a>",
    b"<a x=\"\x00\"/>",
    b"<a><![CDATA[\x00]]></a>",
    b"<a><!-- \xff --></a>",
    b"<a><?pi \xff?></a>",
    b"<?xml version=\"1.0\" encoding=\"\xff\"?><a/>",
    b"<?xml version=\"\xff\"?><a/>",
    br"<a><script>alert(1)</script></a>",
    br"<a>&lt;script&gt;alert(1)&lt;/script&gt;</a>",
    br"<a>&#60;script&#62;alert(1)&#60;/script&#62;</a>",
    br"<a><![CDATA[<script>alert(1)</script>]]></a>",
    br#"<a href="javascript:alert(1)" onerror="alert(1)" onload='x'>t</a>"#,
    br"<img src=x onerror=alert(1)>",
    br"<a><svg/onload=alert(1)></a>",
    br"<user><name>admin' OR 1=1--</name><pass>' or ''='</pass></user>",
    br#"<q id="1' UNION SELECT NULL,NULL--">1 AND SLEEP(5)</q>"#,
    br"<a>../../etc/passwd</a><b>/bin/sh -c id</b><c>${jndi:ldap://x/a}</c>",
    br#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><m:Op xmlns:m="urn:m"><m:p>v</m:p></m:Op></soap:Body></soap:Envelope>"#,
    br"<a><b><c><d><e>deep</e></d></c></b></a>",
    br"<a>one<b>two<c>three",
    br"<a>one</a",
    br"<a>one</",
    br"<a>one<",
    br#"<a x="1" y="2"#,
    br#"<a x="1" y="2"/"#,
    br#"<a x="1" y="2">"#,
    br"<",
    br"<a",
    br"<a ",
    br"<a x",
    br"<a x=",
    br"&",
    br"&amp",
    br"<a>&amp",
    br"<a>&#",
    b"",
    b"   ",
    b"\n\n<a>\n\n\n</b>",
    b"text only",
    b"a=1&b=2",
    br#"{"a":1}"#,
];

/// Billion laughs and a quadratic blowup, with the entities defined and referenced as an expanding parser would
/// expand them: Go's decoder defines none, so both documents stay small (D65).
fn blowup_documents() -> Vec<Case> {
    let mut laughs = String::from("<?xml version=\"1.0\"?><!DOCTYPE lolz [<!ENTITY lol \"lol\">");
    let mut previous = "lol".to_owned();
    for level in 1..10 {
        let name = format!("lol{level}");
        let references = format!("&{previous};").repeat(10);
        laughs += &["<!ENTITY ", &name, " \"", &references, "\">"].concat();
        previous = name;
    }
    laughs += &["]><lolz x=\"&", &previous, ";\">&", &previous, ";</lolz>"].concat();
    let mut quadratic = String::from("<!DOCTYPE a [<!ENTITY x \"");
    quadratic.push_str(&"a".repeat(20_000));
    quadratic.push_str("\">]><a>");
    quadratic.push_str(&"&x;".repeat(20_000));
    quadratic.push_str("</a>");
    [laughs, quadratic]
        .iter()
        .map(|body| Case::json(b"application/xml", body.as_bytes()))
        .collect()
}

/// Each [`XML_DOCUMENTS`] entry under every `Content-Type` that selects `XML` or not, and under body limits with
/// each action.
fn limited_xml_documents() -> Vec<Case> {
    let mut cases = Vec::new();
    for document in XML_DOCUMENTS {
        for content_type in XML_CONTENT_TYPES {
            cases.push(Case::json(content_type, document));
        }
        for limit in [1, 2, 8, 16, 32, 64] {
            for action in [LimitAction::Reject, LimitAction::ProcessPartial] {
                cases.push(Case {
                    limit: Some(limit),
                    action,
                    ..Case::json(b"application/xml", document)
                });
            }
        }
    }
    cases
}

/// Elements nested far deeper than any recursion could take, closed and not, and with end tags that do not match.
fn deep_xml_documents() -> Vec<Case> {
    let depth = 100_000;
    let closed = format!("{}x{}", "<a>".repeat(depth), "</a>".repeat(depth));
    let open = "<a x=\"1\">".repeat(depth);
    let mismatched = format!("{}x{}", "<a>".repeat(depth), "</b>".repeat(depth));
    [closed, open, mismatched]
        .iter()
        .map(|body| Case::json(b"application/xml", body.as_bytes()))
        .collect()
}

/// What the random XML text is made of: the syntax, the names, the references and what is neither.
const XML_TOKENS: &[&[u8]] = &[
    b"<",
    b"<",
    b"</",
    b"</",
    b">",
    b">",
    b"/>",
    b"a",
    b"b",
    b"p",
    b"br",
    b"x:y",
    b":",
    b"xmlns",
    b"xmlns:x",
    b"=",
    b"=",
    b"\"",
    b"\"",
    b"'",
    b" ",
    b" ",
    b"\n",
    b"\t",
    b"\r",
    b"text",
    b"&amp;",
    b"&lt;",
    b"&eacute;",
    b"&#65;",
    b"&#x41;",
    b"&nope;",
    b"&",
    b"&#",
    b"<!--",
    b"-->",
    b"<![CDATA[",
    b"]]>",
    b"<?",
    b"?>",
    b"<?xml version=\"1.0\"?>",
    b"<!DOCTYPE a [",
    b"<!ENTITY x \"y\">",
    b"]>",
    b"<!",
    b"<a>",
    b"</a>",
    b"<b x=\"1\">",
    b"</b>",
    b"<br>",
    b"\xc3\xa9",
    b"\xff",
    b"\x01",
    b"\0",
];

/// Seeded XML-like text under the `Content-Type` values, the body limits and chunking.
fn random_xml_cases() -> Vec<Case> {
    let mut rng = Rng(SEED ^ 0x584D_4C00);
    (0..RANDOM_XML_REQUESTS)
        .map(|_| {
            let mut body = Vec::new();
            for _ in 0..rng.below(40) {
                body.extend_from_slice(
                    XML_TOKENS
                        .get(rng.below(XML_TOKENS.len()))
                        .copied()
                        .unwrap_or_default(),
                );
            }
            let content_type = if rng.below(8) == 0 {
                XML_CONTENT_TYPES
                    .get(rng.below(XML_CONTENT_TYPES.len()))
                    .copied()
                    .unwrap_or_default()
            } else {
                b"application/xml"
            };
            let limits: &[Option<usize>] = &[None, None, None, None, Some(8), Some(32)];
            let limit = limits.get(rng.below(limits.len())).copied().flatten();
            let action = if rng.below(2) == 0 {
                LimitAction::Reject
            } else {
                LimitAction::ProcessPartial
            };
            let split = (rng.below(3) == 0).then(|| rng.below(body.len().saturating_add(1)));
            Case {
                limit,
                action,
                split,
                ..Case::json(content_type, &body)
            }
        })
        .collect()
}

#[test]
fn xml_documents_cut_anywhere_parse_as_coraza_parses_them() {
    let count = compare(truncated_documents(XML_DOCUMENTS, b"application/xml"));
    eprintln!("compared {count} cut XML documents");
}

#[test]
fn xml_documents_written_in_two_chunks_parse_as_coraza_parses_them() {
    let count = compare(split_documents(XML_DOCUMENTS, b"application/xml"));
    eprintln!("compared {count} split XML documents");
}

#[test]
fn xml_documents_under_every_content_type_and_limit_parse_as_coraza_parses_them() {
    let count = compare(limited_xml_documents());
    eprintln!("compared {count} limited XML documents");
}

#[test]
fn xml_blowup_and_deep_nesting_parse_as_coraza_parses_them() {
    let count = compare(blowup_documents().into_iter().chain(deep_xml_documents()));
    eprintln!("compared {count} blowup and deep XML documents");
}

#[test]
fn random_xml_parses_as_coraza_parses_it() {
    let count = compare(random_xml_cases());
    eprintln!("compared {count} random XML requests");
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

#[test]
fn a_truncated_body_is_refused_as_coraza_refuses_the_whole_one() {
    let count = compare(truncated_random_cases());
    eprintln!("compared {count} truncated random requests");
}

/// D135: under `DetectionOnly` both engines process a body past the limit partially, whatever the action written.
#[test]
fn under_detection_only_bodies_past_the_limit_are_processed_as_coraza_processes_them() {
    let detection_only = |case| Case {
        detection_only: true,
        ..case
    };
    let count = compare(
        random_cases()
            .into_iter()
            .chain(truncated_random_cases())
            .map(detection_only),
    );
    eprintln!("compared {count} random requests under DetectionOnly");
}

#[test]
fn json_documents_cut_anywhere_parse_as_coraza_parses_them() {
    let count = compare(truncated_documents(JSON_DOCUMENTS, b"application/json"));
    eprintln!("compared {count} cut JSON documents");
}

#[test]
fn json_documents_written_in_two_chunks_parse_as_coraza_parses_them() {
    let count = compare(split_documents(JSON_DOCUMENTS, b"application/json"));
    eprintln!("compared {count} split JSON documents");
}

#[test]
fn json_documents_under_every_content_type_and_limit_parse_as_coraza_parses_them() {
    let count = compare(limited_documents());
    eprintln!("compared {count} limited JSON documents");
}

#[test]
fn json_nested_around_the_depth_limit_parses_as_coraza_parses_it() {
    let count = compare(deep_documents());
    eprintln!("compared {count} deeply nested JSON documents");
}

#[test]
fn json_flattened_around_its_byte_budget_parses_as_coraza_parses_it() {
    let count = compare(budget_documents());
    eprintln!("compared {count} JSON documents around the byte budget");
}

#[test]
fn random_json_parses_as_coraza_parses_it() {
    let count = compare(random_json_cases());
    eprintln!("compared {count} random JSON requests");
}
