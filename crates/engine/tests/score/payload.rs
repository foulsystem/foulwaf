// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The payloads of the CRS regression suite, and its requests.
//!
//! A payload is a value a regression test puts in a request: an argument of the query or of a urlencoded body, a
//! cookie, a header value, or a body that is no form. The suite's runner builds the request of every stage
//! (`foulwaf_conformance::request`); this module reads the values out of them, decoded.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::collections::BTreeSet;
use std::path::Path;

use foulwaf_conformance::corpus::Corpus;
use foulwaf_conformance::request::{self, RawRequest};
use foulwaf_engine::transform::Transformation;
use foulwaf_oracle_client::in_ci;

/// A payload longer than this is left out: the suite's long values test limits, which the mutations do not.
const MAX_LEN: usize = 256;

/// Headers whose values every test sets the same way and which carry no attack.
const BOILERPLATE: &[&str] = &[
    "host",
    "user-agent",
    "accept",
    "connection",
    "content-length",
    "content-type",
    "accept-encoding",
    "accept-language",
];

/// A request of the suite and the test it comes from, as `<rule>-<test>` of `<file>.yaml`.
pub(crate) struct Stage {
    pub(crate) test: String,
    pub(crate) request: RawRequest,
}

/// A value of the suite and the first test it comes from.
pub(crate) struct Payload {
    pub(crate) test: String,
    pub(crate) value: Vec<u8>,
}

/// Every stage of the suite whose request the runner builds. `None` when the suite is not checked out.
pub(crate) fn stages(workspace: &str) -> Option<Vec<Stage>> {
    let root = Path::new(workspace).join("third_party/coreruleset/tests/regression/tests");
    if !root.is_dir() {
        assert!(
            !in_ci(),
            "no regression suite at {}: git submodule update --init",
            root.display()
        );
        eprintln!("skipped: no regression suite at {}", root.display());
        return None;
    }
    let corpus = Corpus::load(&root).expect("the suite loads");
    let mut out = Vec::new();
    for test in corpus.tests() {
        for stage in &test.test.stages {
            if let Ok(request) = request::build(&stage.input) {
                out.push(Stage {
                    test: test.id().to_string(),
                    request,
                });
            }
        }
    }
    Some(out)
}

/// The request's `Content-Type`, lower-cased.
fn content_type(request: &RawRequest) -> Option<Vec<u8>> {
    request
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(b"content-type"))
        .map(|(_, value)| value.to_ascii_lowercase())
}

/// The boundary of a `multipart/` `Content-Type`: a `boundary=` parameter, quoted or not, as sent.
fn boundary(request: &RawRequest) -> Option<Vec<u8>> {
    let (_, value) = request
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(b"content-type"))?;
    let lower = value.to_ascii_lowercase();
    let at = lower.windows(9).position(|window| window == b"boundary=")?;
    let rest = value.get(at.saturating_add(9)..)?;
    let boundary = match rest.split_first() {
        Some((b'"', quoted)) => quoted.split(|&byte| byte == b'"').next()?,
        _ => rest.split(|&byte| byte == b';').next()?,
    };
    (!boundary.is_empty()).then(|| boundary.to_vec())
}

/// The values of a multipart body: the content of each part that is no file and the file name of each that is, read
/// with the rules a client's body follows (CRLF line ends, the boundary at the start of a line). A body that does not
/// follow them gives what it can.
fn multipart_values(request: &RawRequest, into: &mut Vec<Vec<u8>>) {
    let Some(boundary) = boundary(request) else {
        return;
    };
    let delimiter = [b"--".as_slice(), &boundary].concat();
    let body = request.body.as_slice();
    let mut starts: Vec<usize> = body
        .windows(delimiter.len())
        .enumerate()
        .filter(|(_, window)| *window == delimiter.as_slice())
        .map(|(at, _)| at)
        .collect();
    starts.push(body.len());
    for pair in starts.windows(2) {
        let (Some(&from), Some(&to)) = (pair.first(), pair.get(1)) else {
            continue;
        };
        let part = body
            .get(from.saturating_add(delimiter.len())..to)
            .unwrap_or_default();
        let part = part.strip_prefix(b"\r\n").unwrap_or(part);
        let part = part.strip_suffix(b"\r\n").unwrap_or(part);
        let (head, content) = match part.windows(4).position(|window| window == b"\r\n\r\n") {
            Some(end) => (
                part.get(..end).unwrap_or_default(),
                part.get(end.saturating_add(4)..).unwrap_or_default(),
            ),
            None => (part, &[][..]),
        };
        let lower = head.to_ascii_lowercase();
        match lower
            .windows(10)
            .position(|window| window == b"filename=\"")
        {
            Some(at) => {
                let name = head.get(at.saturating_add(10)..).unwrap_or_default();
                into.push(
                    name.split(|&byte| byte == b'"')
                        .next()
                        .unwrap_or_default()
                        .to_vec(),
                );
            }
            None => into.push(content.to_vec()),
        }
    }
}

/// The distinct payloads of the stages, in the order of first appearance.
pub(crate) fn payloads(stages: &[Stage]) -> Vec<Payload> {
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut out = Vec::new();
    for stage in stages {
        for value in values(&stage.request) {
            if value.is_empty() || value.len() > MAX_LEN || !seen.insert(value.clone()) {
                continue;
            }
            out.push(Payload {
                test: stage.test.clone(),
                value,
            });
        }
    }
    out
}

fn decode(value: &[u8]) -> Vec<u8> {
    Transformation::UrlDecode.apply(value).value.into_owned()
}

/// The fields of a `name=value&...` string, decoded.
fn fields(text: &[u8], into: &mut Vec<Vec<u8>>, separator: u8) {
    for field in text.split(|&byte| byte == separator) {
        let value = field
            .splitn(2, |&byte| byte == b'=')
            .nth(1)
            .unwrap_or(field);
        into.push(decode(value));
    }
}

fn values(request: &RawRequest) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(question) = request.uri.iter().position(|&byte| byte == b'?') {
        let query = request.uri.get(question.saturating_add(1)..);
        fields(query.unwrap_or_default(), &mut out, b'&');
    }
    match content_type(request).as_deref() {
        Some(kind) if kind.starts_with(b"multipart/") => multipart_values(request, &mut out),
        Some(kind) if kind.starts_with(b"application/x-www-form-urlencoded") => {
            fields(&request.body, &mut out, b'&');
        }
        _ if !request.body.is_empty() => out.push(request.body.clone()),
        _ => {}
    }
    for (name, value) in &request.headers {
        let name = String::from_utf8_lossy(name).to_ascii_lowercase();
        if name == "cookie" {
            fields(value, &mut out, b';');
        } else if !BOILERPLATE.contains(&name.as_str()) {
            out.push(value.clone());
        }
    }
    out
}
