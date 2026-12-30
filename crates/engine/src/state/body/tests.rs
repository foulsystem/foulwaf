// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Body intake and the `urlencoded` processor. Expectations cite Coraza (`coraza v3.9.0:path:line`) or D59.

use std::num::NonZeroUsize;
use std::time::Instant;

use super::*;
use crate::compile::Snapshot;
use crate::deadline::STEPS;
use crate::state::entries::Entries;
use crate::transaction::{Connection, UniqueId};
use crate::transform::fold_key;

fn collections(snapshot: &Snapshot, config: BodyConfig) -> Collections<'_> {
    let connection = Connection {
        client_addr: "192.0.2.1".parse().expect("an address"),
    };
    let limit = NonZeroUsize::new(1000).expect("a non-zero limit");
    let mut c = Collections::new(snapshot, &connection, UniqueId::Absent, limit);
    c.body = Body::new(config);
    c
}

fn on() -> BodyConfig {
    BodyConfig {
        access: true,
        ..BodyConfig::default()
    }
}

fn limited(limit: usize, action: LimitAction) -> BodyConfig {
    BodyConfig {
        limit: NonZeroUsize::new(limit).expect("a non-zero limit"),
        action,
        ..on()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn scalar(c: &Collections<'_>, variable: Variable) -> String {
    c.scalar(variable)
        .map_or_default(|stored| text(&stored.value))
}

fn post(c: &Collections<'_>) -> Vec<(String, String)> {
    c.args_post
        .iter()
        .map(|entry| (text(&entry.name), text(&entry.value)))
        .collect()
}

fn pair(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

/// A request whose `Content-Type` is a form, with `body` in one chunk, processed.
fn form<'snapshot>(snapshot: &'snapshot Snapshot, body: &[u8]) -> Collections<'snapshot> {
    let mut c = collections(snapshot, on());
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.write_body(body, Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    c
}

// --- the parse ---

/// `+` is a space, `%41` is `A`, a piece with no `=` is a key with an empty value, duplicates stay, grouped under the
/// key's first arrival (`internal/url/url.go:36-63`, `:115-147`; D141).
#[test]
fn a_form_body_fills_args_post_grouped_by_key() {
    let snap = Snapshot::new();
    let c = form(&snap, b"a=1&b&c=%41+d&a=2&&=x");
    assert_eq!(
        post(&c),
        [
            pair("a", "1"),
            pair("a", "2"),
            pair("b", ""),
            pair("c", "A d"),
            pair("", "x"),
        ]
    );
    assert_eq!(scalar(&c, Variable::RequestBody), "a=1&b&c=%41+d&a=2&&=x");
    assert_eq!(scalar(&c, Variable::RequestBodyLength), "21");
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
}

/// A `%` that is no escape stays as the bytes it was, whole body parsed, no error: `queryUnescape` is non-strict
/// (`url.go:115-147`), and the processor returns no error (`urlencoded.go:20-43`).
#[test]
fn a_bad_percent_escape_keeps_its_bytes_and_raises_no_error() {
    let snap = Snapshot::new();
    let c = form(&snap, b"a=%zz&b=%4&c=%&d=%41%");
    assert_eq!(
        post(&c),
        [
            pair("a", "%zz"),
            pair("b", "%4"),
            pair("c", "%"),
            pair("d", "A%")
        ]
    );
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
    assert_eq!(scalar(&c, Variable::ReqbodyErrorMsg), "");
}

/// `coraza v3.9.0:internal/corazawaf/transaction.go:1435-1453`: an argument the body drops is a body error.
#[test]
fn the_argument_limit_cuts_the_body_arguments_and_is_a_body_error() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.argument_limit = NonZeroUsize::new(2).expect("a non-zero limit");
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.write_body(b"a=1&b=2&c=3", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(post(&c), [pair("a", "1"), pair("b", "2")]);
    assert_eq!(scalar(&c, Variable::ArgumentsLimitReached), "1");
    assert_eq!(scalar(&c, Variable::ReqbodyError), "1");
    assert_eq!(
        scalar(&c, Variable::ReqbodyErrorMsg),
        "URLENCODED: SecArgumentsLimit exceeded"
    );
}

/// `coraza v3.9.0:internal/corazawaf/transaction.go:1435-1453`: the flag the query set stays, and is no body error.
#[test]
fn the_argument_limit_the_query_reached_is_no_body_error() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.argument_limit = NonZeroUsize::new(2).expect("a non-zero limit");
    c.request_line(b"POST", b"/?a=1&b=2&c=3", b"HTTP/1.1");
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.write_body(b"p=1", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(post(&c), [pair("p", "1")]);
    assert_eq!(scalar(&c, Variable::ArgumentsLimitReached), "1");
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
}

// --- the processor ---

#[test]
fn the_content_type_selects_the_processor_whatever_its_case_and_parameters() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(
        b"content-type",
        b"  Application/X-WWW-Form-Urlencoded; charset=UTF-8",
    );
    c.write_body(b"a=1", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "URLENCODED");
    assert_eq!(post(&c), [pair("a", "1")]);
}

/// No processor and no force: the body flows through and nothing is raised (`transaction.go:1419-1423`), but
/// `REQUEST_BODY_LENGTH` is set (`coraza v3.9.0:internal/corazawaf/transaction.go:1391-1392`).
#[test]
fn a_body_without_a_processor_is_not_parsed() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"text/plain");
    c.write_body(b"a=1", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(post(&c), []);
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "");
    assert_eq!(scalar(&c, Variable::RequestBodyLength), "3");
}

/// `ctl:forceRequestBodyVariable=On` with no processor named makes it `URLENCODED` (`transaction.go:1407-1417`); one
/// that is named stays.
#[test]
fn forcing_the_body_variable_names_urlencoded_only_when_no_processor_is_named() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"text/plain");
    c.force_body_variable(true);
    c.write_body(b"a=1&b=2", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "URLENCODED");
    assert_eq!(post(&c), [pair("a", "1"), pair("b", "2")]);

    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=x");
    c.force_body_variable(true);
    c.write_body(b"a=1", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "MULTIPART");
    assert_eq!(post(&c), []);
}

/// `ctl:requestBodyProcessor=urlencoded` sets the upper-case name (`ctl.go:262-268`).
#[test]
fn the_ctl_form_names_the_processor() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"application/json");
    c.set_body_processor("urlencoded");
    c.write_body(b"a=1", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "URLENCODED");
    assert_eq!(post(&c), [pair("a", "1")]);
}

/// A request whose processor is `JSON`, as rule 200001 of `coraza.conf-recommended` chooses it, with `body` in one
/// chunk, processed.
fn json<'snapshot>(
    snapshot: &'snapshot Snapshot,
    config: BodyConfig,
    body: &[u8],
) -> Collections<'snapshot> {
    let mut c = collections(snapshot, config);
    c.set_body_processor("JSON");
    c.write_body(body, Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    c
}

#[test]
fn json_fills_args_post_and_leaves_request_body_unset() {
    let snap = Snapshot::new();
    let c = json(&snap, on(), br#"{"a":{"b":[1,"x"]},"c":null}"#);
    assert_eq!(
        post(&c),
        [
            pair("json.a.b.0", "1"),
            pair("json.a.b.1", "x"),
            pair("json.a.b", "2"),
            pair("json.c", ""),
        ]
    );
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
    // `json.go` sets neither `REQUEST_BODY` nor its length (`internal/bodyprocessors/json.go:36-61`).
    assert_eq!(scalar(&c, Variable::RequestBody), "");
}

#[test]
fn malformed_json_keeps_what_was_read_and_is_a_body_error() {
    let snap = Snapshot::new();
    let c = json(&snap, on(), br#"{"a":1,"b":"#);
    assert_eq!(post(&c), [pair("json.a", "1")]);
    assert_eq!(scalar(&c, Variable::ReqbodyError), "1");
    assert_eq!(scalar(&c, Variable::ReqbodyErrorMsg), "JSON: invalid JSON");
}

#[test]
fn json_past_the_depth_limit_is_a_body_error() {
    let snap = Snapshot::new();
    let config = BodyConfig {
        json_depth_limit: NonZeroUsize::new(2).expect("a non-zero limit"),
        ..on()
    };
    let c = json(&snap, config, b"[[[1]]]");
    assert_eq!(scalar(&c, Variable::ReqbodyError), "1");
    assert_eq!(
        scalar(&c, Variable::ReqbodyErrorMsg),
        "JSON: max recursion reached while reading json object"
    );
}

/// D35, D43: a body the integration cut gives the entries of its prefix, and no body error.
#[test]
fn json_cut_by_the_integration_has_its_prefix_and_no_body_error() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.set_body_processor("JSON");
    c.write_body(br#"{"a":1,"b":[2"#, Partial::AsWritten)
        .expect("under the limit");
    c.mark_body_truncated(100, Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(
        post(&c),
        [
            pair("json.a", "1"),
            pair("json.b.0", "2"),
            pair("json.b", "1")
        ]
    );
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
    assert_eq!(scalar(&c, Variable::InboundDataError), "1");
}

/// D63: on a cut body only `invalid JSON` is the cut's fault; a prefix past the depth limit still fails (the
/// GHSA-6gcq-wc29-5xf2 protection does not switch off with the cut).
#[test]
fn json_cut_by_the_integration_still_fails_past_the_depth_limit() {
    let snap = Snapshot::new();
    let config = BodyConfig {
        json_depth_limit: NonZeroUsize::new(2).expect("a non-zero limit"),
        ..on()
    };
    let mut c = collections(&snap, config);
    c.set_body_processor("JSON");
    c.write_body(b"[[[", Partial::AsWritten)
        .expect("under the limit");
    c.mark_body_truncated(100, Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(scalar(&c, Variable::ReqbodyError), "1");
    assert_eq!(
        scalar(&c, Variable::ReqbodyErrorMsg),
        "JSON: max recursion reached while reading json object"
    );
}

/// `multipart.go:27-351`: the fields go to `ARGS_POST`, the files to `FILES` and `FILES_NAMES`, the headers to
/// `MULTIPART_PART_HEADERS`, and `REQUEST_BODY` stays unset (D68).
#[test]
fn a_multipart_body_fills_its_own_collections_and_not_request_body() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=B");
    c.write_body(
        b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\n\r\nhello\r\n--B--\r\n",
        Partial::AsWritten,
    )
    .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "MULTIPART");
    assert_eq!(post(&c), [pair("a", "1")]);
    let values = |entries: &Entries<'_>| -> Vec<String> {
        entries.iter().map(|entry| text(&entry.value)).collect()
    };
    assert_eq!(values(&c.files), ["x.txt"]);
    assert_eq!(values(&c.files_names), ["f"]);
    assert_eq!(
        values(&c.part_headers),
        [
            "Content-Disposition: form-data; name=\"a\"",
            "Content-Disposition: form-data; name=\"f\"; filename=\"x.txt\""
        ]
    );
    assert_eq!(scalar(&c, Variable::FilesCombinedSize), "6");
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
    assert_eq!(scalar(&c, Variable::MultipartStrictError), "");
    assert_eq!(scalar(&c, Variable::RequestBody), "");
    assert_eq!(scalar(&c, Variable::RequestBodyLength), "133");
}

/// A part's form name can be as long as its header block (10 MiB), and its headers 10000: a copy of the name for
/// each header line is gigabytes from a 160 KB body. The lines share one copy of the name and of its folded form
/// (D143). The name has a capital, so that it has a folded form.
#[test]
fn the_header_lines_of_a_part_share_its_name() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=B");
    c.write_body(
        b"--B\r\nContent-Disposition: form-data; name=\"Aa\"\r\nX-A: 1\r\nX-B: 2\r\n\r\nv\r\n--B--\r\n",
        Partial::AsWritten,
    )
    .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    let lines: Vec<_> = c.part_headers.iter().collect();
    let [first, rest @ ..] = lines.as_slice() else {
        panic!("no header line");
    };
    assert_eq!(rest.len(), 2);
    assert_eq!(&*first.name, b"Aa");
    for line in rest {
        assert!(std::ptr::eq(first.name.as_ptr(), line.name.as_ptr()));
        assert!(std::ptr::eq(
            first.folded().as_ptr(),
            line.folded().as_ptr()
        ));
    }
}

/// The distinct buffers among `buffers`: one that several holders point at counts once.
fn distinct<'buffer>(buffers: impl Iterator<Item = &'buffer [u8]>) -> Vec<(*const u8, usize)> {
    let mut distinct: Vec<_> = buffers
        .map(|buffer| (buffer.as_ptr(), buffer.len()))
        .collect();
    distinct.sort_unstable();
    distinct.dedup();
    distinct
}

/// The buffers of at least `least` bytes that a transaction holds for a file part named `name`, whose file name has
/// two readings and a charset and whose content Go reads as a field too, raw and decoded: the shape D225 measured at
/// 27 copies of the name. First those of the five collections the part fills: a key, its lowercase form or a value,
/// entries and PHP aliases alike. Then those of the names of the matches, `VARIABLE:name` and its lowercase form, once
/// every variable has matched every key it shows and a rule has read the name of each match.
fn buffers_of_a_part(name: &str, least: usize) -> (usize, usize) {
    use crate::compile::ir::{RegexId, Selector, Target};
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=B");
    let body = format!(
        "--B\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"\\ab\"; filename*=utf-8''\r\n\
         Content-Transfer-Encoding: quoted-printable\r\n\r\n=41\r\n--B--\r\n"
    );
    c.write_body(body.as_bytes(), Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    let lists = [
        &c.args_post,
        &c.files,
        &c.files_names,
        &c.part_headers,
        &c.filename_charsets,
    ];
    // The content as sent and decoded, the two readings of the file name, the form name, each under the name and
    // under its PHP name when it has one; the two header lines and the charset.
    let entries: Vec<_> = lists
        .iter()
        .flat_map(|list| list.lists(true))
        .flatten()
        .collect();
    let aliased = entries.iter().any(|entry| &*entry.name != name.as_bytes());
    assert_eq!(entries.len(), if aliased { 13 } else { 8 });
    let stored = distinct(
        entries
            .iter()
            .flat_map(|entry| [&*entry.name, entry.folded(), &*entry.value])
            .filter(|buffer| buffer.len() >= least),
    );
    // Every variable there is, whole and by a selector that takes every key, which the PHP aliases answer too, shows
    // no buffer but those: a collection that the list above does not name holds no copy of its own.
    let every_key = [regex::bytes::Regex::new("").expect("a pattern")];
    let targets: Vec<_> = Variable::all()
        .flat_map(|variable| {
            [None, Some(Selector::Regex(RegexId(0)))].map(|selector| Target {
                variable,
                count: false,
                selector,
                exceptions: Box::new([]),
            })
        })
        .collect();
    let mut matches = Vec::new();
    {
        let mut selected = Vec::new();
        for target in &targets {
            c.select(target, &every_key, &mut selected);
            for shown in &selected {
                let own = distinct(
                    [shown.key.bytes(), shown.value.bytes()]
                        .into_iter()
                        .filter(|buffer| buffer.len() >= least),
                )
                .into_iter()
                .any(|buffer| !stored.contains(&buffer));
                assert!(!own, "{:?} shows a buffer of its own", target.variable);
                if shown.key.bytes().len() >= least {
                    matches.push((target.variable, shown.key.key()));
                }
            }
        }
    }
    // A match of each, as the evaluator records it, and the name of each read as a link on `MATCHED_VARS` reads it.
    let made = matches.len();
    for (variable, key) in matches {
        c.record_match(variable, Some(key), Cow::Borrowed(b""));
    }
    let read: Vec<_> = c
        .matched_vars
        .iter()
        .flat_map(|matched| match matched.folded() {
            Cow::Borrowed(folded) => [matched.name(), folded],
            Cow::Owned(_) => panic!("a match keeps a lowercase copy of its name"),
        })
        .collect();
    assert_eq!(read.len(), made.saturating_mul(2));
    (stored.len(), distinct(read.into_iter()).len())
}

/// D233: every entry a part fills, in `ARGS_POST`, `FILES`, `FILES_NAMES`, `MULTIPART_PART_HEADERS` and
/// `MULTIPART_FILENAME_CHARSET`, points at one copy of its form name, of the name's lowercase form, of its PHP name
/// and of that one's lowercase form, as Coraza's entries share one Go string
/// (`coraza v3.9.0:internal/collections/map.go:235-246`). What is left besides those is the value of `FILES_NAMES`,
/// which is the name, the copy of that value its PHP alias holds, and the `Content-Disposition` line. D225 counted
/// 27 copies for the first shape.
///
/// The names of the matches are not among those: a rule that reads the name of a match makes `VARIABLE:name` and its
/// lowercase form, once for the variable and the key (D233). The test records one match for each variable and key, so
/// that the evaluator's tests (`eval::tests`) are the ones to show that many matches of one variable share it.
#[test]
fn the_entries_of_a_part_share_one_copy_of_its_name() {
    let long = "A".repeat(200);
    let lower = long.to_lowercase();
    for (name, copies, names) in [
        // Upper case, renamed by PHP: the four forms.
        (format!("A.{long}"), 7, 2 * (6 + 4)),
        // Lower case, renamed by PHP: the name and its PHP name.
        (format!("a.{lower}"), 5, 2 * (6 + 4)),
        // Upper case, kept by PHP: the name and its lowercase form, and no alias to copy the value.
        (long.clone(), 4, 2 * 6),
        // Lower case, kept by PHP: the name alone.
        (lower.clone(), 3, 2 * 6),
    ] {
        assert_eq!(
            buffers_of_a_part(&name, name.len()),
            (copies, names),
            "{name}"
        );
    }
}

/// A body that fails sets `REQBODY_ERROR` with the processor's name and keeps what was read
/// (`transaction.go:2169-2196`).
#[test]
fn a_multipart_body_that_fails_sets_the_error_and_keeps_what_was_read() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=B");
    c.write_body(
        b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\nbad\r\n\r\n",
        Partial::AsWritten,
    )
    .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(post(&c), [pair("a", "1")]);
    assert_eq!(scalar(&c, Variable::ReqbodyError), "1");
    assert_eq!(scalar(&c, Variable::MultipartStrictError), "1");
    assert_eq!(
        scalar(&c, Variable::ReqbodyErrorMsg),
        "MULTIPART: malformed MIME header: missing colon: \"bad\""
    );
}

/// D225: a body of more parts than `SecArgumentsLimit` fields and `SecUploadFileLimit` files (1000 and 100) is a body
/// error and a strict error, and what it holds stops at the cap.
#[test]
fn a_multipart_body_past_the_part_cap_is_a_body_error_and_holds_no_more_than_the_cap() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=B");
    let file = b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x\"\r\n\r\n\r\n";
    let field = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n\r\n";
    let mut body = file.repeat(100);
    body.extend_from_slice(&field.repeat(1001));
    body.extend_from_slice(b"--B--\r\n");
    c.write_body(&body, Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(c.part_headers.len(), 1100);
    assert_eq!(c.files.len(), 100);
    assert_eq!(c.args_post.len(), 1000);
    assert_eq!(scalar(&c, Variable::ReqbodyError), "1");
    assert_eq!(scalar(&c, Variable::MultipartStrictError), "1");
    assert_eq!(
        scalar(&c, Variable::ReqbodyErrorMsg),
        "MULTIPART: multipart: message too large"
    );
}

/// A body of `files` file parts `f0`, `f1`, ... of two bytes each, then `more`, processed under the default
/// `SecUploadFileLimit` of 100.
fn uploads<'snapshot>(
    snapshot: &'snapshot Snapshot,
    files: usize,
    more: &[u8],
) -> Collections<'snapshot> {
    let mut c = collections(snapshot, on());
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=B");
    let mut body = Vec::new();
    for at in 0..files {
        body.extend_from_slice(
            format!(
                "--B\r\nContent-Disposition: form-data; name=\"f{at}\"; filename=\"x{at}\"\r\n\r\nab\r\n"
            )
            .as_bytes(),
        );
    }
    body.extend_from_slice(more);
    body.extend_from_slice(b"--B--\r\n");
    c.write_body(&body, Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    c
}

/// D225: the file part past `SecUploadFileLimit` sets `MULTIPART_FILE_LIMIT_EXCEEDED` and `MULTIPART_STRICT_ERROR`,
/// and fills no collection: not `FILES`, `FILES_NAMES`, `MULTIPART_PART_HEADERS`, `MULTIPART_FILENAME_CHARSET` nor
/// `ARGS_POST`. `FILES_COMBINED_SIZE` counts its bytes (D231). The hundred files before it and the field after it
/// are stored.
#[test]
fn a_file_part_past_the_upload_file_limit_fills_no_collection() {
    // Two readings of its file name, a charset, a second header line, and a content Go reads as a field too.
    let past = b"--B\r\nContent-Disposition: form-data; name=\"past\"; filename=\"\\ab\"; filename*=utf-8''\r\nContent-Type: text/plain\r\n\r\nxyz\r\n";
    let field = b"--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1\r\n";
    let snap = Snapshot::new();
    let c = uploads(&snap, 100, &[&past[..], field].concat());
    let last = |entries: &Entries<'_>| -> Option<(String, String)> {
        entries
            .iter()
            .last()
            .map(|entry| (text(&entry.name), text(&entry.value)))
    };
    assert_eq!(c.files.len(), 100);
    assert_eq!(last(&c.files), Some(pair("f99", "x99")));
    assert_eq!(c.files_names.len(), 100);
    assert_eq!(last(&c.files_names), Some(pair("f99", "f99")));
    // A line of each file, and the line of the field.
    assert_eq!(c.part_headers.len(), 101);
    assert_eq!(
        last(&c.part_headers),
        Some(pair("q", "Content-Disposition: form-data; name=\"q\""))
    );
    assert_eq!(c.filename_charsets.len(), 0);
    assert_eq!(post(&c), [pair("q", "1")]);
    // A hundred files of two bytes, the three bytes of the file past the limit and the field.
    assert_eq!(scalar(&c, Variable::FilesCombinedSize), "204");
    assert_eq!(scalar(&c, Variable::MultipartFileLimitExceeded), "1");
    assert_eq!(scalar(&c, Variable::MultipartStrictError), "1");
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");

    // The same part as the hundredth file is within the limit, and stored.
    let snap = Snapshot::new();
    let c = uploads(&snap, 99, &[&past[..], field].concat());
    assert_eq!(c.files.len(), 101);
    assert_eq!(last(&c.files), Some(pair("past", "ab")));
    assert_eq!(c.files_names.len(), 100);
    assert_eq!(c.part_headers.len(), 102);
    assert_eq!(c.filename_charsets.len(), 1);
    assert_eq!(post(&c), [pair("past", "xyz"), pair("q", "1")]);
    assert_eq!(scalar(&c, Variable::FilesCombinedSize), "202");
    assert_eq!(scalar(&c, Variable::MultipartFileLimitExceeded), "0");
}

fn xml_entries(c: &Collections<'_>) -> Vec<(String, String)> {
    c.xml
        .iter()
        .map(|entry| (text(&entry.name), text(&entry.value)))
        .collect()
}

/// `xml.go:26-43`: the attribute values go to `XML://@*`, the text to `XML:/*`; `ARGS_POST` and `REQUEST_BODY` stay
/// as they were. `REQUEST_BODY_LENGTH` is set for every processor (`coraza v3.9.0:internal/corazawaf/transaction.go:
/// 1391-1392`).
#[test]
fn an_xml_body_fills_the_xml_collection_and_nothing_else() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.set_body_processor("XML");
    c.write_body(b"<a x=\"1\">hi<b y='2'> there </b></a>", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(
        xml_entries(&c),
        [
            pair("//@*", "1"),
            pair("//@*", "2"),
            pair("/*", "hi"),
            pair("/*", "there")
        ]
    );
    assert_eq!(post(&c), []);
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
    assert_eq!(scalar(&c, Variable::RequestBody), "");
    assert_eq!(scalar(&c, Variable::RequestBodyLength), "35");
}

/// D85: a walk that finds the deadline passed ends and the collections take nothing of it, so no rule reads half a
/// body. The body is long enough for the walk to read the clock, which it does once per batch of steps.
#[test]
fn an_xml_read_past_the_deadline_keeps_nothing() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.set_body_processor("XML");
    let body = format!("<r>{}</r>", "<a>x</a>".repeat(STEPS * 4));
    c.write_body(body.as_bytes(), Partial::AsWritten)
        .expect("under the limit");
    let mut deadline = Deadline::new(Some(Instant::now()));
    c.process_body(&mut deadline);
    assert!(deadline.passed());
    assert_eq!(xml_entries(&c), []);
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
}

/// As for XML: the walk's entries wait in a scratch list until it finishes, and the deadline drops the list.
#[test]
fn a_json_walk_past_the_deadline_keeps_nothing() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.argument_limit = NonZeroUsize::new(STEPS * 8).expect("a non-zero limit");
    c.set_body_processor("JSON");
    let body = format!("[{}0]", "0,".repeat(STEPS * 4));
    c.write_body(body.as_bytes(), Partial::AsWritten)
        .expect("under the limit");
    let mut deadline = Deadline::new(Some(Instant::now()));
    c.process_body(&mut deadline);
    assert!(deadline.passed());
    assert_eq!(post(&c), []);
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
}

/// A multipart request body of `parts` parts of one header line each, named `a` ...: processed under `deadline`.
fn multipart_under<'snapshot>(
    snapshot: &'snapshot Snapshot,
    parts: usize,
    deadline: &mut Deadline,
) -> Collections<'snapshot> {
    let mut c = collections(snapshot, on());
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=B");
    let mut body = Vec::new();
    for _ in 0..parts {
        body.extend_from_slice(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n");
    }
    body.extend_from_slice(b"--B--\r\n");
    c.write_body(&body, Partial::AsWritten)
        .expect("under the limit");
    c.process_body(deadline);
    c
}

/// D85, D143: the read of a multipart body ends at the deadline, and the collections take nothing of it, as for JSON
/// and XML. The parts are enough for the read to read the clock.
#[test]
fn a_multipart_read_past_the_deadline_keeps_nothing() {
    let snap = Snapshot::new();
    let mut deadline = Deadline::new(Some(Instant::now()));
    let c = multipart_under(&snap, STEPS * 2, &mut deadline);
    assert!(deadline.passed());
    assert_eq!(c.part_headers.len(), 0);
    assert_eq!(post(&c), []);
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
}

/// The lines of the parts are steps of the fill too: a read that ended just short of the batch finds the deadline
/// passed in the fill, and the collections keep nothing of it.
#[test]
fn a_multipart_fill_past_the_deadline_keeps_no_header() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=B");
    let lines = (0..STEPS - 2)
        .map(|i| format!("K{i}: v\r\n"))
        .collect::<Vec<_>>()
        .concat();
    let body = format!("--B\r\n{lines}\r\nx\r\n--B--\r\n");
    c.write_body(body.as_bytes(), Partial::AsWritten)
        .expect("under the limit");
    // The read takes the part and its lines for `STEPS - 1` steps: it does not read the clock; the fill takes
    // the lines as steps and does.
    let mut deadline = Deadline::new(Some(Instant::now()));
    c.process_body(&mut deadline);
    assert!(deadline.passed());
    assert_eq!(c.part_headers.len(), 0);
    assert_eq!(post(&c), []);
}

/// A deadline ahead changes nothing: the multipart body is read whole and its lists grouped (D141).
#[test]
fn a_multipart_read_before_the_deadline_keeps_everything() {
    let snap = Snapshot::new();
    let ahead = Instant::now() + std::time::Duration::from_secs(3600);
    let mut deadline = Deadline::new(Some(ahead));
    // 1000 parts, the fields `SecArgumentsLimit` allows (D225): two steps each, so that the clock is read.
    let c = multipart_under(&snap, 1000, &mut deadline);
    assert!(!deadline.passed());
    assert_eq!(c.part_headers.len(), 1000);
}

/// A deadline that passed leaves the lists as they came, ungrouped: no rule reads them (D85).
#[test]
fn a_list_is_not_grouped_once_the_deadline_passed() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.write_body(b"b=1&a=2&b=3", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::Passed);
    assert_eq!(post(&c), [pair("b", "1"), pair("a", "2"), pair("b", "3")]);
}

/// `xml.go:30-31`, `:377-378`: a malformed document is `REQBODY_ERROR` with Go's message after the processor's name,
/// and keeps nothing.
#[test]
fn a_malformed_xml_body_is_a_body_error_and_keeps_nothing() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.set_body_processor("XML");
    c.write_body(b"<a x=\"1\">hi</b></a>", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(xml_entries(&c), []);
    assert_eq!(scalar(&c, Variable::ReqbodyError), "1");
    assert_eq!(
        scalar(&c, Variable::ReqbodyErrorMsg),
        "XML: XML syntax error on line 1: unexpected end element </b>"
    );
}

/// A body the integration cut ends inside a token: `unexpected EOF` is tolerated as in Coraza, and a cut CDATA
/// section is not an error either (D65); a wrong end tag in the prefix still is.
#[test]
fn an_xml_body_cut_by_the_integration_reports_only_what_the_prefix_gets_wrong() {
    let snap = Snapshot::new();
    let run = |body: &[u8]| {
        let mut c = collections(&snap, on());
        c.set_body_processor("XML");
        c.write_body(body, Partial::AsWritten)
            .expect("under the limit");
        c.mark_body_truncated(100, Partial::AsWritten)
            .expect("under the limit");
        c.process_body(&mut Deadline::new(None));
        (xml_entries(&c), scalar(&c, Variable::ReqbodyError))
    };
    assert_eq!(run(b"<a>x<![CDATA[ab"), (vec![pair("/*", "x")], "0".into()));
    assert_eq!(run(b"<a></b>").1, "1");
}

/// `generateRequestBodyError(errors.New("invalid body processor"))` (`coraza v3.9.0:internal/corazawaf/
/// transaction.go:1424-1428`, `:2169-2196`): the message is the processor's name, then the error; rule 200002 logs
/// it.
#[test]
fn an_unknown_processor_is_a_body_error_with_coraza_s_message() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.set_body_processor("foo");
    c.write_body(b"a=1", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(scalar(&c, Variable::ReqbodyError), "1");
    assert_eq!(
        scalar(&c, Variable::ReqbodyErrorMsg),
        "FOO: invalid body processor"
    );
    assert_eq!(post(&c), []);
    assert_eq!(scalar(&c, Variable::RequestBodyLength), "3");
}

#[test]
fn nothing_is_kept_or_parsed_without_request_body_access() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, BodyConfig::default());
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.write_body(b"a=1", Partial::AsWritten).expect("not kept");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(post(&c), []);
    assert_eq!(scalar(&c, Variable::RequestBody), "");
}

#[test]
fn an_empty_body_is_not_parsed_and_names_no_processor_under_force() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.force_body_variable(true);
    c.process_body(&mut Deadline::new(None));
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "");
}

// --- the limit ---

/// `Reject`: the chunk that brings the body to the limit is refused, with `INBOUND_DATA_ERROR`, and so is every
/// later one (`transaction.go:1241-1246`, `:1218-1222`).
#[test]
fn reject_refuses_the_chunk_that_reaches_the_limit_and_every_later_one() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(5, LimitAction::Reject));
    assert_eq!(c.write_body(b"a=1&", Partial::AsWritten), Ok(()));
    assert_eq!(scalar(&c, Variable::InboundDataError), "");
    assert_eq!(c.write_body(b"b", Partial::AsWritten), Err(OverLimit));
    assert_eq!(scalar(&c, Variable::InboundDataError), "1");
    assert_eq!(c.write_body(b"", Partial::AsWritten), Err(OverLimit));
    assert_eq!(c.body.buffer, b"a=1&");
}

/// `>=`: a body of exactly the limit is over it, as Coraza has it (`transaction.go:1241`).
#[test]
fn a_body_of_exactly_the_limit_is_rejected() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(3, LimitAction::Reject));
    assert_eq!(c.write_body(b"a=1", Partial::AsWritten), Err(OverLimit));
    let mut c = collections(&snap, limited(4, LimitAction::Reject));
    assert_eq!(c.write_body(b"a=1", Partial::AsWritten), Ok(()));
}

/// `ProcessPartial`: what fits is kept and parsed, the rest dropped, `INBOUND_DATA_ERROR` set, no error raised
/// (`transaction.go:1248-1255`, `:1225-1227`).
#[test]
fn process_partial_keeps_what_fits_and_parses_it() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(7, LimitAction::ProcessPartial));
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    assert_eq!(c.write_body(b"a=1&b=2&c=3", Partial::AsWritten), Ok(()));
    assert_eq!(c.write_body(b"&d=4", Partial::AsWritten), Ok(()));
    c.process_body(&mut Deadline::new(None));
    assert_eq!(scalar(&c, Variable::InboundDataError), "1");
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
    assert_eq!(post(&c), [pair("a", "1"), pair("b", "2")]);
    assert_eq!(scalar(&c, Variable::RequestBody), "a=1&b=2");
}

/// D35: a body the integration cut is parsed as it stands; `INBOUND_DATA_ERROR` is the only flag, and a half pair
/// at the cut is a pair.
#[test]
fn a_truncated_body_sets_inbound_data_error_and_no_body_error() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.write_body(b"a=1&b=%4", Partial::AsWritten)
        .expect("under the limit");
    c.mark_body_truncated(100, Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(scalar(&c, Variable::InboundDataError), "1");
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
    assert_eq!(scalar(&c, Variable::ReqbodyErrorMsg), "");
    assert_eq!(post(&c), [pair("a", "1"), pair("b", "%4")]);
}

/// `transaction.go:1214-1216` returns before `:1242` sets the flag: with no body access a cut body is no flag (D59).
#[test]
fn a_truncated_body_without_request_body_access_sets_no_flag() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, BodyConfig::default());
    assert_eq!(c.mark_body_truncated(u64::MAX, Partial::AsWritten), Ok(()));
    assert_eq!(scalar(&c, Variable::InboundDataError), "");
}

/// D92: the size the client sent is judged as a chunk is (`transaction.go:1241`, `>=`): at the limit under `Reject` the
/// body is refused, one byte under it is not, and a refused body refuses every later chunk.
#[test]
fn a_truncated_body_whose_size_reaches_the_limit_under_reject_is_refused() {
    let snap = Snapshot::new();
    for (sent, refused) in [(9, false), (10, true), (11, true), (u64::MAX, true)] {
        let mut c = collections(&snap, limited(10, LimitAction::Reject));
        c.write_body(b"abc", Partial::AsWritten)
            .expect("under the limit");
        let expected = if refused { Err(OverLimit) } else { Ok(()) };
        assert_eq!(
            c.mark_body_truncated(sent, Partial::AsWritten),
            expected,
            "{sent}"
        );
        assert_eq!(scalar(&c, Variable::InboundDataError), "1", "{sent}");
        assert_eq!(
            c.write_body(b"d", Partial::AsWritten).is_err(),
            refused,
            "{sent}"
        );
    }
}

/// A body a chunk already refused stays refused, whatever size the integration reports.
#[test]
fn a_refused_body_stays_refused_when_it_is_reported_truncated() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(10, LimitAction::Reject));
    assert_eq!(
        c.write_body(b"0123456789", Partial::AsWritten),
        Err(OverLimit)
    );
    assert_eq!(c.mark_body_truncated(1, Partial::AsWritten), Err(OverLimit));
}

/// `ProcessPartial` keeps what fits and refuses nothing: a size past the limit only sets the flag.
#[test]
fn a_truncated_body_past_the_limit_under_process_partial_only_sets_the_flag() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(10, LimitAction::ProcessPartial));
    c.write_body(b"abc", Partial::AsWritten)
        .expect("under the limit");
    assert_eq!(c.mark_body_truncated(u64::MAX, Partial::AsWritten), Ok(()));
    assert_eq!(scalar(&c, Variable::InboundDataError), "1");
    assert_eq!(c.write_body(b"d", Partial::AsWritten), Ok(()));
}

/// `ProcessPartial` with a body of exactly the limit: `>=` flags it, the whole body fits and is kept, and the next
/// chunk finds no room and is dropped (`transaction.go:1241-1242`, `:1218-1227`).
#[test]
fn process_partial_keeps_a_body_of_exactly_the_limit_and_drops_the_next_chunk() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(7, LimitAction::ProcessPartial));
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    assert_eq!(c.write_body(b"a=1&b=2", Partial::AsWritten), Ok(()));
    assert_eq!(scalar(&c, Variable::InboundDataError), "1");
    assert_eq!(c.write_body(b"&c=3", Partial::AsWritten), Ok(()));
    c.process_body(&mut Deadline::new(None));
    assert_eq!(post(&c), [pair("a", "1"), pair("b", "2")]);
    assert_eq!(scalar(&c, Variable::RequestBody), "a=1&b=2");
}

/// D135: `DetectionOnly` forces `ProcessPartial` over the `Reject` written: the chunk that reaches the limit is kept up to
/// it, and neither it nor a size past the limit is refused (`coraza v3.9.0:waf.go:120-133`, `internal/corazawaf/
/// transaction.go:1248-1255`).
#[test]
fn forced_process_partial_keeps_what_fits_under_reject_and_refuses_nothing() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(7, LimitAction::Reject));
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    assert_eq!(c.write_body(b"a=1&b=2&c=3", Partial::Forced), Ok(()));
    assert_eq!(c.mark_body_truncated(u64::MAX, Partial::Forced), Ok(()));
    assert_eq!(scalar(&c, Variable::InboundDataError), "1");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(post(&c), [pair("a", "1"), pair("b", "2")]);
}

/// Chunks under the limit add up to one body, with no flag.
#[test]
fn chunks_under_the_limit_make_one_body() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(100, LimitAction::Reject));
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    assert_eq!(c.write_body(b"a=1&b=", Partial::AsWritten), Ok(()));
    assert_eq!(c.write_body(b"2&c=3", Partial::AsWritten), Ok(()));
    c.process_body(&mut Deadline::new(None));
    assert_eq!(scalar(&c, Variable::InboundDataError), "");
    assert_eq!(post(&c), [pair("a", "1"), pair("b", "2"), pair("c", "3")]);
    assert_eq!(scalar(&c, Variable::RequestBody), "a=1&b=2&c=3");
}

/// Empty pieces are skipped, a piece with an empty name is a pair (`url.go:36-66`).
#[test]
fn empty_pieces_are_skipped_and_an_empty_name_is_kept() {
    let snap = Snapshot::new();
    assert_eq!(post(&form(&snap, b"&")), []);
    assert_eq!(post(&form(&snap, b"=x")), [pair("", "x")]);
    assert_eq!(post(&form(&snap, b"a&&")), [pair("a", "")]);
}

/// Only the first `Content-Type` selects the processor (`transaction.go:464-488`).
#[test]
fn the_first_content_type_header_wins() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"text/plain");
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.write_body(b"a=1", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "");
    assert_eq!(post(&c), []);

    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.add_header(b"content-type", b"text/plain");
    c.write_body(b"a=1", Partial::AsWritten)
        .expect("under the limit");
    c.process_body(&mut Deadline::new(None));
    assert_eq!(post(&c), [pair("a", "1")]);
}

/// Properties over any body (D73): a body built from parts gives back those parts, whatever the parts and however the
/// body is cut into chunks. The examples above and the oracle's corpora (`parity.rs`) hold for chosen bodies.
mod properties {
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::*;

    /// `xml/tables.rs`: the elements that close themselves at the next token.
    const AUTO_CLOSE: [&str; 13] = [
        "basefont", "br", "area", "link", "img", "param", "hr", "input", "col", "frame", "isindex",
        "base", "meta",
    ];

    /// Where `body` is cut into the chunks `write_body` is given.
    fn cuts() -> impl Strategy<Value = Vec<prop::sample::Index>> {
        prop::collection::vec(any::<prop::sample::Index>(), 0..4)
    }

    /// `body` processed as `processor` (named by `Content-Type`, or by `ctl` when it is `None`), written in the
    /// chunks `cuts` makes.
    fn processed<'request>(
        snapshot: &'request Snapshot,
        content_type: Option<&'request [u8]>,
        processor: &str,
        body: &[u8],
        cuts: &[prop::sample::Index],
    ) -> Collections<'request> {
        let mut c = collections(snapshot, on());
        match content_type {
            Some(content_type) => c.add_header(b"Content-Type", content_type),
            None => c.set_body_processor(processor),
        }
        let mut at: Vec<usize> = cuts.iter().map(|cut| cut.index(body.len() + 1)).collect();
        at.sort_unstable();
        let mut start = 0;
        for end in at.into_iter().chain([body.len()]) {
            c.write_body(&body[start..end], Partial::AsWritten)
                .expect("under the limit");
            start = end;
        }
        c.process_body(&mut Deadline::new(None));
        c
    }

    fn post_bytes(c: &Collections<'_>) -> Vec<(Vec<u8>, Vec<u8>)> {
        c.args_post
            .iter()
            .map(|entry| (entry.name.to_vec(), entry.value.to_vec()))
            .collect()
    }

    fn values(entries: &Entries<'_>) -> Vec<Vec<u8>> {
        entries.iter().map(|entry| entry.value.to_vec()).collect()
    }

    /// `pairs` as a collection lists them (D141): the keys in the order of their first arrival, folded as every key
    /// is, and under each its values in the order they came.
    fn grouped<V: Clone>(pairs: &[(Vec<u8>, V)]) -> Vec<(Vec<u8>, V)> {
        let mut keys: Vec<Vec<u8>> = Vec::new();
        for (key, _) in pairs {
            let folded = fold_key(key).into_owned();
            if !keys.contains(&folded) {
                keys.push(folded);
            }
        }
        keys.iter()
            .flat_map(|folded| {
                pairs
                    .iter()
                    .filter(move |(key, _)| fold_key(key).as_ref() == folded.as_slice())
                    .cloned()
            })
            .collect()
    }

    // --- urlencoded ---

    /// `name=value` pairs joined by `&`, each byte other than `A-Za-z0-9-._~` percent-encoded in either case, a
    /// space sometimes as `+`.
    fn form_encoded(pairs: &[(Vec<u8>, Vec<u8>)], choices: &[bool]) -> Vec<u8> {
        let mut choice = choices.iter().cycle();
        let mut encode = |bytes: &[u8], out: &mut Vec<u8>| {
            for &byte in bytes {
                let pick = *choice.next().expect("a cycle never ends");
                if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
                    out.push(byte);
                } else if byte == b' ' && pick {
                    out.push(b'+');
                } else if pick {
                    out.extend(format!("%{byte:02X}").bytes());
                } else {
                    out.extend(format!("%{byte:02x}").bytes());
                }
            }
        };
        let mut body = Vec::new();
        for (index, (name, value)) in pairs.iter().enumerate() {
            if index > 0 {
                body.push(b'&');
            }
            encode(name, &mut body);
            body.push(b'=');
            encode(value, &mut body);
        }
        body
    }

    // --- multipart ---

    #[derive(Clone, Debug)]
    struct Part {
        name: String,
        file: Option<String>,
        content_type: bool,
        content: Vec<u8>,
    }

    impl Part {
        fn disposition(&self) -> String {
            match &self.file {
                Some(file) => format!(
                    "Content-Disposition: form-data; name=\"{}\"; filename=\"{file}\"",
                    self.name
                ),
                None => format!("Content-Disposition: form-data; name=\"{}\"", self.name),
            }
        }
    }

    const DELIMITING: &[&[u8]] = &[b"\r\n", b"--", b"\n", b"\r", b"-"];

    fn part() -> impl Strategy<Value = Part> {
        // Bytes, with the ones a delimiter is made of often, and contents both side of the reader's 4096-byte window.
        let piece = prop_oneof![
            3 => any::<u8>().prop_map(|byte| vec![byte]),
            1 => prop::sample::select(DELIMITING).prop_map(<[u8]>::to_vec),
        ];
        // The long contents start with one repeated byte: a strategy per byte took most of the nightly run's time.
        let fill = prop_oneof![Just(0), 3500..4500_usize];
        let content = (any::<u8>(), fill, prop::collection::vec(piece, 0..48))
            .prop_map(|(byte, len, pieces)| [vec![byte; len], pieces.concat()].concat());
        (
            "[a-zA-Z0-9_]{1,8}",
            prop::option::of("[a-z0-9_]{1,6}\\.[a-z]{1,3}"),
            any::<bool>(),
            content,
        )
            .prop_map(|(name, file, content_type, content)| Part {
                name,
                content_type: content_type && file.is_some(),
                file,
                content,
            })
    }

    fn multipart_body(boundary: &str, parts: &[Part]) -> Vec<u8> {
        let mut body = Vec::new();
        for part in parts {
            body.extend(format!("--{boundary}\r\n{}\r\n", part.disposition()).bytes());
            if part.content_type {
                body.extend(b"Content-Type: application/octet-stream\r\n");
            }
            body.extend(b"\r\n");
            body.extend(&part.content);
            body.extend(b"\r\n");
        }
        body.extend(format!("--{boundary}--\r\n").bytes());
        body
    }

    // --- JSON ---

    #[derive(Clone, Debug)]
    enum Json {
        Object(Vec<(Text, Json)>),
        Array(Vec<Json>),
        String(Text),
        /// As written.
        Number(String),
        Bool(bool),
        Null,
    }

    /// A string, and for each of its characters whether to write it as a `\u` escape.
    #[derive(Clone, Debug)]
    struct Text(Vec<(char, bool)>);

    impl Text {
        fn value(&self) -> Vec<u8> {
            self.0
                .iter()
                .map(|&(c, _)| c)
                .collect::<String>()
                .into_bytes()
        }

        fn write(&self, out: &mut String) {
            out.push('"');
            for &(c, escaped) in &self.0 {
                match c {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\n' => out.push_str("\\n"),
                    '\t' if !escaped => out.push_str("\\t"),
                    c if escaped || u32::from(c) < 0x20 => {
                        let mut units = [0_u16; 2];
                        for unit in c.encode_utf16(&mut units) {
                            let _ = write!(out, "\\u{unit:04x}");
                        }
                    }
                    c => out.push(c),
                }
            }
            out.push('"');
        }
    }

    fn text() -> impl Strategy<Value = Text> {
        prop::collection::vec((any::<char>(), prop::bool::weighted(0.2)), 0..8).prop_map(Text)
    }

    fn json() -> impl Strategy<Value = Json> {
        let leaf = prop_oneof![
            text().prop_map(Json::String),
            "-?(0|[1-9][0-9]{0,5})(\\.[0-9]{1,3})?([eE][+-]?[0-9]{1,2})?".prop_map(Json::Number),
            any::<bool>().prop_map(Json::Bool),
            Just(Json::Null),
        ];
        let container = |inner: BoxedStrategy<Json>| {
            prop_oneof![
                prop::collection::vec((text(), inner.clone()), 0..5).prop_map(Json::Object),
                prop::collection::vec(inner, 0..5).prop_map(Json::Array),
            ]
        };
        let tree = leaf.prop_recursive(4, 48, 5, move |inner| container(inner.boxed()));
        // The root is a container: a scalar root is no form a client posts.
        tree.prop_filter("a container", |json| {
            matches!(json, Json::Object(_) | Json::Array(_))
        })
    }

    impl Json {
        /// The text, with `space` (cycled) between the tokens.
        fn write(&self, out: &mut String, space: &mut impl Iterator<Item = &'static str>) {
            match self {
                Self::Object(members) => {
                    out.push('{');
                    for (index, (name, value)) in members.iter().enumerate() {
                        if index > 0 {
                            out.push(',');
                        }
                        out.push_str(space.next().expect("a cycle never ends"));
                        name.write(out);
                        out.push_str(space.next().expect("a cycle never ends"));
                        out.push(':');
                        value.write(out, space);
                    }
                    out.push('}');
                }
                Self::Array(items) => {
                    out.push('[');
                    for (index, item) in items.iter().enumerate() {
                        if index > 0 {
                            out.push(',');
                        }
                        out.push_str(space.next().expect("a cycle never ends"));
                        item.write(out, space);
                    }
                    out.push(']');
                }
                Self::String(text) => text.write(out),
                Self::Number(number) => out.push_str(number),
                Self::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
                Self::Null => out.push_str("null"),
            }
        }

        /// The entries `json.rs` documents: the path as the name, a string unescaped, `null` as nothing, the rest as
        /// written, after the elements of an array that has some, its length under its own path, and nothing under
        /// the path of a member whose value is empty. An entry whose name holds `ſ` or `K` comes again under the name
        /// with `s` and `k`.
        fn flattened(&self, name: &mut Vec<u8>, out: &mut Vec<(Vec<u8>, Vec<u8>)>) {
            let base = name.len();
            let entry = |value: Vec<u8>, name: &[u8], out: &mut Vec<(Vec<u8>, Vec<u8>)>| {
                out.push((name.to_vec(), value.clone()));
                let folded = String::from_utf8_lossy(name)
                    .replace('\u{17f}', "s")
                    .replace('\u{212a}', "k");
                if folded.as_bytes() != name {
                    out.push((folded.into_bytes(), value));
                }
            };
            match self {
                Self::Object(members) => {
                    for (key, value) in members {
                        name.push(b'.');
                        name.extend(key.value());
                        value.flattened(name, out);
                        if matches!(value, Self::Object(items) if items.is_empty())
                            || matches!(value, Self::Array(items) if items.is_empty())
                        {
                            Self::Null.flattened(name, out);
                        }
                        name.truncate(base);
                    }
                }
                Self::Array(items) => {
                    for (index, item) in items.iter().enumerate() {
                        name.extend(format!(".{index}").bytes());
                        item.flattened(name, out);
                        name.truncate(base);
                    }
                    if !items.is_empty() {
                        entry(items.len().to_string().into_bytes(), name, out);
                    }
                }
                Self::String(text) => entry(text.value(), name, out),
                Self::Number(number) => entry(number.clone().into_bytes(), name, out),
                Self::Bool(value) => entry(value.to_string().into_bytes(), name, out),
                Self::Null => entry(Vec::new(), name, out),
            }
        }
    }

    // --- XML ---

    /// Text between tags: white space around a run of characters that neither starts nor ends with white space.
    #[derive(Clone, Debug)]
    struct Run {
        before: String,
        core: String,
        after: String,
    }

    fn run() -> impl Strategy<Value = Run> {
        (
            "[ \t\n]{0,2}",
            "([^\\s\\p{C}]([^\\p{C}]{0,10}[^\\s\\p{C}])?)?",
            "[ \t\n]{0,2}",
        )
            .prop_map(|(before, core, after)| Run {
                before,
                core,
                after,
            })
    }

    #[derive(Clone, Debug)]
    struct Element {
        name: String,
        attributes: Vec<(String, String)>,
        /// The text before each child, and the child.
        children: Vec<(Option<Run>, Element)>,
        tail: Option<Run>,
    }

    fn element() -> impl Strategy<Value = Element> {
        // An element of `AUTO_CLOSE` closes itself at the next token: not the shape built here.
        let name = "[a-z]{1,6}".prop_filter("not self-closing", |name| {
            !AUTO_CLOSE.contains(&name.as_str())
        });
        let attributes = prop::collection::btree_map("[a-z]{1,4}", "[^\\p{C}]{0,8}", 0..3)
            .prop_map(|attributes| attributes.into_iter().collect::<Vec<_>>());
        let leaf = (name.clone(), attributes.clone(), prop::option::of(run())).prop_map(
            |(name, attributes, tail)| Element {
                name,
                attributes,
                children: Vec::new(),
                tail,
            },
        );
        leaf.prop_recursive(4, 32, 4, move |inner| {
            (
                name.clone(),
                attributes.clone(),
                prop::collection::vec((prop::option::of(run()), inner), 0..4),
                prop::option::of(run()),
            )
                .prop_map(|(name, attributes, children, tail)| Element {
                    name,
                    attributes,
                    children,
                    tail,
                })
        })
    }

    fn escaped(text: &str, quote: bool) -> String {
        let mut out = String::with_capacity(text.len());
        for c in text.chars() {
            match c {
                '&' => out.push_str("&amp;"),
                '<' => out.push_str("&lt;"),
                '>' => out.push_str("&gt;"),
                '"' if quote => out.push_str("&quot;"),
                c => out.push(c),
            }
        }
        out
    }

    impl Run {
        fn write(&self, out: &mut String) {
            out.push_str(&self.before);
            out.push_str(&escaped(&self.core, false));
            out.push_str(&self.after);
        }

        /// The run trimmed, then, when a line break leads it, the run with its leading white space (ffcf51a1).
        fn content(&self, own: &mut Own, out: &mut Vec<Vec<u8>>) {
            if !self.core.is_empty() {
                out.push(self.core.clone().into_bytes());
                if self.before.contains('\n') {
                    out.push(format!("{}{}", self.before, self.core).into_bytes());
                }
            }
            own.add(self);
        }
    }

    /// The text directly inside one element, given joined when markup cut it where no white space parts the
    /// pieces (7270216e).
    #[derive(Default)]
    struct Own {
        text: String,
        pieces: usize,
        tight: bool,
        ends_space: Option<bool>,
    }

    impl Own {
        fn add(&mut self, run: &Run) {
            let text = [run.before.as_str(), &run.core, &run.after].concat();
            let (Some(first), Some(last)) = (text.chars().next(), text.chars().last()) else {
                return;
            };
            if self.ends_space == Some(false) && !first.is_whitespace() {
                self.tight = true;
            }
            self.ends_space = Some(last.is_whitespace());
            self.text.push_str(&text);
            if !run.core.is_empty() {
                self.pieces += 1;
            }
        }

        fn finish(self, out: &mut Vec<Vec<u8>>) {
            let joined = self.text.trim().as_bytes();
            if self.pieces > 1 && self.tight && out.last().map(Vec::as_slice) != Some(joined) {
                out.push(joined.to_vec());
            }
        }
    }

    impl Element {
        fn write(&self, out: &mut String) {
            out.push('<');
            out.push_str(&self.name);
            for (name, value) in &self.attributes {
                let _ = write!(out, " {name}=\"{}\"", escaped(value, true));
            }
            out.push('>');
            for (run, child) in &self.children {
                if let Some(run) = run {
                    run.write(out);
                }
                child.write(out);
            }
            if let Some(run) = &self.tail {
                run.write(out);
            }
            let _ = write!(out, "</{}>", self.name);
        }

        /// `XML://@*` and `XML:/*` as `xml.rs` documents them: every attribute value, then every run of text
        /// trimmed, unless nothing is left, with the second values D126 adds, both in document order.
        fn read(&self, attributes: &mut Vec<Vec<u8>>, content: &mut Vec<Vec<u8>>) {
            attributes.extend(
                self.attributes
                    .iter()
                    .map(|(_, value)| value.clone().into_bytes()),
            );
            let mut own = Own::default();
            for (run, child) in &self.children {
                if let Some(run) = run {
                    run.content(&mut own, content);
                }
                child.read(attributes, content);
            }
            if let Some(run) = &self.tail {
                run.content(&mut own, content);
            }
            own.finish(content);
        }
    }

    proptest! {
        /// `urlencoded` gives back the pairs it was sent, in order, and keeps the body as `REQUEST_BODY` (which an empty
        /// body leaves unset).
        #[test]
        fn a_form_gives_back_its_pairs(
            pairs in prop::collection::vec(
                (prop::collection::vec(any::<u8>(), 0..8), prop::collection::vec(any::<u8>(), 0..8)),
                1..12,
            ),
            choices in prop::collection::vec(any::<bool>(), 1..5),
            cuts in cuts(),
        ) {
            let body = form_encoded(&pairs, &choices);
            let snap = Snapshot::new();
            let c = processed(&snap, Some(b"application/x-www-form-urlencoded"), "", &body, &cuts);
            prop_assert_eq!(post_bytes(&c), grouped(&pairs));
            prop_assert_eq!(c.scalar(Variable::RequestBody).map(|stored| stored.value.to_vec()), Some(body));
            prop_assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
        }

        /// `multipart` gives back its fields, its files and their part headers, and counts every part's bytes in
        /// `FILES_COMBINED_SIZE` (`multipart.go:27-351`).
        #[test]
        fn a_multipart_body_gives_back_its_parts(
            boundary in "[a-zA-Z0-9]{8,24}",
            parts in prop::collection::vec(part(), 1..5),
            cuts in cuts(),
        ) {
            let delimiter = format!("--{boundary}").into_bytes();
            prop_assume!(parts.iter().all(|part| !part.content.windows(delimiter.len()).any(|w| w == delimiter.as_slice())));
            let body = multipart_body(&boundary, &parts);
            let content_type = format!("multipart/form-data; boundary={boundary}").into_bytes();
            let snap = Snapshot::new();
            let c = processed(&snap, Some(&content_type), "", &body, &cuts);
            prop_assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
            prop_assert_eq!(scalar(&c, Variable::MultipartStrictError), "");
            let fields: Vec<(Vec<u8>, Vec<u8>)> = parts
                .iter()
                .filter(|part| part.file.is_none())
                .map(|part| (part.name.clone().into_bytes(), part.content.clone()))
                .collect();
            prop_assert_eq!(post_bytes(&c), grouped(&fields));
            let by_name = |value: &dyn Fn(&Part) -> Option<Vec<u8>>| -> Vec<Vec<u8>> {
                let pairs: Vec<(Vec<u8>, Vec<u8>)> = parts
                    .iter()
                    .filter_map(|part| Some((part.name.clone().into_bytes(), value(part)?)))
                    .collect();
                grouped(&pairs).into_iter().map(|(_, value)| value).collect()
            };
            prop_assert_eq!(
                values(&c.files),
                by_name(&|part| part.file.clone().map(String::into_bytes))
            );
            prop_assert_eq!(
                values(&c.files_names),
                by_name(&|part| part.file.is_some().then(|| part.name.clone().into_bytes()))
            );
            let headers: Vec<(Vec<u8>, Vec<u8>)> = parts
                .iter()
                .flat_map(|part| {
                    let name = part.name.clone().into_bytes();
                    let mut headers = vec![(name.clone(), part.disposition().into_bytes())];
                    if part.content_type {
                        headers.push((name, b"Content-Type: application/octet-stream".to_vec()));
                    }
                    headers
                })
                .collect();
            let headers: Vec<Vec<u8>> = grouped(&headers).into_iter().map(|(_, line)| line).collect();
            prop_assert_eq!(values(&c.part_headers), headers);
            let size: usize = parts.iter().map(|part| part.content.len()).sum();
            prop_assert_eq!(scalar(&c, Variable::FilesCombinedSize), size.to_string());
        }

        /// `json` flattens any document as `json.rs` documents it, white space and `\u` escapes aside.
        #[test]
        fn a_json_document_flattens_to_its_paths(
            document in json(),
            spaces in prop::collection::vec(prop::sample::select(&["", " ", "\n", "\t", "\r\n  "][..]), 1..5),
            cuts in cuts(),
        ) {
            let mut text = String::new();
            document.write(&mut text, &mut spaces.into_iter().cycle());
            let mut expected = Vec::new();
            document.flattened(&mut b"json".to_vec(), &mut expected);
            let snap = Snapshot::new();
            let c = processed(&snap, None, "JSON", text.as_bytes(), &cuts);
            prop_assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
            prop_assert_eq!(post_bytes(&c), grouped(&expected));
        }

        /// `xml` gives back every attribute value and every run of text of any document, in order.
        #[test]
        fn an_xml_document_gives_back_its_attributes_and_text(document in element(), cuts in cuts()) {
            let mut text = String::new();
            document.write(&mut text);
            let (mut attributes, mut content) = (Vec::new(), Vec::new());
            document.read(&mut attributes, &mut content);
            let expected: Vec<(Vec<u8>, Vec<u8>)> = attributes
                .into_iter()
                .map(|value| (b"//@*".to_vec(), value))
                .chain(content.into_iter().map(|value| (b"/*".to_vec(), value)))
                .collect();
            let snap = Snapshot::new();
            let c = processed(&snap, None, "XML", text.as_bytes(), &cuts);
            prop_assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
            let xml: Vec<(Vec<u8>, Vec<u8>)> =
                c.xml.iter().map(|entry| (entry.name.to_vec(), entry.value.to_vec())).collect();
            prop_assert_eq!(xml, expected);
        }
    }
}
