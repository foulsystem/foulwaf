//! Body intake and the `urlencoded` processor. Expectations cite Coraza (`coraza 4e7f9751:path:line`) or D59.

use std::num::NonZeroUsize;

use super::*;
use crate::compile::Snapshot;
use crate::state::entries::Entries;
use crate::transaction::Connection;

fn collections(snapshot: &Snapshot, config: BodyConfig) -> Collections<'_> {
    let connection = Connection {
        client_addr: "192.0.2.1".parse().expect("an address"),
        client_port: 51000,
        server_addr: "198.51.100.7".parse().expect("an address"),
        server_port: 80,
    };
    let limit = NonZeroUsize::new(1000).expect("a non-zero limit");
    let mut c = Collections::new(snapshot, &connection, limit);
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
fn form<'s>(snapshot: &'s Snapshot, body: &[u8]) -> Collections<'s> {
    let mut c = collections(snapshot, on());
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.write_body(body).expect("under the limit");
    c.process_body();
    c
}

// --- the parse ---

/// `+` is a space, `%41` is `A`, a piece with no `=` is a key with an empty value, duplicates stay in order
/// (`internal/url/url.go:36-66`, `:100-135`).
#[test]
fn a_form_body_fills_args_post_in_order() {
    let snap = Snapshot::new();
    let c = form(&snap, b"a=1&b&c=%41+d&a=2&&=x");
    assert_eq!(
        post(&c),
        [
            pair("a", "1"),
            pair("b", ""),
            pair("c", "A d"),
            pair("a", "2"),
            pair("", "x"),
        ]
    );
    assert_eq!(scalar(&c, Variable::RequestBody), "a=1&b&c=%41+d&a=2&&=x");
    assert_eq!(scalar(&c, Variable::RequestBodyLength), "21");
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
}

/// A `%` that is no escape stays as the bytes it was, whole body parsed, no error: `queryUnescape` is non-strict
/// (`url.go:100-135`), and the processor returns no error (`urlencoded.go:17-40`).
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

#[test]
fn the_argument_limit_cuts_the_body_arguments_and_sets_the_flag() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.argument_limit = NonZeroUsize::new(2).expect("a non-zero limit");
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.write_body(b"a=1&b=2&c=3").expect("under the limit");
    c.process_body();
    assert_eq!(post(&c), [pair("a", "1"), pair("b", "2")]);
    assert_eq!(scalar(&c, Variable::ArgumentsLimitReached), "1");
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
    c.write_body(b"a=1").expect("under the limit");
    c.process_body();
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "URLENCODED");
    assert_eq!(post(&c), [pair("a", "1")]);
}

/// No processor and no force: the body flows through and nothing is raised (`transaction.go:1147-1151`).
#[test]
fn a_body_without_a_processor_is_not_parsed() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"text/plain");
    c.write_body(b"a=1").expect("under the limit");
    c.process_body();
    assert_eq!(post(&c), []);
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "");
}

/// `ctl:forceRequestBodyVariable=On` with no processor named makes it `URLENCODED` (`transaction.go:1129-1141`); one
/// that is named stays.
#[test]
fn forcing_the_body_variable_names_urlencoded_only_when_no_processor_is_named() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"text/plain");
    c.force_body_variable(true);
    c.write_body(b"a=1&b=2").expect("under the limit");
    c.process_body();
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "URLENCODED");
    assert_eq!(post(&c), [pair("a", "1"), pair("b", "2")]);

    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=x");
    c.force_body_variable(true);
    c.write_body(b"a=1").expect("under the limit");
    c.process_body();
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "MULTIPART");
    assert_eq!(post(&c), []);
}

/// `ctl:requestBodyProcessor=urlencoded` sets the upper-case name (`ctl.go:260-267`).
#[test]
fn the_ctl_form_names_the_processor() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"application/json");
    c.set_body_processor("urlencoded");
    c.write_body(b"a=1").expect("under the limit");
    c.process_body();
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "URLENCODED");
    assert_eq!(post(&c), [pair("a", "1")]);
}

/// A request whose processor is `JSON`, as rule 200001 of `coraza.conf-recommended` chooses it, with `body` in one
/// chunk, processed.
fn json<'s>(snapshot: &'s Snapshot, config: BodyConfig, body: &[u8]) -> Collections<'s> {
    let mut c = collections(snapshot, config);
    c.set_body_processor("JSON");
    c.write_body(body).expect("under the limit");
    c.process_body();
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
    c.write_body(br#"{"a":1,"b":[2"#).expect("under the limit");
    c.mark_body_truncated();
    c.process_body();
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
    c.write_body(b"[[[").expect("under the limit");
    c.mark_body_truncated();
    c.process_body();
    assert_eq!(scalar(&c, Variable::ReqbodyError), "1");
    assert_eq!(
        scalar(&c, Variable::ReqbodyErrorMsg),
        "JSON: max recursion reached while reading json object"
    );
}

/// `multipart.go:22-203`: the fields go to `ARGS_POST`, the files to `FILES` and `FILES_NAMES`, the headers to
/// `MULTIPART_PART_HEADERS`, and `REQUEST_BODY` stays unset (D68).
#[test]
fn a_multipart_body_fills_its_own_collections_and_not_request_body() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=B");
    c.write_body(
        b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"\r\n\r\nhello\r\n--B--\r\n",
    )
    .expect("under the limit");
    c.process_body();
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
    assert_eq!(scalar(&c, Variable::RequestBodyLength), "0");
}

/// A body that fails sets `REQBODY_ERROR` with the processor's name and keeps what was read (`transaction.go:1795`).
#[test]
fn a_multipart_body_that_fails_sets_the_error_and_keeps_what_was_read() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=B");
    c.write_body(
        b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\nbad\r\n\r\n",
    )
    .expect("under the limit");
    c.process_body();
    assert_eq!(post(&c), [pair("a", "1")]);
    assert_eq!(scalar(&c, Variable::ReqbodyError), "1");
    assert_eq!(scalar(&c, Variable::MultipartStrictError), "1");
    assert_eq!(
        scalar(&c, Variable::ReqbodyErrorMsg),
        "MULTIPART: malformed MIME header: missing colon: \"bad\""
    );
}

fn xml_entries(c: &Collections<'_>) -> Vec<(String, String)> {
    c.xml
        .iter()
        .map(|entry| (text(&entry.name), text(&entry.value)))
        .collect()
}

/// `xml.go:18-27`: the attribute values go to `XML://@*`, the text to `XML:/*`; `ARGS_POST`, `REQUEST_BODY` and
/// `REQUEST_BODY_LENGTH` stay as they were.
#[test]
fn an_xml_body_fills_the_xml_collection_and_nothing_else() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.set_body_processor("XML");
    c.write_body(b"<a x=\"1\">hi<b y='2'> there </b></a>")
        .expect("under the limit");
    c.process_body();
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
    assert_eq!(scalar(&c, Variable::RequestBodyLength), "0");
}

/// `xml.go:41-43`: a malformed document is `REQBODY_ERROR` with Go's message after the processor's name, and keeps
/// nothing.
#[test]
fn a_malformed_xml_body_is_a_body_error_and_keeps_nothing() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.set_body_processor("XML");
    c.write_body(b"<a x=\"1\">hi</b></a>")
        .expect("under the limit");
    c.process_body();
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
        c.write_body(body).expect("under the limit");
        c.mark_body_truncated();
        c.process_body();
        (xml_entries(&c), scalar(&c, Variable::ReqbodyError))
    };
    assert_eq!(run(b"<a>x<![CDATA[ab"), (vec![pair("/*", "x")], "0".into()));
    assert_eq!(run(b"<a></b>").1, "1");
}

/// `generateRequestBodyError(errors.New("invalid body processor"))` (`transaction.go:1153-1156`, `:1797-1802`): the
/// message is the processor's name, then the error; rule 200002 logs it.
#[test]
fn an_unknown_processor_is_a_body_error_with_coraza_s_message() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.set_body_processor("foo");
    c.write_body(b"a=1").expect("under the limit");
    c.process_body();
    assert_eq!(scalar(&c, Variable::ReqbodyError), "1");
    assert_eq!(
        scalar(&c, Variable::ReqbodyErrorMsg),
        "FOO: invalid body processor"
    );
    assert_eq!(post(&c), []);
}

#[test]
fn nothing_is_kept_or_parsed_without_request_body_access() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, BodyConfig::default());
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.write_body(b"a=1").expect("not kept");
    c.process_body();
    assert_eq!(post(&c), []);
    assert_eq!(scalar(&c, Variable::RequestBody), "");
}

#[test]
fn an_empty_body_is_not_parsed_and_names_no_processor_under_force() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.force_body_variable(true);
    c.process_body();
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "");
}

// --- the limit ---

/// `Reject`: the chunk that brings the body to the limit is refused, with `INBOUND_DATA_ERROR`, and so is every
/// later one (`transaction.go:992-997`, `:969-973`).
#[test]
fn reject_refuses_the_chunk_that_reaches_the_limit_and_every_later_one() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(5, LimitAction::Reject));
    assert_eq!(c.write_body(b"a=1&"), Ok(()));
    assert_eq!(scalar(&c, Variable::InboundDataError), "");
    assert_eq!(c.write_body(b"b"), Err(OverLimit));
    assert_eq!(scalar(&c, Variable::InboundDataError), "1");
    assert_eq!(c.write_body(b""), Err(OverLimit));
    assert_eq!(c.body.buffer, b"a=1&");
}

/// `>=`: a body of exactly the limit is over it, as Coraza has it (`transaction.go:992`).
#[test]
fn a_body_of_exactly_the_limit_is_rejected() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(3, LimitAction::Reject));
    assert_eq!(c.write_body(b"a=1"), Err(OverLimit));
    let mut c = collections(&snap, limited(4, LimitAction::Reject));
    assert_eq!(c.write_body(b"a=1"), Ok(()));
}

/// `ProcessPartial`: what fits is kept and parsed, the rest dropped, `INBOUND_DATA_ERROR` set, no error raised
/// (`transaction.go:999-1005`, `:976-978`).
#[test]
fn process_partial_keeps_what_fits_and_parses_it() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(7, LimitAction::ProcessPartial));
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    assert_eq!(c.write_body(b"a=1&b=2&c=3"), Ok(()));
    assert_eq!(c.write_body(b"&d=4"), Ok(()));
    c.process_body();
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
    c.write_body(b"a=1&b=%4").expect("under the limit");
    c.mark_body_truncated();
    c.process_body();
    assert_eq!(scalar(&c, Variable::InboundDataError), "1");
    assert_eq!(scalar(&c, Variable::ReqbodyError), "0");
    assert_eq!(scalar(&c, Variable::ReqbodyErrorMsg), "");
    assert_eq!(post(&c), [pair("a", "1"), pair("b", "%4")]);
}

/// `transaction.go:965-967` returns before `:993` sets the flag: with no body access a cut body is no flag (D59).
#[test]
fn a_truncated_body_without_request_body_access_sets_no_flag() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, BodyConfig::default());
    c.mark_body_truncated();
    assert_eq!(scalar(&c, Variable::InboundDataError), "");
}

/// `ProcessPartial` with a body of exactly the limit: `>=` flags it, the whole body fits and is kept, and the next
/// chunk finds no room and is dropped (`transaction.go:976-978`, `:965-967`).
#[test]
fn process_partial_keeps_a_body_of_exactly_the_limit_and_drops_the_next_chunk() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(7, LimitAction::ProcessPartial));
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    assert_eq!(c.write_body(b"a=1&b=2"), Ok(()));
    assert_eq!(scalar(&c, Variable::InboundDataError), "1");
    assert_eq!(c.write_body(b"&c=3"), Ok(()));
    c.process_body();
    assert_eq!(post(&c), [pair("a", "1"), pair("b", "2")]);
    assert_eq!(scalar(&c, Variable::RequestBody), "a=1&b=2");
}

/// Chunks under the limit add up to one body, with no flag.
#[test]
fn chunks_under_the_limit_make_one_body() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, limited(100, LimitAction::Reject));
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    assert_eq!(c.write_body(b"a=1&b="), Ok(()));
    assert_eq!(c.write_body(b"2&c=3"), Ok(()));
    c.process_body();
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

/// Only the first `Content-Type` selects the processor (`transaction.go:395-415`).
#[test]
fn the_first_content_type_header_wins() {
    let snap = Snapshot::new();
    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"text/plain");
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.write_body(b"a=1").expect("under the limit");
    c.process_body();
    assert_eq!(scalar(&c, Variable::ReqbodyProcessor), "");
    assert_eq!(post(&c), []);

    let mut c = collections(&snap, on());
    c.add_header(b"Content-Type", b"application/x-www-form-urlencoded");
    c.add_header(b"content-type", b"text/plain");
    c.write_body(b"a=1").expect("under the limit");
    c.process_body();
    assert_eq!(post(&c), [pair("a", "1")]);
}
