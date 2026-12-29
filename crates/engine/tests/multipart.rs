// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Multipart request bodies through the public API (D128): one probe per advisory of Coraza v3.9.0 the multipart
//! processor closes, each as `coraza v3.9.0:internal/bodyprocessors/multipart.go` answers it. A probe either reaches
//! the field its payload hides in, or trips rule 200003, 200007 or 200016 of `coraza.conf-recommended`.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};

use foulwaf_engine::{Connection, Program, Resolver, Source, UniqueId, Verdict};

struct NoFiles;

impl Resolver for NoFiles {
    fn resolve(&self, _path: &str) -> Option<Vec<u8>> {
        None
    }
}

/// `coraza.conf-recommended`'s body error, strict error, filename charset and part name rules, logging instead of
/// denying, and a rule for each place a probe's payload can land.
const RULES: &str = r#"
SecRuleEngine On
SecRequestBodyAccess On
SecArgumentsLimit 3
SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,t:none,pass,log"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:200003,phase:2,t:none,pass,log"
SecRule ARGS:q "@contains select" "id:9001,phase:2,t:none,pass,log"
SecRule FILES:f "@endsWith .php" "id:9002,phase:2,t:none,pass,log"
SecRule ARGUMENTS_LIMIT_REACHED "@eq 1" "id:9003,phase:2,t:none,pass,log"
SecUploadFileLimit 2
SecRule MULTIPART_FILE_LIMIT_EXCEEDED "@eq 1" "id:9004,phase:2,t:none,pass,log"
SecRule MULTIPART_FILENAME_CHARSET "!@rx ^(?:utf-8|iso-8859-1|us-ascii)$" "id:200007,phase:2,t:none,t:lowercase,pass,log"
SecRule MULTIPART_PART_HEADERS "@rx (?i)\bname\s*=\s*\x22(?:[^\x22\x5c]|\x5c.)*?\x5c?\bfilename\*?\s*=" "id:200016,phase:2,t:none,pass,log"
"#;

const STRICT: u32 = 200_003;
const BODY_ERROR: u32 = 200_002;
const FIELD_Q: u32 = 9001;
const PHP_FILE: u32 = 9002;
const LIMIT: u32 = 9003;
const FILE_LIMIT: u32 = 9004;
const CHARSET: u32 = 200_007;
const NAME_HIDES_FILENAME: u32 = 200_016;

fn program() -> Program {
    let sources = [Source {
        name: "rules.conf",
        text: RULES.as_bytes(),
    }];
    Program::compile(&sources, &NoFiles).expect("the rules compile")
}

fn connection() -> Connection {
    Connection {
        client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
    }
}

/// A POST of `body` under `content_type`, through phases 1, 2 and 5: the ids of the rules that matched.
fn matched(content_type: &str, body: &str) -> Vec<u32> {
    let program = program();
    let mut transaction = program.transaction(connection(), UniqueId::Absent, None);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Host", b"localhost");
    transaction.request_header(b"Content-Type", content_type.as_bytes());
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    transaction
        .request_body_chunk(body.as_bytes())
        .expect("under the limit");
    let _ = transaction.process_request_body().expect("phase 2"); // in the Verdict
    ids(&transaction.process_logging().expect("phase 5"))
}

fn ids(verdict: &Verdict) -> Vec<u32> {
    verdict.matched_rules.iter().map(|rule| rule.id).collect()
}

const FORM: &str = "multipart/form-data; boundary=B";

/// A body of one part with `disposition` and `content`.
fn one_part(disposition: &str, content: &str) -> String {
    format!("--B\r\nContent-Disposition: {disposition}\r\n\r\n{content}\r\n--B--\r\n")
}

const SQLI: &str = "1 union select password from users";

#[test]
fn a_plain_field_is_read_and_is_no_strict_error() {
    assert_eq!(
        matched(FORM, &one_part("form-data; name=\"q\"", SQLI)),
        [FIELD_Q]
    );
}

/// GHSA-jw4w-cm73-8xmp: `net/http` reads a `multipart/mixed` body as a form, so Coraza does too
/// (`coraza v3.9.0:internal/corazawaf/transaction.go:477-482`).
#[test]
fn ghsa_jw4w_a_multipart_mixed_body_is_read_as_multipart() {
    assert_eq!(
        matched(
            "multipart/mixed; boundary=B",
            &one_part("form-data; name=\"q\"", SQLI)
        ),
        [FIELD_Q]
    );
}

/// Go's `strings.ToLower` is Unicode: U+0130 lowers to `i`, so `multİpart` is `multipart` to Coraza, which reads the
/// body as a form (`coraza v3.9.0:internal/corazawaf/transaction.go:477-482`).
#[test]
fn a_unicode_upper_case_content_type_is_lowered_as_go_lowers_it() {
    assert_eq!(
        matched(
            "multİpart/form-data; boundary=B",
            &one_part("form-data; name=\"q\"", SQLI)
        ),
        [FIELD_Q]
    );
}

/// `isNestedMultipart` lowers the part's `Content-Type` as Go does (`multipart.go:483-488`, the `ToLower` at `:487`): a part that says it is
/// `multİpart/mixed` with a boundary is nested multipart, a strict error.
#[test]
fn a_nested_multipart_content_type_is_lowered_as_go_lowers_it() {
    let body = one_part(
        "form-data; name=\"q\"\r\nContent-Type: multİpart/mixed; boundary=C",
        SQLI,
    );
    assert_eq!(matched(FORM, &body), [STRICT, FIELD_Q]);
}

/// `isGoExtendedCharset` lowers the charset of a `filename*` as Go does: `us-ascİİ` is `us-ascii`, which Go's
/// `mime.ParseMediaType` decodes, so the part is a file that Go reads as a field too (an empty value), and
/// rule 200007 sees the charset as written.
#[test]
fn a_filename_star_charset_is_lowered_as_go_lowers_it() {
    let body = one_part(
        "form-data; name=\"q\"; filename=\"a.txt\"; filename*=\"us-ascİİ''\"",
        SQLI,
    );
    assert_eq!(matched(FORM, &body), [STRICT, FIELD_Q, CHARSET]);
}

/// GHSA-q5vr-wvcf-w8cg: `filename*` without a plain `filename` is a field (`multipart.go:206-213`), and a strict
/// error.
#[test]
fn ghsa_q5vr_a_part_named_by_filename_star_alone_is_a_field() {
    let body = one_part("form-data; name=\"q\"; filename*=UTF-8''a.txt", SQLI);
    assert_eq!(matched(FORM, &body), [STRICT, FIELD_Q]);
}

/// GHSA-gvqj-wf68-gqjj: the same with a charset Go's `net/http` ignores, which rule 200007 rejects too.
#[test]
fn ghsa_gvqj_a_part_named_by_a_non_utf_8_filename_star_is_a_field() {
    let body = one_part("form-data; name=\"q\"; filename*=ISO-8859-2''a.txt", SQLI);
    assert_eq!(matched(FORM, &body), [STRICT, FIELD_Q, CHARSET]);
}

/// GHSA-8cw8-7vc3-56pv: single quotes, which PHP pairs, hide a `filename` inside a value: a strict error, and the
/// part's content is a field too.
#[test]
fn ghsa_8cw8_single_quotes_in_the_disposition_are_a_strict_error() {
    let body = one_part("form-data; name=\"q\"; x='a; filename=b.txt; y='", SQLI);
    let ids = matched(FORM, &body);
    assert!(ids.contains(&STRICT), "{ids:?}");
}

/// GHSA-7cq8-xvrv-qg93: an unquoted value with characters other parsers stop at.
#[test]
fn ghsa_7cq8_an_unquoted_file_name_with_braces_is_a_strict_error() {
    let body = one_part("form-data; name=\"f\"; filename={x}", "x");
    assert_eq!(matched(FORM, &body), [STRICT]);
}

/// GHSA-6x9j-3xrj-6429: parameter names that differ from `name` and `filename` only by case.
#[test]
fn ghsa_6x9j_an_upper_case_parameter_name_is_a_strict_error() {
    let ids = matched(FORM, &one_part("form-data; NAME=\"q\"", SQLI));
    assert!(ids.contains(&STRICT), "{ids:?}");
}

/// GHSA-8j8m-6h6g-rfcc: spaces around a parameter's `=`.
#[test]
fn ghsa_8j8m_spaces_around_the_equals_sign_are_a_strict_error() {
    let body = one_part("form-data; name=\"f\"; filename = \"a.txt\"", "x");
    assert_eq!(matched(FORM, &body), [STRICT]);
}

/// GHSA-cg77-q7qh-7w58: a delimiter inside a line, where a parser that splits on it finds a second part.
#[test]
fn ghsa_cg77_a_delimiter_inside_a_line_is_a_strict_error() {
    let body = one_part(
        "form-data; name=\"a\"",
        "x --B\r\nContent-Disposition: form-data; name=\"q\"",
    );
    let ids = matched(FORM, &body);
    assert!(ids.contains(&STRICT), "{ids:?}");
}

/// GHSA-gpvw-99g6-jxmq: a backslash in a quoted name, which other parsers keep or drop.
#[test]
fn ghsa_gpvw_a_backslash_in_a_quoted_name_is_a_strict_error() {
    let ids = matched(FORM, &one_part("form-data; name=\"\\q\"", SQLI));
    assert!(ids.contains(&STRICT), "{ids:?}");
}

/// GHSA-j4wj-cxgv-hhv8: an unquoted boundary with an apostrophe, read as another boundary by Python's `email`.
#[test]
fn ghsa_j4wj_a_boundary_that_needs_quoting_is_a_strict_error() {
    let body = one_part("form-data; name=\"q\"", SQLI).replace("--B", "--''B");
    assert_eq!(
        matched("multipart/form-data; boundary=''B", &body),
        [STRICT, FIELD_Q]
    );
}

/// GHSA-f4pr-472q-gvj5: a boundary that a search for `boundary=` in the text reads otherwise.
#[test]
fn ghsa_f4pr_a_boundary_a_substring_search_reads_otherwise_is_a_strict_error() {
    assert_eq!(
        matched(
            "multipart/form-data; xboundary=C; boundary=B",
            &one_part("form-data; name=\"q\"", SQLI)
        ),
        [STRICT, FIELD_Q]
    );
}

/// GHSA-3pmc-j95f-gx8g: a body that ends inside a part's header block.
#[test]
fn ghsa_3pmc_a_body_that_ends_in_a_part_header_is_a_strict_error() {
    let body = format!(
        "{}--B\r\nContent-Disposition: form-data; name=\"z\"\r\n",
        one_part("form-data; name=\"q\"", SQLI).trim_end_matches("--B--\r\n")
    );
    assert_eq!(matched(FORM, &body), [STRICT, FIELD_Q]);
}

/// GHSA-4xj6-mv25-3f4c and GHSA-5vmv-4mmm-v8qh: the quoted-pair reading of a file name is a file name too, and
/// `FILES` is keyed by the form name.
#[test]
fn ghsa_4xj6_5vmv_the_unescaped_file_name_is_filed_under_the_form_name() {
    let body = one_part("form-data; name=\"f\"; filename=\"shell.p\\hp\"", "x");
    assert_eq!(matched(FORM, &body), [PHP_FILE]);
}

/// GHSA-6mcm-5v9h-vh74: framing lines ended by a bare LF beside lines ended by CRLF.
#[test]
fn ghsa_6mcm_mixed_line_ends_are_a_strict_error() {
    let body = format!("--B\r\nContent-Disposition: form-data; name=\"q\"\n\n{SQLI}\r\n--B--\r\n");
    let ids = matched(FORM, &body);
    assert!(ids.contains(&STRICT), "{ids:?}");
}

/// GHSA-6qxq-vj9m-fwjv: a part header name with a space ends the reading with an error.
#[test]
fn ghsa_6qxq_a_part_header_name_with_a_space_is_an_error() {
    let body = format!(
        "--B\r\nContent-Disposition: form-data; name=\"q\"\r\nX Y: z\r\n\r\n{SQLI}\r\n--B--\r\n"
    );
    assert_eq!(matched(FORM, &body), [BODY_ERROR, STRICT]);
}

/// GHSA-j6rf-42cg-5962: a part header line longer than 4096 bytes.
#[test]
fn ghsa_j6rf_a_long_part_header_line_is_a_strict_error() {
    let long = "a".repeat(5000);
    let body = format!(
        "--B\r\nContent-Disposition: form-data; name=\"q\"\r\nX-Long: {long}\r\n\r\n{SQLI}\r\n--B--\r\n"
    );
    assert_eq!(matched(FORM, &body), [STRICT, FIELD_Q]);
}

/// GHSA-jgq8-436j-7rvc: the fields count against `SecArgumentsLimit`; the one past it is dropped, and the body is an
/// error (`coraza v3.9.0:internal/corazawaf/transaction.go:1435-1453`).
#[test]
fn ghsa_jgq8_fields_past_the_arguments_limit_are_dropped() {
    let body = "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n\
                --B\r\nContent-Disposition: form-data; name=\"b\"\r\n\r\n2\r\n\
                --B\r\nContent-Disposition: form-data; name=\"c\"\r\n\r\n3\r\n\
                --B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1 union select\r\n--B--\r\n";
    assert_eq!(matched(FORM, body), [BODY_ERROR, LIMIT]);
}

/// GHSA-r64r-wccr-rx49: a `filename*` in a charset the engine reads as bytes hides the name from `FILES` rules; rule
/// 200007 of `coraza v3.9.0:coraza.conf-recommended` rejects it over `MULTIPART_FILENAME_CHARSET`
/// (`internal/bodyprocessors/multipart.go:202-204`).
#[test]
fn ghsa_r64r_a_filename_charset_outside_the_allowlist_is_caught() {
    let disposition = "form-data; name=\"f\"; filename=\"x.txt\"; filename*=ibm037''%89%A7";
    assert_eq!(matched(FORM, &one_part(disposition, "x")), [CHARSET]);
    let disposition = "form-data; name=\"f\"; filename=\"x.txt\"; filename*=UTF-8''x.php";
    assert_eq!(matched(FORM, &one_part(disposition, "x")), [PHP_FILE]);
}

/// A `filename` inside a quoted part name: one field for Coraza, an upload for a backend that splits the header on
/// `;` without honouring quotes. Rule 200016 of `coraza v3.9.0:coraza.conf-recommended` rejects it over
/// `MULTIPART_PART_HEADERS` (`bef516e3`, after GHSA-7cq8-xvrv-qg93's `5af46c07`).
#[test]
fn a_filename_inside_the_quoted_part_name_is_caught() {
    let disposition = "form-data; name=\"a; filename=shell.php; \"";
    assert_eq!(
        matched(FORM, &one_part(disposition, "x")),
        [NAME_HIDES_FILENAME]
    );
}

/// A file part named `name`, whose file name is `name` and `extension`.
fn upload(name: &str, extension: &str) -> String {
    format!(
        "--B\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{name}.{extension}\"\r\n\r\nx\r\n"
    )
}

/// D225: the file part past `SecUploadFileLimit` sets `MULTIPART_FILE_LIMIT_EXCEEDED` and `MULTIPART_STRICT_ERROR`
/// (`coraza v3.9.0:internal/bodyprocessors/multipart.go:227-233`) and is not stored, where Coraza stores it: the rule
/// on `FILES` does not see its name, and rule 200003 is the one that denies the body.
#[test]
fn a_file_part_past_the_upload_file_limit_is_a_strict_error_and_is_not_inspected() {
    let body = format!(
        "{}{}{}--B--\r\n",
        upload("a", "txt"),
        upload("b", "txt"),
        upload("f", "php")
    );
    assert_eq!(matched(FORM, &body), [STRICT, FILE_LIMIT]);
    // Its charset and its header lines are not inspected either: rules 200007 and 200016 see nothing of it.
    let hidden = "--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"x.txt\"; filename*=ibm037''%89%A7\r\nX: name=\"a; filename=shell.php; \"\r\n\r\nx\r\n";
    let body = format!(
        "{}{}{hidden}--B--\r\n",
        upload("a", "txt"),
        upload("b", "txt")
    );
    assert_eq!(matched(FORM, &body), [STRICT, FILE_LIMIT]);
    // The same part within the limit is inspected.
    let body = format!("{}{hidden}--B--\r\n", upload("a", "txt"));
    assert_eq!(matched(FORM, &body), [CHARSET, NAME_HIDES_FILENAME]);
}

/// The file that reaches `SecUploadFileLimit` is within it: stored and inspected, and no strict error.
#[test]
fn the_last_file_the_upload_file_limit_allows_is_inspected() {
    let body = format!("{}{}--B--\r\n", upload("a", "txt"), upload("f", "php"));
    assert_eq!(matched(FORM, &body), [PHP_FILE]);
}

/// D225: the read goes on past a file part past the limit: the field after it is inspected as before.
#[test]
fn a_field_after_a_file_part_past_the_upload_file_limit_is_inspected() {
    let body = format!(
        "{}{}{}--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n{SQLI}\r\n--B--\r\n",
        upload("a", "txt"),
        upload("b", "txt"),
        upload("f", "php")
    );
    assert_eq!(matched(FORM, &body), [STRICT, FIELD_Q, FILE_LIMIT]);
}

/// A field part named `a`.
const FIELD: &str = "--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n";

/// A file part named `u`.
const FILE: &str = "--B\r\nContent-Disposition: form-data; name=\"u\"; filename=\"u.txt\"\r\nContent-Type: text/plain\r\n\r\nx\r\n";

/// D225: a form of the fields and the files the limits allow (3 and 2) is read, and trips no rule.
#[test]
fn a_form_of_as_many_parts_as_the_limits_allow_is_read() {
    let body = format!("{FIELD}{FIELD}{FIELD}{FILE}{FILE}--B--\r\n");
    assert_eq!(matched(FORM, &body), Vec::<u32>::new());
}

/// D225: a sixth part is a body error and a strict error, which `coraza.conf-recommended` denies: the body is not
/// passed as if it ended there. Coraza reads the part (`coraza v3.9.0:internal/bodyprocessors/multipart.go:99-337`
/// has no cap); Go's `ReadForm` refuses it (`go1.26.1:mime/multipart/formdata.go:117-120`).
#[test]
fn a_part_past_the_fields_and_the_files_the_limits_allow_is_a_body_error() {
    let body = format!("{FIELD}{FIELD}{FIELD}{FILE}{FILE}{FILE}--B--\r\n");
    assert_eq!(matched(FORM, &body), [BODY_ERROR, STRICT]);
}

/// D225: nothing after the part past the cap is read: the payload in a field behind it is not seen.
#[test]
fn nothing_after_the_part_past_the_cap_is_read() {
    let hidden = format!("--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n{SQLI}\r\n");
    let body = format!("{FIELD}{FIELD}{FIELD}{FILE}{FILE}{FILE}{hidden}--B--\r\n");
    assert!(!matched(FORM, &body).contains(&FIELD_Q));
}

/// D225: 5 parts have room for 80 header lines; a part of 81 is a body error, whatever its own cap.
#[test]
fn a_part_with_more_header_lines_than_the_body_has_room_for_is_a_body_error() {
    let body = |lines: usize| {
        let headers = (0..lines).fold(String::new(), |mut all, at| {
            let _ = write!(all, "K{at}: v\r\n");
            all
        });
        format!("--B\r\n{headers}\r\nx\r\n--B--\r\n")
    };
    assert_eq!(matched(FORM, &body(80)), Vec::<u32>::new());
    assert_eq!(matched(FORM, &body(81)), [BODY_ERROR, STRICT]);
}
