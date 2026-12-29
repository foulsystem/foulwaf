// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `multipart` processor. Expectations cite Coraza (`coraza v3.9.0:path:line`) or Go (`go1.26.1:path:line`);
//! `body/parity/multipart.rs` holds the rest of them against Coraza itself (D28).

use std::time::Instant;

use super::*;
use crate::deadline::STEPS;

const NOT_CUT: Cut = Cut {
    flagged: false,
    by_integration: false,
};
const FORM: &[u8] = b"multipart/form-data; boundary=B";

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

const NO_LIMIT: Limits = Limits {
    arguments: NonZeroUsize::MAX,
    files: None,
};

fn read(body: &[u8], content_type: &[u8], cut: Cut) -> Parsed {
    super::read(body, content_type, cut, NO_LIMIT, &mut Deadline::None)
}

fn origin(content_disposition: &[u8]) -> disposition::Origin {
    disposition::read(content_disposition).1
}

fn parse(body: &[u8]) -> Parsed {
    read(body, FORM, NOT_CUT)
}

fn error(parsed: &Parsed) -> String {
    parsed.error.as_deref().map_or_default(text)
}

fn fields(parsed: &Parsed) -> Vec<(String, String)> {
    parsed
        .fields
        .iter()
        .map(|(name, value)| (text(name.bytes()), text(value)))
        .collect()
}

fn files(parsed: &Parsed) -> Vec<(String, String)> {
    parsed
        .files
        .iter()
        .map(|(name, file)| (text(name.bytes()), text(file)))
        .collect()
}

/// `multipart.go:320-335`: a part with no file name is a field, its content is the value.
#[test]
fn a_part_without_a_file_name_is_a_field() {
    let parsed = parse(
        b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n2\r\n--B--\r\n",
    );
    assert_eq!(
        fields(&parsed),
        [
            ("a".to_owned(), "1".to_owned()),
            ("a".to_owned(), "2".to_owned())
        ]
    );
    assert_eq!(parsed.error, None);
    assert!(!parsed.strict_error);
    assert_eq!(parsed.combined_size, Some(2));
}

/// `multipart.go:206-319`: a part with a file name is a file; its content counts in `FILES_COMBINED_SIZE` and is
/// not kept.
#[test]
fn a_part_with_a_file_name_is_a_file_and_only_its_size_counts() {
    let parsed = parse(
        b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\n\r\nhello\r\n--B\r\nContent-Disposition: form-data; name=\"g\"\r\n\r\nxy\r\n--B--\r\n",
    );
    assert_eq!(files(&parsed), [("f".to_owned(), "a.txt".to_owned())]);
    assert_eq!(files_names(&parsed), ["f"]);
    assert_eq!(fields(&parsed), [("g".to_owned(), "xy".to_owned())]);
    assert_eq!(parsed.combined_size, Some(7));
}

/// `multipart.go:300-314`: `filename*` that decodes to another name adds the second reading beside the first.
#[test]
fn both_readings_of_a_file_name_are_files() {
    let parsed = parse(
        b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"; filename*=UTF-8''b.txt\r\n\r\nx\r\n--B--\r\n",
    );
    assert_eq!(files(&parsed).len(), 2);
    assert_eq!(parsed.files_names.len(), 1);
}

/// `multipart.go:136-155`: every header of every part is recorded under the part's form name.
#[test]
fn the_headers_of_a_part_are_listed_under_its_name() {
    let parsed = parse(
        b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nx-a: 1\r\nX-A: 2\r\n\r\nv\r\n--B--\r\n",
    );
    let lines: Vec<String> = parsed
        .part_headers
        .iter()
        .flat_map(|(_, lines)| lines)
        .map(|line| text(line))
        .collect();
    assert_eq!(
        lines,
        [
            "Content-Disposition: form-data; name=\"a\"",
            "X-A: 1",
            "X-A: 2"
        ]
    );
    assert_eq!(header_names(&parsed), ["a"]);
    // A header sent twice is `MULTIPART_DUPLICATE_PART_HEADER`, which is a strict error (`:83-90`).
    assert!(parsed.duplicate_part_header);
    assert!(parsed.strict_error);
}

/// `mime.ParseMediaType` fails: `MULTIPART_STRICT_ERROR` and the library's message (`multipart.go:30-34`).
#[test]
fn a_content_type_that_does_not_parse_is_a_strict_error() {
    let parsed = read(b"x", b"", NOT_CUT);
    assert!(parsed.strict_error);
    assert_eq!(error(&parsed), "mime: no media type");
}

/// `multipart.go:35-37`: no flag for a media type that is not `multipart/*`.
#[test]
fn a_media_type_that_is_not_multipart_is_an_error_without_a_flag() {
    let parsed = read(b"x", b"text/plain", NOT_CUT);
    assert!(!parsed.strict_error);
    assert_eq!(error(&parsed), "not a multipart body");
}

/// `multipart.go:51` with `mime/multipart/multipart.go:384-386`: no boundary, no reader.
#[test]
fn a_missing_boundary_is_an_error() {
    let parsed = read(b"--B\r\n", b"multipart/form-data", NOT_CUT);
    assert!(parsed.strict_error);
    assert_eq!(error(&parsed), "multipart: boundary is empty");
}

/// `mime/multipart/multipart.go:410-415`: the body ends between parts.
#[test]
fn a_body_that_ends_between_parts_is_an_error_unless_it_was_cut() {
    let body = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B\r";
    let parsed = parse(body);
    assert!(parsed.strict_error);
    assert_eq!(error(&parsed), "multipart: NextPart: EOF");
    // `multipart.go:126-133`: a body cut by the limit ends the reading, with no error.
    let parsed = read(
        body,
        FORM,
        Cut {
            flagged: true,
            by_integration: false,
        },
    );
    assert_eq!(parsed.error, None);
    assert!(!parsed.strict_error);
    assert_eq!(fields(&parsed), [("a".to_owned(), "1".to_owned())]);
}

/// `multipart.go:323-333`: content that ends without its boundary is read to its end and flagged, unless the body
/// was cut (`flagUnexpectedEOF`, `:562-567`).
#[test]
fn content_that_ends_without_a_boundary_is_flagged_unless_the_body_was_cut() {
    let body = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\npartial";
    let parsed = parse(body);
    assert_eq!(fields(&parsed), [("a".to_owned(), "partial".to_owned())]);
    assert!(parsed.strict_error);
    assert_eq!(parsed.error, None);
    let parsed = read(
        body,
        FORM,
        Cut {
            flagged: true,
            by_integration: false,
        },
    );
    assert_eq!(fields(&parsed), [("a".to_owned(), "partial".to_owned())]);
    assert!(!parsed.strict_error);
}

/// D35: the integration cut a header in the middle of its last line, which is left with no colon: that is the cut's
/// doing and is not reported. A header that is malformed some other way is, cut or not (`multipart.go:126-133`). A body
/// that ends inside a header with a colon is `io.EOF`, the end, cut or not.
#[test]
fn only_a_header_cut_mid_line_is_forgiven_on_a_body_the_integration_cut() {
    let cut = Cut {
        flagged: true,
        by_integration: true,
    };
    let parsed = read(b"--B\r\nContent-Disp", FORM, cut);
    assert_eq!(parsed.error, None);
    let parsed = read(b"--B\r\nContent-Disp", FORM, NOT_CUT);
    assert_eq!(
        error(&parsed),
        "malformed MIME header: missing colon: \"Content-Disp\""
    );
    let parsed = read(b"--B\r\nno colon\r\n\r\nx", FORM, cut);
    assert_eq!(
        error(&parsed),
        "malformed MIME header: missing colon: \"no colon\""
    );
    let parsed = read(b"--B\r\nContent-Disposition: form-da", FORM, NOT_CUT);
    assert_eq!(parsed.error, None);
}

/// `net/textproto/reader.go:556-566`: the key in the message is the canonical one when the value is what is wrong.
#[test]
fn a_malformed_header_is_quoted_with_its_key_canonicalised() {
    let parsed = parse(b"--B\r\ncontent-disposition: form\0data\r\n\r\n1\r\n--B--\r\n");
    assert_eq!(
        error(&parsed),
        "malformed MIME header line: Content-Disposition: form\0data"
    );
}

/// `mime/multipart/multipart.go:469-475`: a bare line feed after the first boundary line makes every line end one.
#[test]
fn bare_line_feeds_end_the_lines_of_a_body_that_starts_with_one() {
    let parsed = parse(b"--B\nContent-Disposition: form-data; name=\"a\"\n\n1\n--B--\n");
    assert_eq!(fields(&parsed), [("a".to_owned(), "1".to_owned())]);
    assert_eq!(parsed.error, None);
}

/// `multipart.go:166-172`, `:373-385`: a quoted-printable field is read as sent, its decoding is a value too, and
/// a transfer encoding is a strict error. The header stays.
#[test]
fn a_quoted_printable_field_is_kept_as_sent_and_decoded() {
    let parsed = parse(
        b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nhello=20world=\r\n!\r\n--B--\r\n",
    );
    assert_eq!(
        fields(&parsed),
        [
            ("a".to_owned(), "hello=20world=\r\n!".to_owned()),
            ("a".to_owned(), "hello world!".to_owned())
        ]
    );
    assert_eq!(
        parsed
            .part_headers
            .iter()
            .map(|(_, lines)| lines.len())
            .sum::<usize>(),
        2
    );
    assert!(parsed.strict_error);
    assert_eq!(parsed.error, None);
}

/// `multipart.go:376-381`: a value that does not decode keeps what was decoded up to the error.
#[test]
fn a_quoted_printable_value_that_fails_keeps_its_decoded_start() {
    assert_eq!(qp::decode(b"ab=4"), b"ab=4");
    assert_eq!(qp::decode(b"a=\x01b"), b"a=");
    assert_eq!(qp::decode(b"a\x01b"), b"a");
    assert_eq!(qp::decode(b"a=\r\nb\x01c"), b"ab");
    assert_eq!(qp::decode(b"a\x01b\nc"), b"a");
}

/// `go1.26.1 src/mime/quotedprintable/reader.go:95-101`: a soft line break is `=` and spaces or tabs before `\n`
/// or `\r\n`; any other byte after the `=` is an error, after which the value keeps what came before.
#[test]
fn a_soft_line_break_ends_in_a_line_feed() {
    assert_eq!(qp::decode(b"a=\nb"), b"ab");
    assert_eq!(qp::decode(b"a= \t\r\nb"), b"ab");
    assert_eq!(qp::decode(b"a=\r \nb"), b"a");
    assert_eq!(qp::decode(b"a=\r\r\nb"), b"a");
    assert_eq!(qp::decode(b"ab="), b"ab");
}

/// `go1.26.1 src/mime/quotedprintable/reader.go:30-55`, `:114-121`: hex digits in either case; an `=` before any other byte
/// is itself.
#[test]
fn an_escape_takes_hex_digits_in_either_case() {
    assert_eq!(qp::decode(b"=4a=4A=4g"), b"JJ=4g");
}

/// `go1.26.1 src/mime/quotedprintable/reader.go:125-132`: a tab, a line end and a byte from 0x80 are kept as they
/// are; any other control byte is an error.
#[test]
fn a_tab_a_line_end_or_a_high_byte_is_kept() {
    assert_eq!(qp::decode(b"a\tb\rc\xffd"), b"a\tb\rc\xffd");
}

/// `multipart.go:30`: `Content-Type` parameters are read as `mime.ParseMediaType` reads them.
#[test]
fn the_boundary_may_be_quoted() {
    let parsed = read(
        b"--B B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n--B B--\r\n",
        b"multipart/form-data; boundary=\"B B\"",
        NOT_CUT,
    );
    assert_eq!(fields(&parsed), [("a".to_owned(), "1".to_owned())]);
}

/// A boundary in a part's content that is not followed by a line end is content.
#[test]
fn a_boundary_prefix_in_the_content_is_content() {
    let parsed =
        parse(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--BB\r\n--B--\r\n");
    assert_eq!(fields(&parsed), [("a".to_owned(), "x\r\n--BB".to_owned())]);
}

/// `multipart.go:99-105`: the long line check (`multipart_line_check.go:33-55`) is read after each `NextRawPart`, on
/// what the reader took in. The header block ends on the 4096th byte, so the window then takes in the next 4096, and
/// the content is a `--B` line whose 4096th byte is the one after them. On a body cut by the limit the content runs
/// to the end and the loop ends (`:323-335`) before the check is read again.
#[test]
fn a_long_line_is_not_flagged_before_the_reader_takes_in_its_last_byte() {
    let mut body = b"--B\nContent-Disposition: form-data; name=\"a\"\nX-A: ".to_vec();
    body.resize(4095, b'x');
    body.extend_from_slice(b"\n\n--B");
    body.resize(8300, b'z');
    let parsed = read(
        &body,
        FORM,
        Cut {
            flagged: true,
            by_integration: false,
        },
    );
    assert_eq!(lines::header_line_too_long(&body, b"--B"), Some(8192));
    assert_eq!(fields(&parsed).len(), 1);
    assert_eq!(parsed.error, None);
    assert!(!parsed.strict_error);
}

/// `multipart.go:687-689`, `:866-869`: `=?` and a later `?=`, backslashes aside, is an encoded word; the `?` of the
/// first is not the one of the second.
#[test]
fn an_encoded_word_makes_a_disposition_malformed() {
    for (name, encoded) in [
        (&br"=?a?="[..], true),
        (br"=\?a?\=", true),
        (br"=?=?=", true),
        (br"=?=", false),
        (br"a?=b=?c", false),
        (br"=?ab", false),
        (br"ab?=", false),
    ] {
        let mut disposition = b"form-data; name=\"".to_vec();
        disposition.extend_from_slice(name);
        disposition.push(b'"');
        assert_eq!(origin(&disposition).malformed, encoded, "{}", text(name));
    }
}

/// `multipart.go:692-695`, `:1064-1078`: next to a file name, a parameter written other than as `; name=value` makes
/// a disposition malformed.
#[test]
fn loose_parameter_spacing_beside_a_file_name_makes_a_disposition_malformed() {
    for (disposition, loose) in [
        (&b"form-data; name=\"f\"; filename=\"a\""[..], false),
        (b"form-data;  name=\"f\"", false),
        (b"form-data; name=\"f\";  filename=\"a\"", true),
        (b"form-data; name=\"f\"; filename =\"a\"", true),
        (b"form-data; name=\"f\"; filename= \"a\"", true),
        (b"form-data; name=\"f\";filename=\"a\"", true),
    ] {
        assert_eq!(
            origin(disposition).malformed,
            loose,
            "{}",
            text(disposition)
        );
    }
}

/// `multipart.go:698-700`, `:1082-1095`: white space right after the `=` of `name` makes a disposition malformed.
#[test]
fn a_space_after_name_equals_makes_a_disposition_malformed() {
    assert!(origin(b"form-data; name= \"a\"").malformed);
    assert!(!origin(b"form-data; name=\"a\"").malformed);
}

/// `multipart.go:830-839`, `:846-862`: a `%` that is no escape, or a decoded byte the charset does not allow, makes
/// a disposition malformed.
#[test]
fn a_filename_star_outside_its_charset_makes_a_disposition_malformed() {
    for (value, outside) in [
        (&b"utf-8''%e9"[..], false),
        (b"utf-8''%zz", true),
        (b"us-ascii''a", false),
        (b"us-ascii''%e9", true),
        (b"US-ASCII''%7f%80", true),
        (b"iso-8859-1''%e9", false),
        (b"iso-8859-1''%85", true),
    ] {
        let mut disposition = b"form-data; name=\"f\"; filename=\"b\"; filename*=".to_vec();
        disposition.extend_from_slice(value);
        assert_eq!(origin(&disposition).malformed, outside, "{}", text(value));
    }
}

/// `multipart.go:812-823`: an empty `filename*` beside a plain `filename` is malformed; Go reads the part as a field
/// only when it decodes the charset (`:1255-1261`).
#[test]
fn an_empty_filename_star_is_a_field_too_in_a_charset_go_decodes() {
    for (charset, also_field) in [
        (&b"utf-8"[..], true),
        (b"US-ASCII", true),
        (b"iso-8859-1", false),
    ] {
        let mut disposition = b"form-data; name=\"f\"; filename=\"a.txt\"; filename*=".to_vec();
        disposition.extend_from_slice(charset);
        disposition.extend_from_slice(b"''");
        let origin = origin(&disposition);
        assert_eq!(origin.also_field, also_field, "{}", text(charset));
        assert!(origin.malformed);
    }
}

/// `multipart.go:780-784`: a `filename*` that is not `charset'language'value` is malformed, and the part is a file
/// only with a plain `filename`.
#[test]
fn a_filename_star_without_its_quotes_leaves_the_plain_file_name() {
    assert_eq!(
        origin(b"form-data; name=\"f\"; filename=\"a.txt\"; filename*=a.txt"),
        disposition::Origin {
            filename: b"a.txt".to_vec(),
            malformed: true,
            ..disposition::Origin::default()
        }
    );
    assert_eq!(
        origin(b"form-data; name=\"f\"; filename*=a.txt"),
        disposition::Origin {
            malformed: true,
            not_file: true,
            ..disposition::Origin::default()
        }
    );
}

/// `multipart.go:738-753`: beside a continuation the raw `filename` is the file name and the stdlib's reading of the
/// continuation the other one; when that reading is empty Go reads a field.
#[test]
fn a_filename_continuation_is_the_other_reading_of_the_file_name() {
    assert_eq!(
        origin(b"form-data; name=\"f\"; filename=\"a.txt\"; filename*0=\"b.txt\""),
        disposition::Origin {
            filename: b"a.txt".to_vec(),
            alt_filename: b"b.txt".to_vec(),
            malformed: true,
            ..disposition::Origin::default()
        }
    );
    assert_eq!(
        origin(b"form-data; name=\"f\"; filename=\"a.txt\"; filename*0*=iso-8859-1''b.txt"),
        disposition::Origin {
            filename: b"a.txt".to_vec(),
            malformed: true,
            also_field: true,
            ..disposition::Origin::default()
        }
    );
}

/// `multipart.go:505-548`: to `lineEndings` a delimiter line has at most two dashes after the boundary and no dash
/// after a blank, and one ending in `\n` alone beside `\r\n` lines is a strict error (`:338-349`). After a bare `\n`
/// the reader (`mime/multipart`) reads such a line as content, here up to the end of a body cut by the limit.
#[test]
fn only_a_delimiter_line_ending_in_a_bare_line_feed_is_flagged() {
    let cut = Cut {
        flagged: true,
        by_integration: false,
    };
    for (line, strict) in [
        (&b"--B--"[..], true),
        (b"--B---", false),
        (b"--Bxx", false),
        (b"--B --", false),
    ] {
        let mut body = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n".to_vec();
        body.extend_from_slice(line);
        body.push(b'\n');
        let parsed = read(&body, FORM, cut);
        assert_eq!(parsed.error, None, "{}", text(line));
        assert_eq!(parsed.strict_error, strict, "{}", text(line));
    }
}

/// `multipart_delimiter_scanner.go:37-107`, `multipart_header_folding.go:27-61`: the delimiter and folding scanners
/// keep 4096 bytes of a line and pass over a longer one. A delimiter line of 4096 bytes after a bare `\n` is flagged;
/// one of 4097 is passed over, and opens no header block for the folded line after it. After a bare `\n` the reader
/// (`mime/multipart`) reads both as content, here up to the end of a body cut by the limit.
#[test]
fn the_scanners_pass_over_a_line_longer_than_4096_bytes() {
    let cut = Cut {
        flagged: true,
        by_integration: false,
    };
    for (length, strict) in [(4096, true), (4097, false)] {
        // `length` bytes, `\r` included.
        let mut line = b"--B".to_vec();
        line.resize(length - 1, b' ');
        line.push(b'\r');
        let mut body = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n".to_vec();
        body.extend_from_slice(&line);
        body.push(b'\n');
        if !strict {
            body.extend_from_slice(b" folded\r\n");
        }
        let parsed = read(&body, FORM, cut);
        assert_eq!(parsed.error, None, "{length}");
        assert_eq!(parsed.strict_error, strict, "{length}");
    }
}

/// `multipart_delimiter_scanner.go:83-87`: inside a part, a line that is the delimiter or the closing delimiter once
/// white space is stripped is flagged, though `mime/multipart` reads it as content. The body is cut by the limit, so
/// that the count of `--boundary` (`multipart.go:106-116`) does not flag it too.
#[test]
fn a_delimiter_line_behind_white_space_is_flagged() {
    let cut = Cut {
        flagged: true,
        by_integration: false,
    };
    for (line, strict) in [
        (" --B", true),
        (" --B--", true),
        ("\t--B--\x0b", true),
        (" --Bx", false),
    ] {
        let body =
            format!("--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n{line}\r\nzz");
        let parsed = read(body.as_bytes(), FORM, cut);
        assert_eq!(error(&parsed), "", "{line:?}");
        assert_eq!(parsed.strict_error, strict, "{line:?}");
    }
}

/// `multipart.go:1099-1116`: `forEachParam` splits at each `;` outside quotes, and a backslash skips the next byte
/// only inside them.
#[test]
fn a_parameter_list_splits_at_each_semicolon_outside_quotes() {
    let segments = |text: &[u8]| {
        params::Segments::new(text)
            .map(self::text)
            .collect::<Vec<_>>()
    };
    assert_eq!(segments(br#"a="x\";y";b"#), [r#"a="x\";y""#, "b"]);
    assert_eq!(segments(br"a=x\;b"), [r"a=x\", "b"]);
    assert_eq!(segments(b"a;"), ["a", ""]);
}

/// `multipart.go:875-890`: `unquoteIfQuoted` unescapes `\"` and `\\` inside double quotes and keeps any other
/// backslash.
#[test]
fn unquoting_unescapes_only_a_quote_or_a_backslash() {
    let unquoted = |value: &[u8]| {
        let (value, quoted) = params::unquote_if_quoted(value);
        (text(&value), quoted)
    };
    assert_eq!(unquoted(br#""a\"b\\c\d""#), (r#"a"b\c\d"#.to_owned(), true));
    assert_eq!(unquoted(br#""a\""#), (r"a\".to_owned(), true));
    assert_eq!(unquoted(br#"a\"b"#), (r#"a\"b"#.to_owned(), false));
    assert_eq!(unquoted(b"\""), ("\"".to_owned(), false));
}

/// `multipart.go:38-39`, `:992-1006`: a quoted parameter of the `Content-Type` closed right after an escaped
/// backslash sets `MULTIPART_INVALID_QUOTING`; an escaped quote inside one does not.
#[test]
fn a_backslash_before_a_closing_quote_is_invalid_quoting() {
    let body = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n--B--\r\n";
    for (content_type, invalid) in [
        (&br#"multipart/form-data; boundary=B; x="a\\""#[..], true),
        (br#"multipart/form-data; boundary=B; x="a\"b""#, false),
    ] {
        let parsed = read(body, content_type, NOT_CUT);
        assert_eq!(error(&parsed), "", "{}", text(content_type));
        assert_eq!(parsed.invalid_quoting, invalid, "{}", text(content_type));
        assert_eq!(parsed.strict_error, invalid, "{}", text(content_type));
    }
}

/// `multipart.go:338-349`, `:505-548`: `lineEndings` reads a line of any length, and a closing delimiter line of more
/// than 4096 bytes that ends in `\n` alone beside `\r\n` lines is a strict error, though the delimiter scanner passes
/// over it (`multipart_delimiter_scanner.go:79-81`). After a bare `\n` the reader (`mime/multipart`) reads it as
/// content, here up to the end of a body cut by the limit.
#[test]
fn a_long_closing_delimiter_line_ending_in_a_bare_line_feed_is_flagged() {
    let cut = Cut {
        flagged: true,
        by_integration: false,
    };
    for (start, strict) in [("--B--", true), ("--B---", false)] {
        let mut line = start.as_bytes().to_vec();
        line.resize(4097, b' ');
        let mut body = b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\n".to_vec();
        body.extend_from_slice(&line);
        body.push(b'\n');
        let parsed = read(&body, FORM, cut);
        assert_eq!(parsed.error, None, "{start}");
        assert_eq!(parsed.strict_error, strict, "{start}");
    }
}

/// `boundaryCounter` counts the delimiters that do not overlap, with `bytes.Index` (D143 searches with an automaton, which
/// must not miss one the dashes nearly made, nor count one twice).
#[test]
fn the_delimiters_of_a_long_boundary_are_counted_exactly() {
    let delimiter = "-".repeat(40).into_bytes();
    let near_miss = |filler: u8| {
        let mut miss = delimiter[..39].to_vec();
        miss.push(filler);
        miss
    };
    let mut body = Vec::new();
    for filler in *b"xy" {
        body.extend_from_slice(&near_miss(filler));
    }
    body.extend_from_slice(&delimiter);
    body.extend_from_slice(&near_miss(b'z'));
    body.extend_from_slice(&delimiter);
    body.extend_from_slice(&near_miss(b'x'));
    assert_eq!(lines::count(&body, &delimiter), 2);
    // Two delimiters run together are two, and a third that would overlap the second is none.
    assert_eq!(
        lines::count(
            &[delimiter.clone(), delimiter[..20].to_vec()].concat(),
            &delimiter
        ),
        1
    );
    assert_eq!(lines::count(b"aaaaa", b"aa"), 2);
    assert_eq!(lines::count(b"", b"aa"), 0);
}

/// `Part.Header` keeps the keys of a part in a map, so that a key sent again is found at once. A part of 9998 distinct
/// keys, the most one may hold, takes no more than the same lines in 100 parts of 99 (D143): a scan of the earlier
/// keys at each line makes the first 60 times slower (1.06 s against 17 ms in a debug build). The least of three reads
/// on each side keeps a busy runner from deciding it.
#[test]
fn a_part_of_many_header_keys_is_read_in_linear_time() {
    let body = |parts: usize, keys: usize| {
        let mut body = Vec::new();
        for _ in 0..parts {
            body.extend_from_slice(b"--B\r\nContent-Disposition: form-data; name=\"a\"\r\n");
            for key in 0..keys {
                body.extend_from_slice(format!("X{key:04}: v\r\n").as_bytes());
            }
            body.extend_from_slice(b"\r\nv\r\n");
        }
        body.extend_from_slice(b"--B--\r\n");
        body
    };
    let fastest = |body: &[u8]| {
        (0..3)
            .map(|_| {
                let start = std::time::Instant::now();
                assert_eq!(read(body, FORM, NOT_CUT).error, None);
                start.elapsed()
            })
            .min()
            .unwrap_or_default()
    };
    let long_part = fastest(&body(1, 9_998));
    let short_parts = fastest(&body(100, 99));
    assert!(
        long_part < short_parts * 4,
        "one part of 9998 keys took {long_part:?}, 100 parts of 99 keys {short_parts:?}"
    );
}

/// A scan that gives neither bytes nor an error would make `partReader.Read` ask the window for more for ever, and one
/// that gives a byte the window no longer holds would count it for ever. `scanUntilBoundary` gives neither, and the
/// loop ends the part where a scan did, as a hang of the agent is no answer (D10): the mutants of `scan_until_boundary`
/// that return `(0, None)` or `(1, None)` ended in a timeout without it.
#[test]
fn a_scan_that_takes_no_step_ends_the_part() {
    use super::reader::{RawEnd, read_part_body};
    use super::window::Window;

    let nothing = |_: &[u8], _: usize, _: Option<RawEnd>| (0, None);
    let body = read_part_body(&mut Window::new(b"abc"), nothing);
    assert_eq!((body.bytes, body.end), (&b""[..], RawEnd::UnexpectedEof));

    let one_more = |_: &[u8], _: usize, _: Option<RawEnd>| (1, None);
    let body = read_part_body(&mut Window::new(b"abc"), one_more);
    assert_eq!((body.bytes, body.end), (&b""[..], RawEnd::UnexpectedEof));
    let body = read_part_body(&mut Window::new(b""), one_more);
    assert_eq!((body.bytes, body.end), (&b""[..], RawEnd::UnexpectedEof));

    // A window full of what the scan will not take: the read fails with `ErrBufferFull`, as Go's does.
    let full = vec![b'a'; 5000];
    let body = read_part_body(&mut Window::new(&full), nothing);
    assert_eq!((body.bytes, body.end), (&b""[..], RawEnd::BufferFull));
}

/// A body of `parts` parts of `lines` header lines each, of distinct names `K0`, `K1`, ... and no `Content-Disposition`.
fn parts_with_lines(parts: usize, lines: usize) -> Vec<u8> {
    let mut body = Vec::new();
    for _ in 0..parts {
        body.extend_from_slice(b"--B\r\n");
        for line in 0..lines {
            body.extend_from_slice(format!("K{line}: v\r\n").as_bytes());
        }
        body.extend_from_slice(b"\r\nx\r\n");
    }
    body.extend_from_slice(b"--B--\r\n");
    body
}

fn read_by(body: &[u8], deadline: &mut Deadline) -> Parsed {
    super::read(body, FORM, NOT_CUT, NO_LIMIT, deadline)
}

/// D85, D143: a deadline found passed ends the read between two parts, with what the parts before it gave and no
/// error.
#[test]
fn a_passed_deadline_ends_the_read_after_the_part_in_hand() {
    let parsed = read_by(&parts_with_lines(3, 0), &mut Deadline::Passed);
    assert_eq!((parsed.part_headers.len(), parsed.fields.len()), (1, 1));
    assert_eq!(parsed.error, None);
    assert!(!parsed.strict_error);
}

/// Without a deadline, or with one ahead, the read goes to the end.
#[test]
fn no_deadline_ends_nothing() {
    let body = parts_with_lines(3, 0);
    assert_eq!(read_by(&body, &mut Deadline::None).part_headers.len(), 3);
    let ahead = Instant::now() + std::time::Duration::from_secs(3600);
    let mut deadline = Deadline::new(Some(ahead));
    assert_eq!(read_by(&body, &mut deadline).part_headers.len(), 3);
    assert!(!deadline.passed());
}

/// A part is a step, and the clock is read every [`STEPS`] of them.
#[test]
fn the_clock_is_read_after_a_thousand_parts() {
    let mut deadline = Deadline::new(Some(Instant::now()));
    let parsed = read_by(&parts_with_lines(STEPS * 2, 0), &mut deadline);
    assert_eq!(parsed.part_headers.len(), STEPS);
    assert!(deadline.passed());
}

/// Each header line of a part is a step too: the part of ten thousand lines is as much work as ten thousand parts.
#[test]
fn the_header_lines_of_a_part_are_steps() {
    let read = |lines: usize| {
        let mut deadline = Deadline::new(Some(Instant::now()));
        read_by(&parts_with_lines(3, lines), &mut deadline)
            .part_headers
            .len()
    };
    // The part and its lines are `STEPS` steps: the clock is read after it.
    assert_eq!(read(STEPS - 1), 1);
    // One step short, and the second part, with its own, makes up the batch.
    assert_eq!(read(STEPS - 2), 2);
}

/// What a body is read under: `arguments` fields, `files` file parts (`None` for no `SecUploadFileLimit`).
fn under(arguments: usize, files: Option<usize>, body: &[u8]) -> Parsed {
    let limits = Limits {
        arguments: NonZeroUsize::new(arguments).expect("a limit"),
        files: files.and_then(NonZeroUsize::new),
    };
    super::read(body, FORM, NOT_CUT, limits, &mut Deadline::None)
}

/// D225: a body has as many parts as `SecArgumentsLimit` fields and `SecUploadFileLimit` files, and the part past
/// them is the end of the read: `go1.26.1:mime/multipart/formdata.go:117-120` answers `ErrMessageTooLarge`.
#[test]
fn the_parts_of_a_body_are_at_most_the_fields_and_the_files_the_limits_allow() {
    // 3 fields and 2 files: 5 parts.
    let at = under(3, Some(2), &parts_with_lines(5, 0));
    assert_eq!(error(&at), "");
    assert_eq!(at.part_headers.len(), 5);
    let past = under(3, Some(2), &parts_with_lines(6, 0));
    assert_eq!(error(&past), "multipart: message too large");
    assert!(past.strict_error);
    // The part past the limit is not recorded.
    assert_eq!(past.part_headers.len(), 5);
}

/// With no `SecUploadFileLimit` the files are as many as the fields.
#[test]
fn with_no_file_limit_the_files_may_be_as_many_as_the_fields() {
    assert_eq!(error(&under(3, None, &parts_with_lines(6, 0))), "");
    let past = under(3, None, &parts_with_lines(7, 0));
    assert_eq!(error(&past), "multipart: message too large");
    assert_eq!(past.part_headers.len(), 6);
}

/// D225: the header lines of a body, all its parts together, are at most sixteen times the parts its limits allow, and
/// not only 10000 in each part (`go1.26.1:mime/multipart/formdata.go:60`, `:158-160` caps the file headers of a form
/// the same way).
#[test]
fn the_header_lines_of_a_body_are_at_most_sixteen_for_each_part_it_may_have() {
    // 1 field and 1 file: 2 parts, 32 lines.
    let at = under(1, Some(1), &parts_with_lines(2, 16));
    assert_eq!(error(&at), "");
    assert_eq!(at.part_headers.len(), 2);
    // The lines of the first part, and one more than the rest in the second.
    let mut body = parts_with_lines(1, 16);
    body.truncate(body.len() - b"--B--\r\n".len());
    body.extend_from_slice(&parts_with_lines(1, 17));
    let past = under(1, Some(1), &body);
    assert_eq!(error(&past), "multipart: message too large");
    assert!(past.strict_error);
    // The part whose lines go past is not recorded.
    assert_eq!(past.part_headers.len(), 1);
}

/// The lines of one part count against the body's cap, which a part's own cap of 10000 does not reach: with 10 fields
/// and 1 file, 176 lines.
#[test]
fn a_part_of_many_lines_is_refused_by_the_body_s_cap() {
    let parsed = under(10, Some(1), &parts_with_lines(1, 177));
    assert_eq!(error(&parsed), "multipart: message too large");
    assert_eq!(parsed.part_headers.len(), 0);
    assert_eq!(error(&under(10, Some(1), &parts_with_lines(1, 176))), "");
}

/// The three shapes of finding 6 (D143): lines, empty parts and file parts, a body of a few MB each, hold at most
/// what the caps allow.
#[test]
fn the_shapes_of_finding_6_are_bounded() {
    let lines = "a:\r\n".repeat(10_000);
    let header_lines = format!("--B\r\n{lines}\r\nx\r\n").repeat(200) + "--B--\r\n";
    let empty = "--B\r\n\r\n\r\n".repeat(100_000) + "--B--\r\n";
    let files = "--B\r\nContent-Disposition: form-data; name=a; filename=b\r\n\r\n\r\n"
        .repeat(100_000)
        + "--B--\r\n";
    for body in [header_lines, empty, files] {
        let parsed = under(1000, Some(100), body.as_bytes());
        assert_eq!(error(&parsed), "multipart: message too large");
        assert!(parsed.part_headers.len() <= 1100);
        let stored: usize = parsed
            .part_headers
            .iter()
            .map(|(_, lines)| lines.len())
            .sum();
        assert!(stored <= 17_600);
        assert!(parsed.files.len() <= 100);
        assert!(parsed.fields.len() <= 1000);
    }
}

/// A file part named `name`, of one header line and the content `x`.
fn file(name: &str) -> String {
    format!(
        "--B\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{name}.txt\"\r\n\r\nx\r\n"
    )
}

/// A file part named `past` that fills every collection a file part can: two readings of its file name, a charset,
/// a second header line, and a content Go reads as a field too (`multipart/disposition.rs`, `also_field`).
const EVERY_COLLECTION: &str = "--B\r\nContent-Disposition: form-data; name=\"past\"; filename=\"\\ab\"; filename*=utf-8''\r\nContent-Type: text/plain\r\n\r\nxyz\r\n";

/// A field part named `q`.
const FIELD_Q: &str = "--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n1\r\n";

fn header_names(parsed: &Parsed) -> Vec<String> {
    parsed
        .part_headers
        .iter()
        .map(|(name, _)| text(name.bytes()))
        .collect()
}

fn files_names(parsed: &Parsed) -> Vec<String> {
    parsed
        .files_names
        .iter()
        .map(|name| text(name.bytes()))
        .collect()
}

fn charsets(parsed: &Parsed) -> Vec<(String, String)> {
    parsed
        .filename_charsets
        .iter()
        .map(|(name, charset)| (text(name.bytes()), text(charset)))
        .collect()
}

fn pair(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

/// D225: a file part past `SecUploadFileLimit` sets `MULTIPART_FILE_LIMIT_EXCEEDED` and `MULTIPART_STRICT_ERROR`
/// and is not stored: no file name, no form name, no header line, no charset, no field. The read goes on, and the
/// field after it is stored. Its size counts in `FILES_COMBINED_SIZE`, as in Coraza (D231). Coraza stores all of it (`coraza v3.9.0:internal/bodyprocessors/multipart.go:
/// 153`, `:203`, `:227-233`, `:288-315`), as the same body read with no limit shows.
#[test]
fn a_file_part_past_the_upload_file_limit_is_not_stored() {
    let body = format!(
        "{}{}{EVERY_COLLECTION}{FIELD_Q}--B--\r\n",
        file("a"),
        file("b")
    );
    let all = under(10, None, body.as_bytes());
    assert_eq!(
        files(&all),
        [
            pair("a", "a.txt"),
            pair("b", "b.txt"),
            pair("past", "\\ab"),
            pair("past", "ab")
        ]
    );
    assert_eq!(files_names(&all), ["a", "b", "past"]);
    assert_eq!(header_names(&all), ["a", "b", "past", "q"]);
    assert_eq!(charsets(&all), [pair("past", "utf-8")]);
    assert_eq!(fields(&all), [pair("past", "xyz"), pair("q", "1")]);
    assert_eq!(all.combined_size, Some(6));
    assert!(!all.file_limit_exceeded);

    let parsed = under(10, Some(2), body.as_bytes());
    assert_eq!(error(&parsed), "");
    assert!(parsed.file_limit_exceeded);
    assert!(parsed.strict_error);
    assert_eq!(files(&parsed), [pair("a", "a.txt"), pair("b", "b.txt")]);
    assert_eq!(files_names(&parsed), ["a", "b"]);
    assert_eq!(header_names(&parsed), ["a", "b", "q"]);
    assert_eq!(charsets(&parsed), []);
    assert_eq!(fields(&parsed), [pair("q", "1")]);
    // The two files, the file past the limit and the field, as with no limit.
    assert_eq!(parsed.combined_size, Some(6));
}

/// The file that reaches `SecUploadFileLimit` is within it: stored, and no flag.
#[test]
fn the_last_file_the_limit_allows_is_stored() {
    let body = format!("{}{}{FIELD_Q}--B--\r\n", file("a"), file("b"));
    let parsed = under(10, Some(2), body.as_bytes());
    assert_eq!(files(&parsed), [pair("a", "a.txt"), pair("b", "b.txt")]);
    assert_eq!(files_names(&parsed), ["a", "b"]);
    assert_eq!(header_names(&parsed), ["a", "b", "q"]);
    assert_eq!(parsed.combined_size, Some(3));
    assert!(!parsed.file_limit_exceeded);
    assert!(!parsed.strict_error);
}

/// A file part named `b`, the second of a body under a limit of one file, of `lines` header lines.
fn second_file(lines: usize) -> String {
    let more = (1..lines).fold(String::new(), |all, at| format!("{all}K{at}: v\r\n"));
    format!(
        "{}--B\r\nContent-Disposition: form-data; name=\"b\"; filename=\"b.txt\"\r\n{more}\r\nx\r\n",
        file("a")
    )
}

/// D225: a file part past the limit is a part of the body all the same, and its header lines are lines of the body:
/// both count against the caps, though nothing of them is stored.
#[test]
fn a_file_part_past_the_limit_counts_against_the_caps() {
    // 1 field and 1 file: 2 parts, 32 lines.
    let three = format!("{}{FIELD_Q}--B--\r\n", second_file(1));
    let parsed = under(1, Some(1), three.as_bytes());
    assert_eq!(error(&parsed), "multipart: message too large");
    assert!(parsed.file_limit_exceeded);
    assert_eq!(fields(&parsed), []);

    let with_lines = |lines: usize| {
        under(
            1,
            Some(1),
            format!("{}--B--\r\n", second_file(lines)).as_bytes(),
        )
    };
    // The line of the first file, and the 31 of the file past the limit.
    let at = with_lines(31);
    assert_eq!(error(&at), "");
    assert!(at.file_limit_exceeded);
    assert_eq!(header_names(&at), ["a"]);
    assert_eq!(error(&with_lines(32)), "multipart: message too large");
}

/// D225: what a file part past the limit is checked for, it is still checked for: only what it stores is left out. So
/// every flag and error of a body is the one Coraza gives it (`coraza v3.9.0:internal/bodyprocessors/multipart.go:
/// 137-175`).
#[test]
fn a_file_part_past_the_limit_is_checked_as_any_other() {
    let read = |disposition: &str, more: &str| {
        let body = format!(
            "{}--B\r\nContent-Disposition: form-data; name=\"b\"; {disposition}\r\n{more}\r\nx\r\n--B--\r\n",
            file("a")
        );
        under(10, Some(1), body.as_bytes())
    };
    // Past the limit, and nothing of it stored.
    let past = |disposition: &str, more: &str| {
        let parsed = read(disposition, more);
        assert!(parsed.file_limit_exceeded);
        assert_eq!(error(&parsed), "");
        assert_eq!(header_names(&parsed), ["a"]);
        assert_eq!(files(&parsed), [pair("a", "a.txt")]);
        parsed
    };
    let plain = past("filename=\"b.txt\"", "");
    assert!(!plain.duplicate_part_header);
    assert!(!plain.invalid_quoting);
    // A header sent twice. A parameter sent twice is a disposition that does not parse, so no file.
    assert!(past("filename=\"b.txt\"", "X: 1\r\nX: 2\r\n").duplicate_part_header);
    // A quoted `filename*`.
    assert!(past("filename=\"b.txt\"; filename*=\"utf-8''c.txt\"", "").invalid_quoting);
    // A header name with a space is the error it was, and ends the read before the file limit is looked at.
    let spaced = read("filename=\"b.txt\"", "X Y: z\r\n");
    assert_eq!(
        error(&spaced),
        "multipart: invalid part header name (contains a space)"
    );
    assert!(!spaced.file_limit_exceeded);
    assert_eq!(header_names(&spaced), ["a"]);
}

/// D225: the content of a file part past the limit that Go reads as a field counts against `SecArgumentsLimit`, as
/// in Coraza (`multipart.go:290-294`), and is not stored: the field after it is dropped where Coraza drops it, and
/// `ARGUMENTS_LIMIT_REACHED` is Coraza's. Under the parts cap this shows only behind a file within the limit that is
/// a field too.
#[test]
fn the_field_of_a_file_part_past_the_limit_counts_against_the_arguments_limit() {
    let first = EVERY_COLLECTION.replace("past", "first");
    let body = format!("{first}{EVERY_COLLECTION}{FIELD_Q}--B--\r\n");
    // Three arguments: `first`, the field of the part past the limit, and `q`.
    let room = under(3, Some(1), body.as_bytes());
    assert!(room.file_limit_exceeded);
    assert_eq!(fields(&room), [pair("first", "xyz"), pair("q", "1")]);
    assert!(!room.arguments_limit_reached);
    // Two: `q` is past them.
    let none = under(2, Some(1), body.as_bytes());
    assert_eq!(error(&none), "");
    assert_eq!(fields(&none), [pair("first", "xyz")]);
    assert!(none.arguments_limit_reached);
    // One: the field of the part past the file limit is itself past `SecArgumentsLimit`.
    let both = format!("{first}{EVERY_COLLECTION}--B--\r\n");
    let full = under(1, Some(1), both.as_bytes());
    assert_eq!(error(&full), "");
    assert!(full.file_limit_exceeded);
    assert!(full.arguments_limit_reached);
    assert_eq!(fields(&full), [pair("first", "xyz")]);
    assert!(!under(2, Some(1), both.as_bytes()).arguments_limit_reached);
}

/// The header lines of a file part past the limit are steps of the deadline, as those of a stored part are (D85,
/// D222): they are read, though none is stored.
#[test]
fn the_header_lines_of_a_file_part_past_the_limit_are_steps() {
    let read = |lines: usize| {
        let body = format!("{}{FIELD_Q}--B--\r\n", second_file(lines));
        let limits = Limits {
            arguments: NonZeroUsize::new(100).expect("a limit"),
            files: NonZeroUsize::new(1),
        };
        let mut deadline = Deadline::new(Some(Instant::now()));
        header_names(&super::read(
            body.as_bytes(),
            FORM,
            NOT_CUT,
            limits,
            &mut deadline,
        ))
    };
    // The first file and its line are 2 steps; the file past the limit and its lines make up `STEPS`, and the clock is
    // read after it.
    assert_eq!(read(STEPS - 3), ["a"]);
    // One step short: the field is read.
    assert_eq!(read(STEPS - 4), ["a", "q"]);
}
