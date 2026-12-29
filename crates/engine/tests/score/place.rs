// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! D42's placement matrix: where a value rides in a request.
//!
//! Every placement writes the value as a client would: the escaping a place needs and no more. A value the place
//! cannot carry, a header with a line break, gives no request.

/// A request as a client sends it, the parts the engine and the oracle both take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) method: Vec<u8>,
    pub(crate) uri: Vec<u8>,
    pub(crate) headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub(crate) body: Vec<u8>,
}

/// The name of the argument, the cookie and the header that carry a value.
const NAME: &str = "q";
const HEADER: &str = "X-Probe";

/// The headers of a browser-like request that no rule scores at paranoia level 4.
fn base_headers() -> Vec<(Vec<u8>, Vec<u8>)> {
    [
        ("Host", "localhost"),
        (
            "User-Agent",
            "Mozilla/5.0 (X11; Linux x86_64) foulwaf-score",
        ),
        ("Accept", "text/html,*/*;q=0.8"),
        ("Accept-Language", "en"),
        ("Connection", "close"),
    ]
    .iter()
    .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
    .collect()
}

/// Where the value goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Placement {
    /// A query argument, every byte but the unreserved ones percent-encoded.
    Query,
    /// A query argument written as a client that encodes only what breaks the URL, so `%`, `+` and `;` reach the
    /// parser as typed.
    QueryRaw,
    /// A field of an `application/x-www-form-urlencoded` body.
    Form,
    /// A string value of a JSON object.
    Json,
    /// A cookie value.
    Cookie,
    /// A header value.
    Header,
    /// A path segment.
    Path,
    /// The content of a field of a `multipart/form-data` body, as typed.
    Multipart,
    /// The file name of a file part of a `multipart/form-data` body, escaped as browsers do (`"` as `%22`, CR as
    /// `%0D`, LF as `%0A`).
    MultipartFile,
}

/// The boundary of the multipart placements.
const BOUNDARY: &str = "----foulwafscore";

impl Placement {
    pub(crate) const ALL: [Self; 9] = [
        Self::Query,
        Self::QueryRaw,
        Self::Form,
        Self::Json,
        Self::Cookie,
        Self::Header,
        Self::Path,
        Self::Multipart,
        Self::MultipartFile,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Query => "query",
            Self::QueryRaw => "query-raw",
            Self::Form => "form",
            Self::Json => "json",
            Self::Cookie => "cookie",
            Self::Header => "header",
            Self::Path => "path",
            Self::Multipart => "multipart",
            Self::MultipartFile => "multipart-file",
        }
    }

    /// The request that carries `value`, or `None` when the place cannot carry it.
    pub(crate) fn request(self, value: &[u8]) -> Option<Request> {
        let mut headers = base_headers();
        let (method, uri, body): (&'static [u8], Vec<u8>, Vec<u8>) = match self {
            Self::Query => (
                b"GET",
                [
                    b"/?".as_slice(),
                    NAME.as_bytes(),
                    b"=",
                    &percent(value, is_unreserved),
                ]
                .concat(),
                Vec::new(),
            ),
            Self::QueryRaw => (
                b"GET",
                [
                    b"/?".as_slice(),
                    NAME.as_bytes(),
                    b"=",
                    &percent(value, is_typed),
                ]
                .concat(),
                Vec::new(),
            ),
            Self::Form => {
                let body = [NAME.as_bytes(), b"=", &percent(value, is_unreserved)].concat();
                headers.push((
                    b"Content-Type".to_vec(),
                    b"application/x-www-form-urlencoded".to_vec(),
                ));
                (b"POST", b"/".to_vec(), body)
            }
            Self::Json => {
                let text = std::str::from_utf8(value).ok()?;
                let body = format!("{{\"{NAME}\":\"{}\"}}", json_escape(text)).into_bytes();
                headers.push((b"Content-Type".to_vec(), b"application/json".to_vec()));
                (b"POST", b"/".to_vec(), body)
            }
            Self::Cookie => {
                let value = percent(value, |byte| !matches!(byte, b';' | 0..=0x1F | 0x7F));
                headers.push((b"Cookie".to_vec(), [NAME.as_bytes(), b"=", &value].concat()));
                (b"GET", b"/".to_vec(), Vec::new())
            }
            Self::Header => {
                if value.iter().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
                    return None;
                }
                headers.push((HEADER.as_bytes().to_vec(), value.to_vec()));
                (b"GET", b"/".to_vec(), Vec::new())
            }
            Self::Path => (
                b"GET",
                [b"/".as_slice(), &percent(value, is_typed)].concat(),
                Vec::new(),
            ),
            Self::Multipart => {
                // A client picks a boundary that the content does not hold.
                if contains(value, BOUNDARY.as_bytes()) {
                    return None;
                }
                let body = multipart_body(format!("form-data; name=\"{NAME}\"").as_bytes(), value);
                headers.push(multipart_type());
                (b"POST", b"/".to_vec(), body)
            }
            Self::MultipartFile => {
                let name = percent(value, |byte| !matches!(byte, b'"' | b'\r' | b'\n'));
                let disposition = [
                    format!("form-data; name=\"{NAME}\"; filename=\"").as_bytes(),
                    &name,
                    b"\"",
                ]
                .concat();
                let body = multipart_body(&disposition, b"x");
                headers.push(multipart_type());
                (b"POST", b"/".to_vec(), body)
            }
        };
        if method == b"POST" {
            headers.push((
                b"Content-Length".to_vec(),
                body.len().to_string().into_bytes(),
            ));
        }
        Some(Request {
            method: method.to_vec(),
            uri,
            headers,
            body,
        })
    }
}

/// The `Content-Type` of the multipart placements.
fn multipart_type() -> (Vec<u8>, Vec<u8>) {
    (
        b"Content-Type".to_vec(),
        format!("multipart/form-data; boundary={BOUNDARY}").into_bytes(),
    )
}

/// A body of one part with this `Content-Disposition` and content.
fn multipart_body(disposition: &[u8], content: &[u8]) -> Vec<u8> {
    [
        format!("--{BOUNDARY}\r\nContent-Disposition: ").as_bytes(),
        disposition,
        b"\r\n\r\n",
        content,
        format!("\r\n--{BOUNDARY}--\r\n").as_bytes(),
    ]
    .concat()
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// RFC 3986's unreserved bytes.
const fn is_unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

/// The printable ASCII bytes a client leaves as typed in a URL: not a space, not what ends the value (`&`, `#`,
/// `?`, `"`, `<`, `>`) and no byte of 0x80 and up.
const fn is_typed(byte: u8) -> bool {
    byte.is_ascii_graphic()
        && !matches!(
            byte,
            b'&' | b'#' | b'?' | b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}'
        )
}

/// `value` with every byte `keep` refuses written as `%XX`.
fn percent(value: &[u8], keep: fn(u8) -> bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len());
    for &byte in value {
        if keep(byte) {
            out.push(byte);
        } else {
            out.extend_from_slice(format!("%{byte:02X}").as_bytes());
        }
    }
    out
}

/// `text` inside a JSON string: the quote, the backslash and the control characters escaped.
fn json_escape(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_query_value_is_percent_encoded() {
        let request = Placement::Query
            .request(b"a b'&")
            .expect("a query takes any value");
        assert_eq!(request.uri, b"/?q=a%20b%27%26");
    }

    #[test]
    fn a_raw_query_value_keeps_the_percent_sign() {
        let request = Placement::QueryRaw
            .request(b"%27 or 1=1")
            .expect("takes any value");
        assert_eq!(request.uri, b"/?q=%27%20or%201=1");
    }

    #[test]
    fn a_header_cannot_carry_a_line_break() {
        assert!(Placement::Header.request(b"a\r\nb").is_none());
    }

    #[test]
    fn json_needs_utf8() {
        assert!(Placement::Json.request(b"\xff").is_none());
        let request = Placement::Json.request(b"\"\\").expect("utf-8");
        assert_eq!(request.body, br#"{"q":"\"\\"}"#);
    }

    #[test]
    fn a_multipart_value_is_a_part_and_a_file_name_is_escaped() {
        let request = Placement::Multipart.request(b"a'b").expect("any value");
        assert_eq!(
            request.body,
            b"------foulwafscore\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\na'b\r\n------foulwafscore--\r\n"
        );
        assert!(
            Placement::Multipart
                .request(b"x------foulwafscore")
                .is_none()
        );
        let request = Placement::MultipartFile
            .request(b"a\"\r\n")
            .expect("any value");
        assert!(contains(&request.body, b"filename=\"a%22%0D%0A\""));
    }

    #[test]
    fn a_body_has_its_length() {
        let request = Placement::Form
            .request(b"x")
            .expect("a form takes any value");
        assert!(
            request
                .headers
                .contains(&(b"Content-Length".to_vec(), b"3".to_vec()))
        );
    }
}
