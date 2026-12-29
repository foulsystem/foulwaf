// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! From a stage's `input` to the request go-ftw would put on the wire.
//!
//! This is the runner's own build-up of an HTTP request, kept apart from the engine's request model on purpose:
//! it mirrors go-ftw (`go-ftw v2.8.0`) step by step, quirks included, so that the pass count measures the engine and
//! not a difference in what is sent. It is not a general HTTP parser: the only parsing is of `encoded_request`.
//!
//! Where go-ftw has an HTTP client between the YAML and the engine (Go's `net/http` on the other side, in the
//! HAProxy check), this build-up stops at the bytes go-ftw would write, split into the parts the engine API takes.

use crate::schema::Input;

/// The most bytes the templates of a `data` may expand to. The largest in the corpus is 64,200 bytes
/// (`920400.yaml`), go-ftw sets no limit (sprig's `repeat` allocates what it is asked), 1 MiB is far above the one and
/// far below memory.
pub const MAX_DATA: usize = 1 << 20;

/// What goes wrong turning an `input` into a request.
#[derive(Debug, thiserror::Error)]
pub enum BuildError {
    /// `data` and `encoded_request` are both set (`go-ftw v2.8.0:runner/run.go:348`).
    #[error("`data` and `encoded_request` must not be set simultaneously")]
    DataAndEncodedRequest,
    /// `encoded_request` is not standard base64.
    #[error("`encoded_request` is not base64")]
    NotBase64,
    /// A header name or value holds CR or LF, which go-ftw refuses (`go-ftw v2.8.0:ftwhttp/header.go:111`).
    #[error("header {0:?} contains a raw CR or LF; use `encoded_request`")]
    LineBreakInHeader(String),
    /// `data` holds a template other than `{{ "<text>" | repeat <n> }}`, the only one the corpus uses.
    #[error("unsupported template in `data`: {{{{{0}}}}}")]
    UnsupportedTemplate(String),
    /// A template in `data` expands to more than [`MAX_DATA`] bytes. go-ftw has no bound; the runner needs one so that
    /// a typo cannot ask for gigabytes.
    #[error("`data` expands to more than {MAX_DATA} bytes")]
    TemplateTooLarge,
    /// `encoded_request` does not hold a request line and headers.
    #[error("malformed `encoded_request`: {0}")]
    MalformedRaw(&'static str),
}

/// A request as sent: bytes, because a test may send what is not UTF-8.
#[derive(Debug, PartialEq, Eq)]
pub struct RawRequest {
    /// The method.
    pub method: Vec<u8>,
    /// The request target.
    pub uri: Vec<u8>,
    /// The protocol, e.g. `HTTP/1.1`. Empty when the request line has none.
    pub proto: Vec<u8>,
    /// The headers in the order sent: names and values.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The body.
    pub body: Vec<u8>,
}

/// Builds the request of an `input`.
///
/// With `encoded_request`, that is the request, parsed leniently (`go-ftw v2.8.0:runner/run.go:442`). Otherwise the
/// request is built from the keys with go-ftw's defaults and header completion (`go-ftw v2.8.0:test/defaults.go:30-60`,
/// `go-ftw v2.8.0:test/types.go:315-363`, `go-ftw v2.8.0:ftwhttp/request.go:91-165`).
///
/// # Errors
///
/// Returns a [`BuildError`] when go-ftw would not send the request either, or when the corpus uses a feature the
/// runner does not build.
pub fn build(input: &Input) -> Result<RawRequest, BuildError> {
    if let Some(encoded) = input.encoded_request.as_deref().filter(|e| !e.is_empty()) {
        if input.data.as_deref().is_some_and(|d| !d.is_empty()) {
            return Err(BuildError::DataAndEncodedRequest);
        }
        return parse_raw(&base64_decode(encoded)?);
    }

    // `stop_magic` is the inverse of `autocomplete_headers`, which wins when both are set.
    let autocomplete = input
        .autocomplete_headers
        .or(input.stop_magic.map(|stop| !stop))
        .unwrap_or(true);
    let method = input.method.as_deref().unwrap_or("GET");

    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for (name, value) in input.headers.iter().flatten() {
        if name.contains(['\r', '\n']) || value.contains(['\r', '\n']) {
            return Err(BuildError::LineBreakInHeader(name.clone()));
        }
        headers.push((name.clone().into_bytes(), value.clone().into_bytes()));
    }

    let mut body = match input.data.as_deref() {
        Some(data) => expand_template(data)?,
        None => Vec::new(),
    };

    if !body.is_empty() && autocomplete {
        if !has_header(&headers, "Content-Type") {
            headers.push((
                b"Content-Type".to_vec(),
                b"application/x-www-form-urlencoded".to_vec(),
            ));
        }
        if header_equals(
            &headers,
            "Content-Type",
            "application/x-www-form-urlencoded",
        ) {
            body = encode_form(&body);
        }
    }
    if header_contains(&headers, "Content-Type", "multipart/form-data;") {
        body = lf_to_crlf(&body);
    }
    if autocomplete {
        if !has_header(&headers, "Connection") {
            headers.push((b"Connection".to_vec(), b"close".to_vec()));
        }
        if !has_header(&headers, "Content-Length") && (!body.is_empty() || method_has_body(method))
        {
            headers.push((
                b"Content-Length".to_vec(),
                body.len().to_string().into_bytes(),
            ));
        }
    }

    Ok(RawRequest {
        method: method.as_bytes().to_vec(),
        uri: input.uri.as_deref().unwrap_or("/").as_bytes().to_vec(),
        proto: input
            .version
            .as_deref()
            .unwrap_or("HTTP/1.1")
            .as_bytes()
            .to_vec(),
        headers,
        body,
    })
}

/// go-ftw's `^POST|PUT|PATCH|DELETE$`, which is `^POST`, `PUT`, `PATCH` or `DELETE$` (`go-ftw v2.8.0:ftwhttp/request.go:21`).
fn method_has_body(method: &str) -> bool {
    method.starts_with("POST")
        || method.contains("PUT")
        || method.contains("PATCH")
        || method.ends_with("DELETE")
}

fn has_header(headers: &[(Vec<u8>, Vec<u8>)], name: &str) -> bool {
    headers
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
}

fn header_equals(headers: &[(Vec<u8>, Vec<u8>)], name: &str, value: &str) -> bool {
    headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case(name.as_bytes()) && v.eq_ignore_ascii_case(value.as_bytes())
    })
}

fn header_contains(headers: &[(Vec<u8>, Vec<u8>)], name: &str, needle: &str) -> bool {
    headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case(name.as_bytes())
            && v.to_ascii_lowercase()
                .windows(needle.len())
                .any(|w| w == needle.as_bytes())
    })
}

fn lf_to_crlf(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len());
    for &b in body {
        if b == b'\n' {
            out.push(b'\r');
        }
        out.push(b);
    }
    out
}

/// Percent-encodes the keys and values of a urlencoded body that is not encoded yet
/// (`go-ftw v2.8.0:ftwhttp/request.go:168-216`).
///
/// go-ftw takes the body as encoded when `QueryUnescape` changes it or fails, which is exactly when it holds a `+`
/// or a `%`; it is left alone then.
fn encode_form(body: &[u8]) -> Vec<u8> {
    if body.is_empty() || body.contains(&b'+') || body.contains(&b'%') {
        return body.to_vec();
    }
    let mut out = Vec::with_capacity(body.len() * 3);
    // go-ftw reads tokens until the body is used up, so one trailing `&` does not make an empty token.
    let tokens = body.strip_suffix(b"&").unwrap_or(body);
    for (i, token) in tokens.split(|&b| b == b'&').enumerate() {
        if i > 0 {
            out.push(b'&');
        }
        match split_once_bytes(token, b"=") {
            Some((key, value)) => {
                query_escape(key, &mut out);
                out.push(b'=');
                query_escape(value, &mut out);
            }
            None => query_escape(token, &mut out),
        }
    }
    out
}

/// Go's `url.QueryEscape`: everything but `A-Za-z0-9-_.~` is escaped, a space as `+`.
fn query_escape(s: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in s {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b),
            b' ' => out.push(b'+'),
            _ => {
                out.push(b'%');
                out.push(HEX[usize::from(b >> 4)]);
                out.push(HEX[usize::from(b & 0x0f)]);
            }
        }
    }
}

/// Expands the Go templates `data` may hold. The corpus uses one form, sprig's `repeat`:
/// `{{ "1" | repeat 64200 }}` (`REQUEST-920-PROTOCOL-ENFORCEMENT/920400.yaml`).
fn expand_template(data: &str) -> Result<Vec<u8>, BuildError> {
    let mut out = String::with_capacity(data.len());
    let mut rest = data;
    while let Some((before, after)) = rest.split_once("{{") {
        out.push_str(before);
        let (action, tail) = after
            .split_once("}}")
            .ok_or_else(|| BuildError::UnsupportedTemplate(after.to_owned()))?;
        let action = action.trim();
        let (text, count) = parse_repeat(action)
            .ok_or_else(|| BuildError::UnsupportedTemplate(action.to_owned()))?;
        let size = text.len().checked_mul(count);
        if size.is_none_or(|size| size > MAX_DATA.saturating_sub(out.len())) {
            return Err(BuildError::TemplateTooLarge);
        }
        out.push_str(&text.repeat(count));
        rest = tail;
    }
    out.push_str(rest);
    Ok(out.into_bytes())
}

/// `"<text>" | repeat <n>` as the text and `n`, with `<text>` free of quotes and backslashes.
fn parse_repeat(action: &str) -> Option<(&str, usize)> {
    let (text, call) = action.split_once('|')?;
    let text = text.trim().strip_prefix('"')?.strip_suffix('"')?;
    if text.contains(['"', '\\']) {
        return None;
    }
    let count = call.trim().strip_prefix("repeat")?.trim().parse().ok()?;
    Some((text, count))
}

/// Go's `base64.StdEncoding.DecodeString`: padded, CR and LF ignored.
fn base64_decode(text: &str) -> Result<Vec<u8>, BuildError> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits = 0_u32;
    let mut padding = 0_usize;
    for b in text.bytes().filter(|b| !matches!(b, b'\r' | b'\n')) {
        let value = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding += 1;
                continue;
            }
            _ => return Err(BuildError::NotBase64),
        };
        if padding > 0 {
            return Err(BuildError::NotBase64);
        }
        acc = (acc << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).map_err(|_| BuildError::NotBase64)?);
        }
    }
    // The characters seen plus the padding make whole groups of four.
    let leftover = usize::try_from(bits).map_err(|_| BuildError::NotBase64)?;
    let seen = (out.len() * 8 + leftover) / 6;
    if !(seen + padding).is_multiple_of(4) || padding > 2 {
        return Err(BuildError::NotBase64);
    }
    Ok(out)
}

/// Splits a raw request into request line, headers and body, without judging it: a bare CR stays in its header,
/// and a request line without a protocol is accepted.
fn parse_raw(raw: &[u8]) -> Result<RawRequest, BuildError> {
    const END: &[u8] = b"\r\n\r\n";
    let (head, body) = split_once_bytes(raw, END).unwrap_or((raw, &[]));
    let mut lines = split_crlf(head);
    let request_line = lines
        .next()
        .ok_or(BuildError::MalformedRaw("no request line"))?;

    let mut tokens = request_line.split(|&b| b == b' ');
    let method = tokens
        .next()
        .ok_or(BuildError::MalformedRaw("no method"))?
        .to_vec();
    let rest: Vec<&[u8]> = tokens.collect();
    let (uri, proto) = match rest.as_slice() {
        [] => return Err(BuildError::MalformedRaw("no request target")),
        [uri] => (uri.to_vec(), Vec::new()),
        [uri @ .., proto] => (uri.join(&b' '), proto.to_vec()),
    };

    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = split_once_bytes(line, b":")
            .ok_or(BuildError::MalformedRaw("header without a colon"))?;
        headers.push((name.to_vec(), value.trim_ascii().to_vec()));
    }

    Ok(RawRequest {
        method,
        uri,
        proto,
        headers,
        body: body.to_vec(),
    })
}

fn split_crlf(bytes: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = Some(bytes);
    std::iter::from_fn(move || {
        let current = rest?;
        if let Some((line, tail)) = split_once_bytes(current, b"\r\n") {
            rest = Some(tail);
            Some(line)
        } else {
            rest = None;
            Some(current)
        }
    })
}

/// `bytes` around the first `sep`, which is left out of both parts; `None` when it is not there. The slice
/// counterpart of `str::split_once`.
fn split_once_bytes<'input>(
    bytes: &'input [u8],
    sep: &[u8],
) -> Option<(&'input [u8], &'input [u8])> {
    if sep.is_empty() {
        return None;
    }
    let at = bytes.windows(sep.len()).position(|w| w == sep)?;
    let (head, tail) = bytes.split_at_checked(at)?;
    Some((head, tail.get(sep.len()..)?))
}
