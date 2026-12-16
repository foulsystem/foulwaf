//! Filling the collections from the request: the request line, the headers, the arguments.

use std::borrow::Cow;

use super::target::{QueryPairs, RequestTarget};
use super::{Collections, Variable};
use crate::transform::Transformation;

impl<'a> Collections<'a> {
    /// `ProcessURI`: sets the request line variables from the method, the target and the protocol
    /// (`coraza 4e7f9751:internal/corazawaf/transaction.go:861-913`), and fills `ARGS_GET` from the query string.
    ///
    /// The protocol is whatever the client sent (`HTTP/1.1`), and may be empty; `REQUEST_LINE` joins the three with
    /// single spaces, so an empty protocol leaves a trailing space, as `fmt.Sprintf("%s %s %s")` does.
    pub(crate) fn request_line(&mut self, method: &'a [u8], uri: &'a [u8], protocol: &'a [u8]) {
        self.set_scalar(Variable::RequestMethod, Cow::Borrowed(method));
        self.set_scalar(Variable::RequestProtocol, Cow::Borrowed(protocol));
        self.set_scalar(Variable::RequestUriRaw, Cow::Borrowed(uri));
        let line = [method, &b" "[..], uri, &b" "[..], protocol].concat();
        self.set_scalar(Variable::RequestLine, Cow::Owned(line));

        let target = RequestTarget::parse(uri);
        if target.parse_error {
            self.set_scalar(Variable::UriParseError, Cow::Borrowed(b"1"));
        }
        self.extract_get_arguments(target.query);
        let basename = target.basename();
        self.set_scalar(Variable::RequestBasename, basename);
        self.set_scalar(Variable::RequestUri, target.request_uri);
        self.set_scalar(Variable::RequestFilename, target.path);
        self.set_scalar(Variable::QueryString, Cow::Borrowed(target.query));
    }

    /// `ExtractGetArguments`: the pairs of a query string, up to the argument limit. Cutting the list short sets
    /// `ARGUMENTS_LIMIT_REACHED` (`transaction.go:792-801`).
    fn extract_get_arguments(&mut self, query: &'a [u8]) {
        let found = QueryPairs::parse(query, self.argument_limit.get());
        for (name, value) in found.pairs {
            self.args_get.push(&mut self.ids, name, value);
        }
        if found.truncated {
            self.set_scalar(Variable::ArgumentsLimitReached, Cow::Borrowed(b"1"));
        }
    }

    /// `AddPostRequestArgument`: one body argument, unless the limit is reached (`transaction.go:803-821`). The body
    /// processors of M0.11 are its callers.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "M0.11, the body processors, is the first caller")
    )]
    pub(crate) fn add_post_argument(&mut self, name: Cow<'a, [u8]>, value: Cow<'a, [u8]>) {
        if self.args_post.len() >= self.argument_limit.get() {
            self.set_scalar(Variable::ArgumentsLimitReached, Cow::Borrowed(b"1"));
            return;
        }
        self.args_post.push(&mut self.ids, name, value);
    }

    /// `AddRequestHeader` (`transaction.go:388-443`): an empty name is ignored; the first `Content-Type` selects
    /// `REQBODY_PROCESSOR`; a `Cookie` header adds to `REQUEST_COOKIES`.
    ///
    /// Several `Cookie` headers all count, in the order they came. Coraza parses each header into a Go map, so the
    /// order of cookies with different names is random there; no CRS rule depends on it.
    pub(crate) fn add_header(&mut self, name: &'a [u8], value: &'a [u8]) {
        if name.is_empty() {
            return;
        }
        self.headers
            .push(&mut self.ids, Cow::Borrowed(name), Cow::Borrowed(value));
        let lowered = Transformation::Lowercase.apply(name);
        match &*lowered.value {
            b"content-type" if !self.content_type_seen => {
                self.content_type_seen = true;
                if let Some(processor) = body_processor(value) {
                    self.set_scalar(Variable::ReqbodyProcessor, Cow::Borrowed(processor));
                }
            }
            b"cookie" => {
                for (cookie, cookie_value) in cookies(value) {
                    self.cookies.push(
                        &mut self.ids,
                        Cow::Borrowed(cookie),
                        Cow::Borrowed(cookie_value),
                    );
                }
            }
            _ => {}
        }
    }
}

/// `REQBODY_PROCESSOR` for a `Content-Type` value, as `AddRequestHeader` picks it: `TrimSpace(ToLower(value))` has
/// the prefix of a form or of a multipart body. Only the start of the value is trimmed, because only the start can
/// hide the prefix.
fn body_processor(content_type: &[u8]) -> Option<&'static [u8]> {
    let lowered = Transformation::Lowercase.apply(content_type).value;
    let trimmed = trim_unicode_start(&lowered);
    if trimmed.starts_with(b"application/x-www-form-urlencoded") {
        Some(b"URLENCODED")
    } else if trimmed.starts_with(b"multipart/form-data") {
        Some(b"MULTIPART")
    } else {
        None
    }
}

/// The length of the space `strings.TrimSpace` trims at the start of `bytes`, if there is one: Go's `unicode.IsSpace`
/// as UTF-8, which is more than ASCII's: U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F
/// and U+3000 too.
const fn space_len(bytes: &[u8]) -> Option<usize> {
    match bytes {
        [b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r', ..] => Some(1),
        [0xc2, 0x85 | 0xa0, ..] => Some(2),
        [0xe1, 0x9a, 0x80, ..]
        | [0xe2, 0x80, 0x80..=0x8a | 0xa8 | 0xa9 | 0xaf, ..]
        | [0xe2, 0x81, 0x9f, ..]
        | [0xe3, 0x80, 0x80, ..] => Some(3),
        _ => None,
    }
}

fn trim_unicode_start(mut bytes: &[u8]) -> &[u8] {
    while let Some(rest) = space_len(bytes).and_then(|len| bytes.get(len..)) {
        bytes = rest;
    }
    bytes
}

/// `ParseCookies` (`coraza 4e7f9751:internal/cookies/cookies.go:13-62`): the `name=value` pairs of a `Cookie`
/// header, in order. The header and each pair are trimmed of control bytes and spaces, a name may be empty, and
/// only a pair with neither name nor value is skipped. Nothing is URL-decoded.
fn cookies(header: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    trim_ctl_and_space(header)
        .split(|&byte| byte == b';')
        .map(trim_ctl_and_space)
        .filter(|part| !part.is_empty())
        .filter_map(|part| {
            let (name, value) = part
                .iter()
                .position(|&byte| byte == b'=')
                .and_then(|at| {
                    let (name, from_equals) = part.split_at_checked(at)?;
                    Some((name, from_equals.get(1..)?))
                })
                .unwrap_or((part, b""));
            let (name, value) = (trim_ctl_and_space(name), trim_ctl_and_space(value));
            (!(name.is_empty() && value.is_empty())).then_some((name, value))
        })
}

/// `trimCTLAndSpace`: bytes up to `0x20`, and `0x7f`, off both ends.
fn trim_ctl_and_space(bytes: &[u8]) -> &[u8] {
    let keep = |byte: &u8| *byte > 0x20 && *byte != 0x7f;
    let start = bytes.iter().position(keep).unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(keep)
        .map_or(start, |last| last.saturating_add(1));
    bytes.get(start..end).unwrap_or_default()
}
