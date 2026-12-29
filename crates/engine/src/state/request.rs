// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Filling the collections from the request: the request line, the headers, the arguments.

use std::borrow::Cow;

use super::gostr::trim_unicode_start;
use super::target::{QueryPairs, RequestTarget};
use super::{Collections, Variable};
use crate::transform::{fold_key, to_lower};

impl<'request> Collections<'request> {
    /// `ProcessURI`: sets the request line variables from the method, the target and the protocol
    /// (`coraza v3.9.0:internal/corazawaf/transaction.go:989-1073`), and fills `ARGS_GET` from the query string.
    ///
    /// The protocol is whatever the client sent (`HTTP/1.1`), and may be empty; `REQUEST_LINE` joins the three with
    /// single spaces, so an empty protocol leaves a trailing space, as `fmt.Sprintf("%s %s %s")` does.
    pub(crate) fn request_line(
        &mut self,
        method: &'request [u8],
        uri: &'request [u8],
        protocol: &'request [u8],
    ) {
        self.set_scalar(Variable::RequestMethod, Cow::Borrowed(method));
        self.set_scalar(Variable::RequestProtocol, Cow::Borrowed(protocol));
        self.set_scalar(Variable::RequestUriRaw, Cow::Borrowed(uri));
        let line = [method, &b" "[..], uri, &b" "[..], protocol].concat();
        self.set_scalar(Variable::RequestLine, Cow::Owned(line));

        let target = RequestTarget::parse(method, uri);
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

    /// `ExtractGetArguments`: the pairs of a query string, up to the argument limit, each also under its PHP name
    /// (D124). Cutting the list short sets `ARGUMENTS_LIMIT_REACHED` (`coraza v3.9.0:internal/corazawaf/
    /// transaction.go:906-928`).
    fn extract_get_arguments(&mut self, query: &'request [u8]) {
        let found = QueryPairs::parse(query, self.argument_limit);
        for (name, value) in found.pairs {
            self.args_get.push_argument(&mut self.ids, name, value);
        }
        self.args_get.group();
        if found.truncated {
            self.set_scalar(Variable::ArgumentsLimitReached, Cow::Borrowed(b"1"));
        }
    }

    /// `AddPostRequestArgument`: one body argument, also under its PHP name (D124), unless the limit is reached
    /// (`coraza v3.9.0:internal/corazawaf/transaction.go:930-941`). The body processors are its callers.
    pub(crate) fn add_post_argument(
        &mut self,
        name: Cow<'request, [u8]>,
        value: Cow<'request, [u8]>,
    ) {
        if self.args_post.len() >= self.argument_limit.get() {
            self.set_scalar(Variable::ArgumentsLimitReached, Cow::Borrowed(b"1"));
            return;
        }
        self.args_post.push_argument(&mut self.ids, name, value);
    }

    /// `AddRequestHeader` (`coraza v3.9.0:internal/corazawaf/transaction.go:448-511`): an empty name is ignored; the
    /// value loses the spaces and tabs at its ends (RFC 9110, section 5.5); the first `Content-Type` selects
    /// `REQBODY_PROCESSOR`; a `Cookie` header adds to `REQUEST_COOKIES`.
    ///
    /// Several `Cookie` headers all count; once the headers are done ([`Self::end_headers`]) the cookies of one name
    /// sit together, in the order they came (D141). Coraza parses each header into a Go map, so the order of cookies
    /// with different names within a header is random there; no CRS rule depends on it.
    pub(crate) fn add_header(&mut self, name: &'request [u8], value: &'request [u8]) {
        if name.is_empty() {
            return;
        }
        let value = trim_space_and_tab(value);
        self.headers
            .push(&mut self.ids, Cow::Borrowed(name), Cow::Borrowed(value));
        match &*fold_key(name) {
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

    /// The end of the headers: groups `REQUEST_HEADERS` and `REQUEST_COOKIES` (D141), then joins the repeated ones.
    /// Called once, before phase 1.
    pub(crate) fn end_headers(&mut self) {
        self.headers.group();
        self.cookies.group();
        self.join_repeated_headers();
    }

    /// `REQUEST_HEADERS` also gives, for each name sent on more than one line, the values joined with `", "` under the
    /// name as first sent, as a backend may join them (`coraza v3.9.0:internal/corazawaf/transaction.go:1154-1157`,
    /// `EachRepeated`, `internal/collections/map.go:266-279`; `0e2e7af0`). `ProcessRequestHeaders` joins them before
    /// phase 1. Coraza walks a Go map, so its order among names is random; here it is the order the names were first
    /// sent, which the grouped list keeps its lines in (D141): the lines of a name are together.
    fn join_repeated_headers(&mut self) {
        let mut joined = Vec::new();
        for name in self
            .headers
            .iter()
            .as_slice()
            .chunk_by(|a, b| a.folded() == b.folded())
        {
            let [entry, rest @ ..] = name else {
                continue;
            };
            if rest.is_empty() {
                continue;
            }
            let mut value = entry.value.to_vec();
            for line in rest {
                value.extend_from_slice(b", ");
                value.extend_from_slice(&line.value);
            }
            joined.push((entry.name.cow(), value));
        }
        for (name, value) in joined {
            self.headers_joined
                .push(&mut self.ids, name, Cow::Owned(value));
        }
    }
}

/// `REQBODY_PROCESSOR` for a `Content-Type` value, as `AddRequestHeader` picks it
/// (`coraza v3.9.0:internal/corazawaf/transaction.go:477-482`): `TrimSpace(ToLower(value))` has the prefix of a form,
/// of a `multipart/form-data` body or of a `multipart/mixed` one, which `net/http` reads as a form too. Only the start
/// of the value is trimmed, because only the start can hide the prefix. `ToLower` is Go's, so `U+0130` and the Kelvin
/// sign fold to `i` and `k`, and an invalid byte becomes `U+FFFD` after the valid runes before it are lowered.
fn body_processor(content_type: &[u8]) -> Option<&'static [u8]> {
    let text = String::from_utf8_lossy(content_type);
    let lowered = to_lower(&text);
    let trimmed = trim_unicode_start(lowered.as_bytes());
    if trimmed.starts_with(b"application/x-www-form-urlencoded") {
        Some(b"URLENCODED")
    } else if trimmed.starts_with(b"multipart/form-data") || trimmed.starts_with(b"multipart/mixed")
    {
        Some(b"MULTIPART")
    } else {
        None
    }
}

/// `strings.Trim(value, " \t")`.
fn trim_space_and_tab(value: &[u8]) -> &[u8] {
    let keep = |byte: &u8| !matches!(byte, b' ' | b'\t');
    let start = value.iter().position(keep).unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(keep)
        .map_or(start, |last| last.saturating_add(1));
    value.get(start..end).unwrap_or_default()
}

/// `ParseCookies` (`coraza v3.9.0:internal/cookies/cookies.go:16-68`): the `name=value` pairs of a `Cookie` header,
/// in order, each with the other readings backends make of it. The header and each pair are trimmed of control bytes
/// and spaces, a name may be empty, and only a pair with neither name nor value is skipped. Nothing is URL-decoded.
fn cookies(header: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    trim_ctl_and_space(header)
        .split(|&byte| byte == b';')
        .map(trim_ctl_and_space)
        .filter(|part| !part.is_empty())
        .flat_map(cookie_readings)
}

/// The readings of one pair, in the order `ParseCookies` adds them: the trimmed pair; a pair without `=` as a value
/// under the empty name too; a value with its leading space, as `net/http` keeps it; the pair trimmed of Unicode
/// space as well, as Python's `str.strip` does, with its name under the empty name when the pair has no `=`.
fn cookie_readings(part: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    let split = part
        .iter()
        .position(|&byte| byte == b'=')
        .and_then(|at| part.split_at_checked(at))
        .and_then(|(name, from_equals)| Some((name, from_equals.get(1..)?)));
    let (name, raw_value, found) = match split {
        Some((name, raw_value)) => (name, raw_value, true),
        None => (part, &b""[..], false),
    };
    let (name, value) = (trim_ctl_and_space(name), trim_ctl_and_space(raw_value));
    if name.is_empty() && value.is_empty() {
        return [None; 5].into_iter().flatten();
    }
    let (unicode_name, unicode_value) = (
        trim_unicode_space_and_ctl(name),
        trim_unicode_space_and_ctl(value),
    );
    let unicode = (unicode_name != name || unicode_value != value)
        && !(unicode_name.is_empty() && unicode_value.is_empty());
    [
        Some((name, value)),
        (!found).then_some((&b""[..], name)),
        keeps_leading_space(raw_value).then_some((name, raw_value)),
        unicode.then_some((unicode_name, unicode_value)),
        (unicode && !found && !unicode_name.is_empty() && unicode_name != name)
            .then_some((&b""[..], unicode_name)),
    ]
    .into_iter()
    .flatten()
}

/// `keepsLeadingSpace`: a value that starts with a space and holds no control byte.
fn keeps_leading_space(value: &[u8]) -> bool {
    value.first() == Some(&b' ') && !value.iter().any(|&byte| byte < 0x20 || byte == 0x7f)
}

/// `trimCTLAndSpace`: bytes up to `0x20`, and `0x7f`, off both ends.
fn trim_ctl_and_space(bytes: &[u8]) -> &[u8] {
    let keep = |byte: &u8| !is_ctl_or_space(*byte);
    let start = bytes.iter().position(keep).unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(keep)
        .map_or(start, |last| last.saturating_add(1));
    bytes.get(start..end).unwrap_or_default()
}

const fn is_ctl_or_space(byte: u8) -> bool {
    byte <= 0x20 || byte == 0x7f
}

/// `trimUnicodeSpaceAndCTL` (`cookies.go:84-137`): control bytes, spaces and Unicode white space off both ends, and a
/// stray `0x85` or `0xa0` byte (the second byte of U+0085 and U+00A0) that is not part of a character.
fn trim_unicode_space_and_ctl(mut bytes: &[u8]) -> &[u8] {
    // A length is never 0; the `max` keeps the loops finite when `unicode_space_len` is mutated (D72).
    while let Some(rest) =
        unicode_space_len(bytes, Side::Start).and_then(|len| bytes.get(len.max(1)..))
    {
        bytes = rest;
    }
    while let Some(rest) = unicode_space_len(bytes, Side::End)
        .and_then(|len| bytes.len().checked_sub(len.max(1)))
        .and_then(|end| bytes.get(..end))
    {
        bytes = rest;
    }
    bytes
}

#[derive(Clone, Copy)]
enum Side {
    Start,
    End,
}

/// The length of what `trimUnicodeSpaceAndCTL` trims at one end of `bytes`, if anything: an ASCII control byte or
/// space, a white space character (`utf8.DecodeRune` or `utf8.DecodeLastRune`, then `unicode.IsSpace`), or a lone
/// `0x85` or `0xa0` that does not decode.
fn unicode_space_len(bytes: &[u8], side: Side) -> Option<usize> {
    let (&byte, window) = match side {
        Side::Start => (bytes.first()?, bytes.get(..bytes.len().min(4))?),
        Side::End => (bytes.last()?, bytes.get(bytes.len().saturating_sub(4)..)?),
    };
    if byte.is_ascii() {
        return is_ctl_or_space(byte).then_some(1);
    }
    // A character is at most four bytes, so the window holds the one at this end, when it decodes.
    let chunk = match side {
        Side::Start => window.utf8_chunks().next(),
        Side::End => window.utf8_chunks().last(),
    }?;
    let character = match side {
        Side::Start => chunk.valid().chars().next(),
        Side::End => chunk
            .invalid()
            .is_empty()
            .then(|| chunk.valid().chars().next_back())
            .flatten(),
    };
    match character {
        Some(character) => character.is_whitespace().then(|| character.len_utf8()),
        None => matches!(byte, 0x85 | 0xa0).then_some(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `coraza v3.9.0:internal/cookies/cookies_test.go` `TestParseCookies`, in the order the pairs come rather than
    /// in a Go map: (header, pairs). The last row is not Coraza's: a value with a leading space is read with it too.
    #[test]
    fn cookies_follow_coraza_test_parse_cookies() {
        type Pair = (&'static [u8], &'static [u8]);
        let rows: [(&[u8], &[Pair]); 20] = [
            (b"  ", &[]),
            (b"test=test_value", &[(b"test", b"test_value")]),
            (
                b" test1  =test_value1; test2  =test_value2",
                &[(b"test1", b"test_value1"), (b"test2", b"test_value2")],
            ),
            (b";;foo=bar", &[(b"foo", b"bar")]),
            (b"=bar;", &[(b"", b"bar")]),
            (b"a=1; \x01\x02=bar", &[(b"a", b"1"), (b"", b"bar")]),
            (b"=; foo=bar", &[(b"foo", b"bar")]),
            (
                b"test1=val==ue1;test2=value2",
                &[(b"test1", b"val==ue1"), (b"test2", b"value2")],
            ),
            (b"a\x0b=\t'", &[(b"a", b"'")]),
            (
                b"\x0ctest1\x0b = \tvalue1\r; test2=value2",
                &[(b"test1", b"value1"), (b"test2", b"value2")],
            ),
            (
                "a=1; \u{a0}lang=x; role=\u{a0}admin".as_bytes(),
                &[
                    (b"a", b"1"),
                    ("\u{a0}lang".as_bytes(), b"x"),
                    (b"lang", b"x"),
                    (b"role", "\u{a0}admin".as_bytes()),
                    (b"role", b"admin"),
                ],
            ),
            (
                "\u{85}lang\u{3000}=\u{3000}en_US.templates.admin\u{85}".as_bytes(),
                &[
                    (
                        "\u{85}lang\u{3000}".as_bytes(),
                        "\u{3000}en_US.templates.admin\u{85}".as_bytes(),
                    ),
                    (b"lang", b"en_US.templates.admin"),
                ],
            ),
            (
                "\u{a0} \tlang = \u{a0} admin".as_bytes(),
                &[
                    ("\u{a0} \tlang".as_bytes(), "\u{a0} admin".as_bytes()),
                    ("\u{a0} \tlang".as_bytes(), " \u{a0} admin".as_bytes()),
                    (b"lang", b"admin"),
                ],
            ),
            (
                "\u{a0}=payload".as_bytes(),
                &[("\u{a0}".as_bytes(), b"payload"), (b"", b"payload")],
            ),
            (
                b"\xa0lang=x; role=admin\x85",
                &[
                    (b"\xa0lang", b"x"),
                    (b"lang", b"x"),
                    (b"role", b"admin\x85"),
                    (b"role", b"admin"),
                ],
            ),
            (
                b"\xc3\xa0=1; k=\xc3\xa0",
                &[(b"\xc3\xa0", b"1"), (b"k", b"\xc3\xa0")],
            ),
            (
                b"\xfflang=x; role=admin\xff",
                &[(b"\xfflang", b"x"), (b"role", b"admin\xff")],
            ),
            (
                "\u{a0}foo\u{a0}".as_bytes(),
                &[
                    ("\u{a0}foo\u{a0}".as_bytes(), b""),
                    (b"", "\u{a0}foo\u{a0}".as_bytes()),
                    (b"foo", b""),
                    (b"", b"foo"),
                ],
            ),
            (
                "lang \u{a0}=admin \u{a0}".as_bytes(),
                &[
                    ("lang \u{a0}".as_bytes(), "admin \u{a0}".as_bytes()),
                    (b"lang", b"admin"),
                ],
            ),
            (b"k= v", &[(b"k", b"v"), (b"k", b" v")]),
        ];
        for (header, pairs) in rows {
            let got: Vec<_> = cookies(header).collect();
            assert_eq!(got, pairs, "{:?}", header.escape_ascii().to_string());
        }
    }

    /// `strings.Trim(value, " \t")`: only spaces and tabs, at the ends only.
    #[test]
    fn header_values_lose_spaces_and_tabs_at_their_ends() {
        assert_eq!(trim_space_and_tab(b" \t a b\t "), b"a b");
        assert_eq!(trim_space_and_tab(b"\r\x0ba\r"), b"\r\x0ba\r");
        assert_eq!(trim_space_and_tab(b" \t"), b"");
    }
}
