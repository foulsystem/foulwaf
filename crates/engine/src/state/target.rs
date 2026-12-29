// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The request target: `REQUEST_URI`, `REQUEST_FILENAME`, `REQUEST_BASENAME`, `QUERY_STRING`, `URI_PARSE_ERROR` and
//! the query's pairs.
//!
//! Behaviour follows `coraza v3.9.0:internal/corazawaf/transaction.go:989-1073` (`ProcessURI`) and its helpers,
//! `coraza v3.9.0:internal/url/url.go:98-260` (behaviour only, D24): a raw `#` leaves the path and flags the target,
//! scheme and authority leave the text, and `REQUEST_URI` and `REQUEST_FILENAME` are percent-decoded once
//! (`coraza v3.9.0:docs/adr/0075-request-uri-percent-decoded.md`). Go's `url.ParseRequestURI` still decides whether
//! the target parses; Go 1.26.1 is the reference (`net/url/url.go`: `parse` with `viaRequest`, `getScheme`,
//! `parseAuthority`, `parseHost`, `validUserinfo`, `validOptionalPort`, `unescape`, and `Hostname` as `ConnectTarget` reads it), with the
//! `urlstrictcolons` default of a `go 1.26` module, the oracle's.
//!
//! # What is not ported
//!
//! `netip.ParseAddr`, which judges the IP literal of an authority (`[fe80::1%25en0]`), is the standard library's
//! IPv6 parser here, after Go's own split of the zone at the first `%`. The two may disagree on an odd literal; that
//! moves only `URI_PARSE_ERROR` of an absolute-form or `CONNECT` target.

use std::borrow::Cow;
use std::net::Ipv6Addr;
use std::num::NonZeroUsize;

/// What a request target gave: the values of five variables.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct RequestTarget<'request> {
    /// `REQUEST_URI`: the target without its scheme, authority and raw fragment, percent-decoded once.
    pub(super) request_uri: Cow<'request, [u8]>,
    /// `REQUEST_FILENAME`: the path, percent-decoded once; `/` when an absolute-form target has none, empty for a
    /// `CONNECT` authority.
    pub(super) path: Cow<'request, [u8]>,
    /// `QUERY_STRING`: what follows the first `?`, as sent.
    pub(super) query: &'request [u8],
    /// `URI_PARSE_ERROR`: a raw `#`, a target Go rejects, an opaque target (`scheme:rest`), or a `CONNECT` authority
    /// that names no host.
    pub(super) parse_error: bool,
}

impl<'request> RequestTarget<'request> {
    /// Splits a request target, as `ProcessURI` does.
    pub(super) fn parse(method: &[u8], uri: &'request [u8]) -> Self {
        let (sent, fragment) = Sent::strip_raw_fragment(uri);
        let mut target = if method == b"CONNECT" && !sent.head.starts_with(b"/") {
            Self::connect(sent)
        } else {
            Self::read(sent, origin_form(sent.head), parse_request_uri(sent))
        };
        target.parse_error |= fragment;
        target
    }

    /// `ConnectTarget` and the `authorityForm` branch: a target with neither `/` nor `?` is a bare `host:port`, kept
    /// (decoded) as `REQUEST_URI`, with no path or query; any other is read as `http://` and the target.
    fn connect(sent: Sent<'request>) -> Self {
        if sent.query.is_some() || sent.head.contains(&b'/') {
            let origin = match sent.head.iter().position(|&byte| byte == b'/') {
                Some(slash) => Origin::Suffix(sent.head.get(slash..).unwrap_or_default()),
                None => Origin::Root,
            };
            let parsed = (!sent.has_ctl())
                .then(|| parse_hierarchical(b"http", sent.head))
                .flatten();
            return Self::read(sent, origin, parsed);
        }
        // `u.Hostname() == ""` (`coraza v3.9.0:internal/corazawaf/transaction.go:1029`): empty only when the host
        // before its port is, since `parse_host` already refused a port that is not digits and an empty IP literal.
        let named = !has_ctl(sent.head)
            && parse_authority(b"http", sent.head)
                .is_some_and(|host| host.first().is_some_and(|&byte| byte != b':'));
        Self {
            request_uri: percent_decode(Cow::Borrowed(sent.head)),
            path: Cow::Borrowed(b""),
            query: b"",
            parse_error: !named,
        }
    }

    /// The branches of `ProcessURI` that read a path: Go's, the fallback split of the origin-form text when Go
    /// fails, and the decoded rest of an opaque target.
    fn read(
        sent: Sent<'request>,
        origin: Origin<'request>,
        parsed: Option<Parsed<'request>>,
    ) -> Self {
        let (path, parse_error) = match parsed {
            None => (percent_decode(Cow::Borrowed(origin.path())), true),
            Some(Parsed::Opaque(opaque)) => (percent_decode(Cow::Borrowed(opaque)), true),
            // An empty path in absolute form means `/` (RFC 9110, section 4.2.3).
            Some(Parsed::Path(b"")) => (Cow::Borrowed(&b"/"[..]), false),
            Some(Parsed::Path(path)) => (percent_decode(Cow::Borrowed(path)), false),
        };
        Self {
            request_uri: percent_decode(sent.origin_text(origin)),
            path,
            query: sent.query.unwrap_or_default(),
            parse_error,
        }
    }

    /// `REQUEST_BASENAME`: what follows the last `/` or `\`, or the whole path when nothing follows it
    /// (`/foo/` gives `/foo/`), as `ProcessURI` does.
    pub(super) fn basename(&self) -> Cow<'request, [u8]> {
        match &self.path {
            Cow::Borrowed(path) => Cow::Borrowed(basename_of(path)),
            Cow::Owned(path) => Cow::Owned(basename_of(path).to_vec()),
        }
    }
}

fn basename_of(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|&byte| byte == b'/' || byte == b'\\')
        .and_then(|at| path.get(at..))
        .and_then(|from_separator| from_separator.get(1..))
        .filter(|name| !name.is_empty())
        .unwrap_or(path)
}

/// The target after `StripRawFragment`, cut at its first `?`.
#[derive(Clone, Copy)]
struct Sent<'request> {
    /// The target as sent.
    uri: &'request [u8],
    /// What precedes the first `?`, without a raw `#` and what follows it.
    head: &'request [u8],
    /// What follows the first `?`, a `#` in it included.
    query: Option<&'request [u8]>,
    /// The query follows the head in `uri`: no fragment was cut between them.
    query_follows_head: bool,
}

impl<'request> Sent<'request> {
    /// `StripRawFragment`: a `#` before the first `?` drops what follows it up to that `?`; a `#` after it stays in
    /// the query. Either is a raw `#`, which a request target cannot hold: the second value flags it.
    fn strip_raw_fragment(uri: &'request [u8]) -> (Self, bool) {
        let (head, query) = cut(uri, b'?').map_or((uri, None), |(head, query)| (head, Some(query)));
        let stripped = cut(head, b'#').map(|(head, _)| head);
        let sent = Self {
            uri,
            head: stripped.unwrap_or(head),
            query,
            query_follows_head: stripped.is_none() || query.is_none(),
        };
        let raw_fragment = stripped.is_some() || query.is_some_and(|query| query.contains(&b'#'));
        (sent, raw_fragment)
    }

    /// `stringContainsCTLByte` on the target Go reads.
    fn has_ctl(self) -> bool {
        has_ctl(self.head) || self.query.is_some_and(has_ctl)
    }

    /// The text `OriginFormTarget` gives: the path of `origin` and the query; borrowed when the target holds it.
    fn origin_text(self, origin: Origin<'request>) -> Cow<'request, [u8]> {
        let path = origin.path();
        let Some(query) = self.query else {
            return Cow::Borrowed(path);
        };
        if matches!(origin, Origin::Suffix(_)) && self.query_follows_head {
            let start = path
                .len()
                .checked_add(1)
                .and_then(|joined| joined.checked_add(query.len()))
                .and_then(|joined| self.uri.len().checked_sub(joined));
            if let Some(text) = start.and_then(|start| self.uri.get(start..)) {
                return Cow::Borrowed(text);
            }
        }
        Cow::Owned([path, b"?", query].concat())
    }
}

/// The path part of `OriginFormTarget`: a suffix of the head, or a `/` the target does not hold.
#[derive(Clone, Copy)]
enum Origin<'request> {
    Suffix(&'request [u8]),
    Root,
}

impl<'request> Origin<'request> {
    fn path(self) -> &'request [u8] {
        match self {
            Origin::Suffix(path) => path,
            Origin::Root => b"/",
        }
    }
}

/// `OriginFormTarget` on the head: a target that starts with a scheme loses it and its authority, which ends at
/// `/` (a `?` ends the head already); `scheme:` and `scheme://host` give `/`. Any other target is kept.
fn origin_form(head: &[u8]) -> Origin<'_> {
    let Some((_, rest)) = split_scheme(head).filter(|(scheme, _)| !scheme.is_empty()) else {
        return Origin::Suffix(head);
    };
    match rest.strip_prefix(b"//") {
        Some(authority) => match authority.iter().position(|&byte| byte == b'/') {
            Some(slash) => Origin::Suffix(authority.get(slash..).unwrap_or_default()),
            None => Origin::Root,
        },
        None if rest.is_empty() => Origin::Root,
        None => Origin::Suffix(rest),
    }
}

/// What `url.ParseRequestURI` keeps of a target it accepts.
#[derive(Clone, Copy)]
enum Parsed<'request> {
    /// `Path`, before `unescape`; empty for `scheme:` and `scheme://host`.
    Path(&'request [u8]),
    /// `Opaque`, never empty: the rest of `scheme:rest`.
    Opaque(&'request [u8]),
}

/// Go's `url.ParseRequestURI`; `None` is an error.
fn parse_request_uri(sent: Sent<'_>) -> Option<Parsed<'_>> {
    if sent.has_ctl() || (sent.head.is_empty() && sent.query.is_none()) {
        return None;
    }
    if sent.head == b"*" && sent.query.is_none() {
        return Some(Parsed::Path(sent.head));
    }
    let (scheme, rest) = split_scheme(sent.head)?;
    if !rest.starts_with(b"/") {
        // A rootless path is opaque with a scheme; without one, `viaRequest` refuses it.
        if scheme.is_empty() {
            return None;
        }
        return Some(if rest.is_empty() {
            Parsed::Path(rest)
        } else {
            Parsed::Opaque(rest)
        });
    }
    match rest.strip_prefix(b"//") {
        Some(after_slashes) if !scheme.is_empty() => parse_hierarchical(scheme, after_slashes),
        _ => escaped_path(rest),
    }
}

/// The `//authority/path` branch of `parse`: the authority ends at the first `/`.
fn parse_hierarchical<'request>(
    scheme: &[u8],
    after_slashes: &'request [u8],
) -> Option<Parsed<'request>> {
    let (authority, path) = match after_slashes.iter().position(|&byte| byte == b'/') {
        Some(slash) => after_slashes.split_at_checked(slash)?,
        None => (after_slashes, &b""[..]),
    };
    parse_authority(scheme, authority)?;
    escaped_path(path)
}

/// `setPath`: an error only on a `%` without two hex digits.
fn escaped_path(path: &[u8]) -> Option<Parsed<'_>> {
    unescapes(path, Component::Other).then_some(Parsed::Path(path))
}

/// `getScheme`: the scheme (empty when there is none) and what follows its colon. `None` is a target that starts
/// with a colon.
fn split_scheme(uri: &[u8]) -> Option<(&[u8], &[u8])> {
    for (at, &byte) in uri.iter().enumerate() {
        match byte {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' if at > 0 => {}
            b':' => {
                if at == 0 {
                    return None;
                }
                let (scheme, from_colon) = uri.split_at_checked(at)?;
                let (_, rest) = from_colon.split_first()?;
                return Some((scheme, rest));
            }
            _ => return Some((b"", uri)),
        }
    }
    Some((b"", uri))
}

/// `parseAuthority`: the host, after the last `@`, when the authority is valid.
fn parse_authority<'request>(scheme: &[u8], authority: &'request [u8]) -> Option<&'request [u8]> {
    let (userinfo, host) = match authority.iter().rposition(|&byte| byte == b'@') {
        Some(at) => {
            let (userinfo, from_at) = authority.split_at_checked(at)?;
            (Some(userinfo), from_at.get(1..)?)
        }
        None => (None, authority),
    };
    parse_host(scheme, host)?;
    // `validUserinfo`, then `unescape` of the user and the password, which a `:` cannot change.
    let valid_userinfo = |userinfo: &[u8]| {
        userinfo
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || b"-._:~!$&'()*+,;=%@".contains(&byte))
            && unescapes(userinfo, Component::Other)
    };
    userinfo.is_none_or(valid_userinfo).then_some(host)
}

/// `parseHost`: an IP literal in brackets, or a name with an optional numeric port.
fn parse_host(scheme: &[u8], host: &[u8]) -> Option<()> {
    match host.iter().rposition(|&byte| byte == b'[') {
        Some(0) => {
            let close = host.iter().rposition(|&byte| byte == b']')?;
            let (bracketed, from_close) = host.split_at_checked(close)?;
            if !valid_optional_port(from_close.get(1..)?) {
                return None;
            }
            let literal = bracketed.get(1..)?;
            // RFC 6874: `%25` starts a zone, which may escape more than a host.
            let escapes = match find(literal, b"%25") {
                Some(zone) => {
                    let (address, zone) = literal.split_at_checked(zone)?;
                    unescapes(address, Component::Host) && unescapes(zone, Component::Zone)
                }
                None => unescapes(literal, Component::Host),
            };
            (escapes && is_ipv6_literal(&unescape(literal, Decoding::Percent))).then_some(())
        }
        Some(_) => None,
        None => {
            if let Some(first) = host.iter().position(|&byte| byte == b':') {
                // `urlstrictcolons`: the port starts at the first colon, but for PostgreSQL's host lists.
                let last = host.iter().rposition(|&byte| byte == b':').unwrap_or(first);
                let postgres = scheme.eq_ignore_ascii_case(b"postgres")
                    || scheme.eq_ignore_ascii_case(b"postgresql");
                let port_at = if postgres { last } else { first };
                if !valid_optional_port(host.get(port_at..)?) {
                    return None;
                }
            }
            unescapes(host, Component::Host).then_some(())
        }
    }
}

/// `netip.ParseAddr` accepting an IPv6 address: the first of `.`, `:` and `%` picks IPv4 (refused in brackets),
/// IPv6, or an error; a zone follows the first `%` and is not empty.
fn is_ipv6_literal(literal: &[u8]) -> bool {
    if literal
        .iter()
        .find(|&&byte| matches!(byte, b'.' | b':' | b'%'))
        != Some(&b':')
    {
        return false;
    }
    let address = match cut(literal, b'%') {
        Some((_, b"")) => return false,
        Some((address, _)) => address,
        None => literal,
    };
    std::str::from_utf8(address).is_ok_and(|address| address.parse::<Ipv6Addr>().is_ok())
}

/// `validOptionalPort`: empty, or a colon and digits.
fn valid_optional_port(port: &[u8]) -> bool {
    match port.split_first() {
        None => true,
        Some((b':', digits)) => digits.iter().all(u8::is_ascii_digit),
        Some(_) => false,
    }
}

/// `stringContainsCTLByte`.
fn has_ctl(bytes: &[u8]) -> bool {
    bytes.iter().any(|&byte| byte < 0x20 || byte == 0x7f)
}

/// `strings.Cut` on one byte.
fn cut(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|&b| b == separator)?;
    let (before, from_separator) = bytes.split_at_checked(at)?;
    let (_, after) = from_separator.split_first()?;
    Some((before, after))
}

/// `strings.Index`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The part of the URL Go's `unescape` checks, and what it checks there besides the `%XX` form.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Component {
    /// The path, the user and the password: nothing more.
    Other,
    /// `encodeHost`: no ASCII byte Go would escape, and no escape of one but `%25`.
    Host,
    /// `encodeZone`: no ASCII byte Go would escape, and no escape of one but `%25` and `%20`.
    Zone,
}

/// Whether Go's `unescape` accepts `input` as `component`.
fn unescapes(input: &[u8], component: Component) -> bool {
    let mut rest = input;
    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        if byte != b'%' {
            if component != Component::Other && byte.is_ascii() && escaped_in_host(byte) {
                return false;
            }
            continue;
        }
        let [high, low, ..] = *tail else {
            return false;
        };
        let Some(value) = hex_pair(high, low) else {
            return false;
        };
        let percent = (high, low) == (b'2', b'5');
        let refused = match component {
            Component::Other => false,
            Component::Host => value.is_ascii() && !percent,
            Component::Zone => !percent && value != b' ' && escaped_in_host(value),
        };
        if refused {
            return false;
        }
        rest = tail.get(2..).unwrap_or_default();
    }
    true
}

/// `shouldEscape(c, encodeHost)`, `net/url/gen_encoding_table.go`.
fn escaped_in_host(byte: u8) -> bool {
    !(byte.is_ascii_alphanumeric() || b"!$&'()*+,;=:[]<>\"-_.~".contains(&byte))
}

/// How [`unescape`] decodes.
#[derive(Clone, Copy)]
enum Decoding {
    /// Coraza's `PercentDecode` (`coraza v3.9.0:internal/url/url.go:98-108`), the URI variables' decoding: `%XX`
    /// only; `+` and a `%` without two hex digits stay.
    Percent,
    /// Coraza's `queryUnescape` (`coraza v3.9.0:internal/url/url.go:110-147`), form decoding: `+` is a space too.
    Form,
}

fn hex_pair(high: u8, low: u8) -> Option<u8> {
    let high = char::from(high).to_digit(16)?;
    let low = char::from(low).to_digit(16)?;
    u8::try_from(high.checked_mul(16)?.checked_add(low)?).ok()
}

/// Decodes `%XX` (and `+` in form decoding), keeping what it cannot decode; borrows the input when there is
/// nothing to decode.
fn unescape(input: &[u8], decoding: Decoding) -> Cow<'_, [u8]> {
    decoded(input, decoding).map_or(Cow::Borrowed(input), Cow::Owned)
}

/// What [`unescape`] decodes `input` to, or `None` when there is nothing to decode.
fn decoded(input: &[u8], decoding: Decoding) -> Option<Vec<u8>> {
    let plus = matches!(decoding, Decoding::Form);
    if !input.iter().any(|&b| b == b'%' || (plus && b == b'+')) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len());
    let mut rest = input;
    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        match byte {
            b'+' if plus => out.push(b' '),
            b'%' => {
                let decoded = match *tail {
                    [high, low, ..] => hex_pair(high, low),
                    _ => None,
                };
                if let Some(byte) = decoded {
                    out.push(byte);
                    rest = tail.get(2..).unwrap_or_default();
                } else {
                    out.push(b'%');
                }
            }
            other => out.push(other),
        }
    }
    Some(out)
}

/// `PercentDecode` of a value that may already be owned.
fn percent_decode(text: Cow<'_, [u8]>) -> Cow<'_, [u8]> {
    match text {
        Cow::Borrowed(text) => unescape(text, Decoding::Percent),
        Cow::Owned(text) => Cow::Owned(decoded(&text, Decoding::Percent).unwrap_or(text)),
    }
}

type Pair<'request> = (Cow<'request, [u8]>, Cow<'request, [u8]>);

/// The key/value pairs of a query string, in order, and whether the limit cut the list short.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct QueryPairs<'request> {
    pub(super) pairs: Vec<Pair<'request>>,
    pub(super) truncated: bool,
}

impl<'request> QueryPairs<'request> {
    /// `ParseQueryOrdered(query, '&', limit)`, `coraza v3.9.0:internal/url/url.go:36-63`: an empty piece is skipped
    /// before the limit is checked, so a trailing `&` never reports truncation; a piece splits at its first `=`; both
    /// halves go through form decoding.
    pub(super) fn parse(query: &'request [u8], limit: NonZeroUsize) -> Self {
        let mut found = Self::default();
        for piece in query
            .split(|&b| b == b'&')
            .filter(|piece| !piece.is_empty())
        {
            if found.pairs.len() >= limit.get() {
                found.truncated = true;
                break;
            }
            let (key, value) = cut(piece, b'=').unwrap_or((piece, b""));
            found.pairs.push((
                unescape(key, Decoding::Form),
                unescape(value, Decoding::Form),
            ));
        }
        found
    }
}

/// `PHPName`, `coraza v3.9.0:internal/url/url.go:162-179`: the name PHP files an argument sent as `name` under, when
/// it is another one (D124). PHP cuts the name at a NUL, drops its leading spaces, and turns ` `, `.` and `[` into `_`,
/// in the whole name or, when a `]` follows the first `[`, before that `[` only; a name that starts with `[` it
/// drops. `None` for a name PHP keeps as it is, or drops; the scan copies nothing then.
pub(super) fn php_name(name: &[u8]) -> Option<Vec<u8>> {
    const fn folded(byte: u8) -> bool {
        matches!(byte, b' ' | b'.' | b'[')
    }
    let cut = name.split(|&b| b == 0).next().unwrap_or_default();
    let start = cut.iter().position(|&b| b != b' ').unwrap_or(cut.len());
    let trimmed = cut.get(start..).unwrap_or_default();
    let open = match trimmed.iter().position(|&b| b == b'[') {
        Some(0) => return None,
        Some(open) if trimmed.get(open..).is_some_and(|rest| rest.contains(&b']')) => open,
        _ => trimmed.len(),
    };
    let (head, tail) = trimmed.split_at_checked(open).unwrap_or((trimmed, b""));
    // Neither cut nor trimmed, and nothing to fold: PHP keeps the name.
    if trimmed.len() == name.len() && !head.iter().any(|&b| folded(b)) {
        return None;
    }
    let alias: Vec<u8> = head
        .iter()
        .map(|&b| if folded(b) { b'_' } else { b })
        .chain(tail.iter().copied())
        .collect();
    (!alias.is_empty()).then_some(alias)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(uri: &str) -> RequestTarget<'_> {
        connect_or_get("GET", uri)
    }

    fn connect_or_get<'request>(method: &str, uri: &'request str) -> RequestTarget<'request> {
        RequestTarget::parse(method.as_bytes(), uri.as_bytes())
    }

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    /// (`REQUEST_URI`, `REQUEST_FILENAME`, `REQUEST_BASENAME`, `URI_PARSE_ERROR`).
    fn fields(t: &RequestTarget<'_>) -> (String, String, String, bool) {
        (
            text(&t.request_uri),
            text(&t.path),
            text(&t.basename()),
            t.parse_error,
        )
    }

    /// `coraza v3.9.0:internal/corazawaf/transaction_test.go:2673-2747` `TestRequestFilename`: (target,
    /// `REQUEST_FILENAME`).
    #[test]
    fn filename_follows_coraza_test_request_filename() {
        for (uri, filename) in [
            ("/foo", "/foo"),
            ("/foo?bar=baz", "/foo"),
            ("/foo?bar=baz#qux", "/foo"),
            ("/foo/bar", "/foo/bar"),
            ("//foo/bar", "//foo/bar"),
            ("///foo/bar", "///foo/bar"),
            ("/foo%zz?a=b", "/foo%zz"),
            ("/foo%20bar", "/foo bar"),
            ("/foo/bar/", "/foo/bar/"),
            ("//foo//bar", "//foo//bar"),
        ] {
            assert_eq!(text(&target(uri).path), filename, "{uri}");
        }
    }

    /// The same test file: `/foo%zz` cannot be unescaped, so Go fails and the fallback runs.
    #[test]
    fn a_bad_escape_is_a_parse_error() {
        assert!(target("/foo%zz?a=b").parse_error);
        assert!(!target("/foo%20bar").parse_error);
    }

    /// `uri_parse_error_test.go`: `"/bad\x00uri?a=1"` gives `"1"`, `"/perfectly/fine?a=1"` gives `"0"`.
    #[test]
    fn a_control_byte_is_a_parse_error() {
        assert!(target("/bad\0uri?a=1").parse_error);
        assert!(!target("/perfectly/fine?a=1").parse_error);
        // A space is no control byte (`stringContainsCTLByte`: below `0x20`, or `0x7f`).
        assert!(!target("/a b?c d").parse_error);
    }

    /// `coraza v3.9.0:internal/corazawaf/transaction_test.go:2753-2770` `TestProcessURIFallbackOnParseError`: the
    /// query survives the fallback, and so does the NUL in it.
    #[test]
    fn the_fallback_splits_at_the_first_question_mark() {
        let t = target("/search?q=ATTACK_HERE_XYZ\0&y=1");
        assert!(t.parse_error);
        assert_eq!(&*t.request_uri, b"/search?q=ATTACK_HERE_XYZ\0&y=1");
        assert_eq!(&*t.path, b"/search");
        assert_eq!(t.query, b"q=ATTACK_HERE_XYZ\0&y=1");
        let pairs = QueryPairs::parse(t.query, NonZeroUsize::new(1000).expect("a non-zero limit"));
        assert_eq!(
            pairs.pairs.first().map(|(k, v)| (&**k, &**v)),
            Some((&b"q"[..], &b"ATTACK_HERE_XYZ\0"[..]))
        );
    }

    /// `coraza v3.9.0:internal/corazawaf/transaction_test.go:2011-2038` `TestTxProcessURI`: an absolute-form target
    /// loses its scheme and authority.
    #[test]
    fn an_absolute_form_target_keeps_its_path_and_query() {
        let t = target("http://example.com/path/to/file.html?query=string&other=value");
        assert!(!t.parse_error);
        assert_eq!(
            text(&t.request_uri),
            "/path/to/file.html?query=string&other=value"
        );
        assert_eq!(text(&t.basename()), "file.html");
        assert_eq!(text(t.query), "query=string&other=value");
    }

    /// `coraza v3.9.0:internal/corazawaf/transaction_test.go:3024-3055`
    /// `TestProcessURIRequestURIHasNoSchemeOrHost`: (target, `REQUEST_URI`).
    #[test]
    fn request_uri_has_no_scheme_or_host() {
        for (uri, request_uri) in [
            ("/a/b?x=1", "/a/b?x=1"),
            ("http://example.com/a/b?x=1", "/a/b?x=1"),
            ("https://user:pw@example.com:8443/a?x=1", "/a?x=1"),
            ("http://example.com", "/"),
            ("http://example.com?x=1", "/?x=1"),
            ("http:/admin?x=1", "/admin?x=1"),
            ("http://u%2Fx@example.com/p?y=%41", "/p?y=A"),
            ("http://example.com/a\0b?x=1", "/a\0b?x=1"),
        ] {
            assert_eq!(text(&target(uri).request_uri), request_uri, "{uri:?}");
        }
    }

    /// `coraza v3.9.0:internal/corazawaf/uri_opaque_test.go` `TestProcessURIOpaqueAndEmptyPath`.
    #[test]
    fn opaque_connect_and_empty_paths_follow_coraza() {
        let row = |uri: &str, filename: &str, basename: &str, flag| {
            (
                uri.to_owned(),
                filename.to_owned(),
                basename.to_owned(),
                flag,
            )
        };
        for (method, uri, expected) in [
            (
                "GET",
                "x:http://shop.example/.git/c%6fnfig?a=b",
                row(
                    "http://shop.example/.git/config?a=b",
                    "http://shop.example/.git/config",
                    "config",
                    true,
                ),
            ),
            (
                "GET",
                "x:.git/config",
                row(".git/config", ".git/config", "config", true),
            ),
            ("GET", "x:a%41%zz", row("aA%zz", "aA%zz", "aA%zz", true)),
            (
                "connect",
                "x:.git/config",
                row(".git/config", ".git/config", "config", true),
            ),
            (
                "CONNECT",
                "127.0.0.1:443",
                row("127.0.0.1:443", "", "", false),
            ),
            ("CONNECT", "a b:443", row("a b:443", "", "", true)),
            ("CONNECT", "", row("", "", "", true)),
            ("CONNECT", ":", row(":", "", "", true)),
            ("CONNECT", "@", row("@", "", "", true)),
            (
                "CONNECT",
                "shop.example:443?x=1",
                row("/?x=1", "/", "/", false),
            ),
            (
                "CONNECT",
                "shop.example:443/admin?x=1",
                row("/admin?x=1", "/admin", "admin", false),
            ),
            ("GET", "http:", row("/", "/", "/", false)),
            (
                "GET",
                "http://example.com?bar=baz",
                row("/?bar=baz", "/", "/", false),
            ),
            ("GET", "x:?bar=baz", row("/?bar=baz", "/", "/", false)),
            (
                "GET",
                "/foo?bar=baz",
                row("/foo?bar=baz", "/foo", "foo", false),
            ),
        ] {
            let t = connect_or_get(method, uri);
            assert_eq!(fields(&t), expected, "{method} {uri:?}");
        }
    }

    /// A `CONNECT` target that starts with `/` is read as any other; one with a path is read as `http://` and the
    /// target, so its authority is checked too.
    #[test]
    fn a_connect_target_is_read_as_go_reads_it() {
        assert_eq!(
            fields(&connect_or_get("CONNECT", "/a%41?x=1")),
            ("/aA?x=1".into(), "/aA".into(), "aA".into(), false)
        );
        assert!(connect_or_get("CONNECT", "a b:443/x").parse_error);
        assert!(!connect_or_get("CONNECT", "[::1]:443").parse_error);
        assert!(connect_or_get("CONNECT", "h:port").parse_error);
        // Go's `Hostname`: empty before a port, never for an IP literal, whose brackets and port it drops.
        assert!(connect_or_get("CONNECT", ":443").parse_error);
        assert!(connect_or_get("CONNECT", "user@:443").parse_error);
        assert!(!connect_or_get("CONNECT", "h:").parse_error);
        assert!(!connect_or_get("CONNECT", "[::1]").parse_error);
        assert!(!connect_or_get("CONNECT", "user@[::1]:").parse_error);
    }

    /// `coraza v3.9.0:internal/url/url_test.go:143-162` `TestPercentDecode`, through the target.
    #[test]
    fn request_uri_and_filename_are_percent_decoded_once() {
        for (uri, request_uri) in [
            ("/plain/path?x=1", "/plain/path?x=1"),
            ("/a%2Fb%2fc%41", "/a/b/cA"),
            ("/f%41+b.php?q=a+b", "/fA+b.php?q=a+b"),
            ("/%2526", "/%26"),
            ("/%zz/%u0041/%4", "/%zz/%u0041/%4"),
        ] {
            assert_eq!(text(&target(uri).request_uri), request_uri, "{uri}");
        }
        // `testing/engine/request_uri.go`: the query stays as sent.
        let t = target("/d%20x/f%41+b.php?q=%41+b&r=%2526&s=%zz");
        assert_eq!(
            fields(&t),
            (
                "/d x/fA+b.php?q=A+b&r=%26&s=%zz".into(),
                "/d x/fA+b.php".into(),
                "fA+b.php".into(),
                false
            )
        );
        assert_eq!(text(t.query), "q=%41+b&r=%2526&s=%zz");
        let t = target("/a%zz/b%41.php?q=%41");
        assert_eq!(text(&t.request_uri), "/a%zz/bA.php?q=A");
        assert_eq!(text(&t.path), "/a%zz/bA.php");
    }

    /// `coraza v3.9.0:internal/url/url.go:181-197` `StripRawFragment` and `testing/engine/uri_fragment.go`: a raw
    /// `#` is flagged; before the query it drops the rest of the path, in the query it stays.
    #[test]
    fn a_raw_fragment_is_flagged() {
        let t = target("/search?lang=en#&q=ATTACK");
        assert!(t.parse_error);
        assert_eq!(text(t.query), "lang=en#&q=ATTACK");
        assert_eq!(text(&t.request_uri), "/search?lang=en#&q=ATTACK");
        let t = target("/search#x?q=ATTACK");
        assert!(t.parse_error);
        assert_eq!(text(&t.path), "/search");
        assert_eq!(text(&t.request_uri), "/search?q=ATTACK");
        assert_eq!(text(t.query), "q=ATTACK");
        let t = target("/a/b#frag");
        assert!(t.parse_error);
        assert_eq!(text(&t.request_uri), "/a/b");
        assert!(!target("/search?lang=en&q=ATTACK").parse_error);
    }

    /// Go 1.26.1 `net/url/url.go:512-636`, `parseAuthority` and `parseHost`: an absolute-form target whose
    /// authority Go refuses is a parse error.
    #[test]
    fn the_authority_is_checked_as_go_checks_it() {
        for uri in [
            "http://a b/x",
            "http://[::1/x",
            "http://h:p/x",
            "http://h:1:2/",
            "http://[1.2.3.4]/",
            "http://[fe80::1%25]/",
            // Before the zone, an escaped ASCII byte is refused, as in a host.
            "http://[fe8%30::1%25en0]/",
            "http://u%zz@h/",
            "http://u^@h/",
            "http://h%41/",
            "http://a[b]/",
            "http://[::1]x/",
        ] {
            assert!(target(uri).parse_error, "{uri}");
        }
        for uri in [
            "postgres://a:1,b:2/x",
            "http://[fe80::1%25en0]:80/",
            // A zone may escape what a host may not: `%20`, and an ASCII byte a host keeps as it is.
            "http://[fe80::1%25en%200]/",
            "http://[fe80::1%25en%41]/",
            "http://[::ffff:1.2.3.4]/",
            "http://h%C3%A9/",
            "http://u:p@h:/",
            "http://@h/",
        ] {
            assert!(!target(uri).parse_error, "{uri}");
        }
    }

    #[test]
    fn the_common_target_is_not_copied() {
        assert!(matches!(target("/a/b?c=d").request_uri, Cow::Borrowed(_)));
        assert!(matches!(target("/a/b").path, Cow::Borrowed(_)));
        assert!(matches!(
            target("http://h/a?b").request_uri,
            Cow::Borrowed(b"/a?b")
        ));
        assert!(matches!(target("/a%20b").request_uri, Cow::Owned(_)));
    }

    #[test]
    fn go_rejects_what_is_not_a_request_target() {
        for uri in ["", "foo", ":foo", "foo bar", "?x", "*?x"] {
            assert!(target(uri).parse_error, "{uri:?}");
        }
        let star = target("*");
        assert!(!star.parse_error);
        assert_eq!(text(&star.path), "*");
    }

    /// `ProcessURI`: `offset != -1 && len(path) > offset+1`, separators `/` and `\`.
    #[test]
    fn basename_edge_cases() {
        for (uri, basename) in [
            ("/foo/bar.php", "bar.php"),
            ("/foo/", "/foo/"),
            ("/", "/"),
            ("/foo", "foo"),
            ("/a\\b.txt", "b.txt"),
            ("//foo//bar", "bar"),
            ("/a/b/?x=/y", "/a/b/"),
            ("mailto:x", "x"),
        ] {
            assert_eq!(text(&target(uri).basename()), basename, "{uri}");
        }
    }

    /// `coraza v3.9.0:internal/url/url_test.go:123-133` `queryUnescapePayloads`; the `%4` and `%41` rows are not
    /// Coraza's and were added here: a truncated escape stays, and a complete one decodes.
    #[test]
    fn query_unescape_follows_coraza() {
        for (input, output) in [
            ("sample", "sample"),
            ("s%20ample", "s ample"),
            ("s+ample", "s ample"),
            ("s%2fample", "s/ample"),
            ("s% ample", "s% ample"),
            ("s%ssample", "s%ssample"),
            ("s%00ample", "s\0ample"),
            ("%7B%%7d", "{%}"),
            ("%7B+%+%7d", "{ % }"),
            ("%4", "%4"),
            ("%41", "A"),
        ] {
            assert_eq!(
                text(&unescape(input.as_bytes(), Decoding::Form)),
                output,
                "{input}"
            );
        }
        assert!(matches!(
            unescape(b"plain", Decoding::Form),
            Cow::Borrowed(_)
        ));
        assert_eq!(text(&unescape(b"a+%41", Decoding::Percent)), "a+A");
    }

    /// `url_test.go` `TestParseQueryOrdered`, including the limit cases.
    #[test]
    fn query_pairs_follow_coraza() {
        let pairs = |query: &str, limit: usize| {
            let limit = NonZeroUsize::new(limit).expect("a non-zero limit");
            let parsed = QueryPairs::parse(query.as_bytes(), limit);
            let list: Vec<String> = parsed
                .pairs
                .iter()
                .map(|(k, v)| format!("{}={}", text(k), text(v)))
                .collect();
            (list, parsed.truncated)
        };
        assert_eq!(
            pairs("a=1&b=2&c=3", 1000),
            (vec!["a=1".into(), "b=2".into(), "c=3".into()], false)
        );
        assert_eq!(
            pairs("a=1&b=2&c=3&d=4", 2),
            (vec!["a=1".into(), "b=2".into()], true)
        );
        assert_eq!(
            pairs("a=1&b=2&&", 2),
            (vec!["a=1".into(), "b=2".into()], false)
        );
        // Splits at the first `=`, decodes both halves, keeps a key without value and an empty key.
        assert_eq!(
            pairs("a=b=c&k&=v&x+y=%41", 1000),
            (
                vec!["a=b=c".into(), "k=".into(), "=v".into(), "x y=A".into()],
                false
            )
        );
        assert_eq!(pairs("", 1000), (vec![], false));
    }

    /// `coraza v3.9.0:internal/url/phpname_test.go` `TestPHPName`; `None` where `PHPName` gives the name itself or
    /// `""`.
    #[test]
    fn php_name_follows_coraza() {
        let php = |name: &[u8]| php_name(name).map(|alias| text(&alias));
        for (name, alias) in [
            (&b"user_id"[..], None),
            (b"user.id", Some("user_id")),
            (b"user id", Some("user_id")),
            (b"  user.id", Some("user_id")),
            (b"user[id", Some("user_id")),
            (b"user[id]", None),
            (b"a.b[c.d]", Some("a_b[c.d]")),
            (b"[id]", None),
            (b"id\0x", Some("id")),
            (b"", None),
            // Beyond Coraza's table: only leading spaces go, a name PHP empties has no alias.
            (b"  id", Some("id")),
            (b"id ", Some("id_")),
            (b"   ", None),
            (b"\0id", None),
            (b"a[b[c", Some("a_b_c")),
            (b"[id", None),
        ] {
            assert_eq!(php(name), alias.map(str::to_owned), "{}", text(name));
        }
    }
}
