//! The request target: `REQUEST_URI`, `REQUEST_FILENAME`, `REQUEST_BASENAME`, `QUERY_STRING` and the query's pairs.
//!
//! Behaviour follows `coraza 4e7f9751:internal/corazawaf/transaction.go:861-913` (`ProcessURI`; behaviour only,
//! D24), which hands the target to Go's `url.ParseRequestURI` and falls back to a split on the first `?` when that
//! fails. Go 1.26.1 is the reference for the parser (`net/url/url.go`: `parse` with `viaRequest`, `getScheme`,
//! `setPath`, `EscapedPath`, `String`); D55 says the engine follows that version.
//!
//! # What is not ported
//!
//! Go validates and re-escapes the authority of an absolute-form target (`http://host/path`, `parseAuthority`).
//! This module keeps the authority as it came, and checks nothing in it. The CRS does not read an authority; the
//! difference shows only in `REQUEST_URI` of a request with a malformed authority (D57), and HAProxy sends the path, never the authority (D110).

use std::borrow::Cow;

/// What a request target gave: the values of four variables.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct RequestTarget<'a> {
    /// `REQUEST_URI`: the target without its fragment, as Go prints the parsed URL (`url.String()`), or the target
    /// itself when Go could not parse it.
    pub(super) request_uri: Cow<'a, [u8]>,
    /// `REQUEST_FILENAME`: the decoded path, or the part before the first `?` when Go could not parse the target.
    pub(super) path: Cow<'a, [u8]>,
    /// `QUERY_STRING`: what follows the first `?`, still encoded.
    pub(super) query: &'a [u8],
    /// `URI_PARSE_ERROR`: Go could not parse the target.
    pub(super) parse_error: bool,
}

impl<'a> RequestTarget<'a> {
    /// Splits a request target, as `ProcessURI` does.
    pub(super) fn parse(uri: &'a [u8]) -> Self {
        // `strings.Index(uri, "#")`: the fragment goes before anything else reads the target.
        let uri = cut(uri, b'#').map_or(uri, |(before, _)| before);
        parse_request_uri(uri).unwrap_or_else(|| {
            let (path, query) = cut(uri, b'?').unwrap_or((uri, b""));
            Self {
                request_uri: Cow::Borrowed(uri),
                path: Cow::Borrowed(path),
                query,
                parse_error: true,
            }
        })
    }

    /// `REQUEST_BASENAME`: what follows the last `/` or `\`, or the whole path when nothing follows it
    /// (`/foo/` gives `/foo/`), as `ProcessURI` does.
    pub(super) fn basename(&self) -> Cow<'a, [u8]> {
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

/// Go's `url.ParseRequestURI`, and `String()` of its result; `None` is an error.
fn parse_request_uri(uri: &[u8]) -> Option<RequestTarget<'_>> {
    // `parse`: a control byte is an error, and so is an empty target.
    if uri.is_empty() || uri.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return None;
    }
    if uri == b"*" {
        return Some(RequestTarget {
            request_uri: Cow::Borrowed(uri),
            path: Cow::Borrowed(uri),
            query: b"",
            parse_error: false,
        });
    }
    let (scheme, rest) = split_scheme(uri)?;
    // `ForceQuery`: a lone trailing `?` is kept by `String()` although the query is empty.
    let (rest, query, force_query) =
        if let Some(head) = rest.strip_suffix(b"?").filter(|head| !head.contains(&b'?')) {
            (head, &b""[..], true)
        } else {
            let (before, after) = cut(rest, b'?').unwrap_or((rest, b""));
            (before, after, false)
        };
    if !rest.starts_with(b"/") {
        // Opaque (`mailto:x`) with a scheme; an error without one, since `viaRequest` allows only origin-form.
        if scheme.is_empty() {
            return None;
        }
        let mut out = lowered_scheme(scheme);
        out.extend_from_slice(rest);
        append_query(&mut out, query, force_query);
        return Some(RequestTarget {
            request_uri: Cow::Owned(out),
            path: Cow::Borrowed(b""),
            query,
            parse_error: false,
        });
    }
    let hierarchical = !scheme.is_empty() && rest.starts_with(b"//");
    let (authority, raw_path) = if hierarchical {
        let after_slashes = rest.get(2..)?;
        let end = after_slashes
            .iter()
            .position(|&b| b == b'/')
            .unwrap_or(after_slashes.len());
        after_slashes.split_at_checked(end)?
    } else {
        (&b""[..], rest)
    };
    let path = unescape(raw_path, Mode::Path)?;
    // `EscapedPath`: the path as sent when it is a valid encoding, else the decoded path escaped again.
    let escaped = if valid_encoded(raw_path) {
        Cow::Borrowed(raw_path)
    } else {
        Cow::Owned(escape_path(&path))
    };
    let request_uri = if scheme.is_empty() && matches!(escaped, Cow::Borrowed(_)) {
        // The common case: `String()` gives the target back.
        Cow::Borrowed(uri)
    } else {
        let mut out = if scheme.is_empty() {
            Vec::new()
        } else {
            lowered_scheme(scheme)
        };
        if hierarchical && !(authority.is_empty() && raw_path.is_empty()) {
            out.extend_from_slice(b"//");
            out.extend_from_slice(authority);
        }
        out.extend_from_slice(&escaped);
        append_query(&mut out, query, force_query);
        Cow::Owned(out)
    };
    Some(RequestTarget {
        request_uri,
        path,
        query,
        parse_error: false,
    })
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

fn lowered_scheme(scheme: &[u8]) -> Vec<u8> {
    let mut out = scheme.to_ascii_lowercase();
    out.push(b':');
    out
}

fn append_query(out: &mut Vec<u8>, query: &[u8], force_query: bool) {
    if force_query || !query.is_empty() {
        out.push(b'?');
        out.extend_from_slice(query);
    }
}

/// `strings.Cut` on one byte.
fn cut(bytes: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = bytes.iter().position(|&b| b == separator)?;
    let (before, from_separator) = bytes.split_at_checked(at)?;
    let (_, after) = from_separator.split_first()?;
    Some((before, after))
}

/// `shouldEscape(c, encodePath)`, `net/url/gen_encoding_table.go`.
fn should_escape_in_path(byte: u8) -> bool {
    !(byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'-' | b'_'
                | b'.'
                | b'~'
                | b'$'
                | b'&'
                | b'+'
                | b','
                | b'/'
                | b':'
                | b';'
                | b'='
                | b'@'
        ))
}

/// `validEncoded(s, encodePath)`: no byte that must be escaped, bar the few Go leaves alone.
fn valid_encoded(path: &[u8]) -> bool {
    path.iter().all(|&byte| {
        matches!(byte, b'!' | b'\'' | b'(' | b')' | b'*' | b'[' | b']' | b'%')
            || !should_escape_in_path(byte)
    })
}

/// `escape(s, encodePath)`.
fn escape_path(decoded: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(decoded.len());
    for &byte in decoded {
        if should_escape_in_path(byte) {
            out.extend(format!("%{byte:02X}").bytes());
        } else {
            out.push(byte);
        }
    }
    out
}

/// How [`unescape`] treats what it cannot decode.
#[derive(Clone, Copy)]
enum Mode {
    /// Go's `unescape(s, encodePath)`: `+` stays, and a `%` without two hex digits is an error.
    Path,
    /// Coraza's `queryUnescape` (`coraza 4e7f9751:internal/url/url.go:100-135`): `+` is a space, and a `%` without
    /// two hex digits stays as it is. It never fails.
    Query,
}

fn hex_pair(high: u8, low: u8) -> Option<u8> {
    let high = char::from(high).to_digit(16)?;
    let low = char::from(low).to_digit(16)?;
    u8::try_from(high.checked_mul(16)?.checked_add(low)?).ok()
}

/// Decodes `%XX` (and `+` in query mode); borrows the input when there is nothing to decode.
fn unescape(input: &[u8], mode: Mode) -> Option<Cow<'_, [u8]>> {
    let plus = matches!(mode, Mode::Query);
    if !input.iter().any(|&b| b == b'%' || (plus && b == b'+')) {
        return Some(Cow::Borrowed(input));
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
                match decoded {
                    Some(byte) => {
                        out.push(byte);
                        rest = tail.get(2..).unwrap_or_default();
                    }
                    None if plus => out.push(b'%'),
                    None => return None,
                }
            }
            other => out.push(other),
        }
    }
    Some(Cow::Owned(out))
}

/// A decoded key and value.
type Pair<'a> = (Cow<'a, [u8]>, Cow<'a, [u8]>);

/// The key/value pairs of a query string, in order, and whether the limit cut the list short.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct QueryPairs<'a> {
    pub(super) pairs: Vec<Pair<'a>>,
    pub(super) truncated: bool,
}

impl<'a> QueryPairs<'a> {
    /// `ParseQueryOrdered(query, '&', limit)`, `coraza 4e7f9751:internal/url/url.go:36-66`: an empty piece is
    /// skipped before the limit is checked, so a trailing `&` never reports truncation; a piece splits at its first
    /// `=`; both halves go through the non-strict decoding.
    pub(super) fn parse(query: &'a [u8], limit: usize) -> Self {
        let mut found = Self::default();
        for piece in query
            .split(|&b| b == b'&')
            .filter(|piece| !piece.is_empty())
        {
            if limit > 0 && found.pairs.len() >= limit {
                found.truncated = true;
                break;
            }
            let (key, value) = cut(piece, b'=').unwrap_or((piece, b""));
            found.pairs.push((
                unescape(key, Mode::Query).unwrap_or(Cow::Borrowed(key)),
                unescape(value, Mode::Query).unwrap_or(Cow::Borrowed(value)),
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
        RequestTarget::parse(uri.as_bytes())
    }

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    /// `coraza 4e7f9751:internal/corazawaf/transaction_test.go` `TestRequestFilename`: (target, `REQUEST_FILENAME`).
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
    }

    /// `TestProcessURIFallbackOnParseError`: the query survives the fallback, and so does the NUL in it.
    #[test]
    fn the_fallback_splits_at_the_first_question_mark() {
        let t = target("/search?q=ATTACK_HERE_XYZ\0&y=1");
        assert!(t.parse_error);
        assert_eq!(&*t.request_uri, b"/search?q=ATTACK_HERE_XYZ\0&y=1");
        assert_eq!(&*t.path, b"/search");
        assert_eq!(t.query, b"q=ATTACK_HERE_XYZ\0&y=1");
        let pairs = QueryPairs::parse(t.query, 1000);
        assert_eq!(
            pairs.pairs.first().map(|(k, v)| (&**k, &**v)),
            Some((&b"q"[..], &b"ATTACK_HERE_XYZ\0"[..]))
        );
    }

    /// `TestTxProcessURI`: an absolute-form target keeps its `REQUEST_URI`, and the basename is the last segment.
    #[test]
    fn an_absolute_form_target_is_printed_back() {
        let t = target("http://example.com/path/to/file.html?query=string&other=value");
        assert!(!t.parse_error);
        assert_eq!(
            text(&t.request_uri),
            "http://example.com/path/to/file.html?query=string&other=value"
        );
        assert_eq!(text(&t.basename()), "file.html");
        assert_eq!(text(t.query), "query=string&other=value");
    }

    #[test]
    fn go_prints_a_target_in_its_escaped_form() {
        // Go: Path " " is escaped again by `String()`; a valid encoding is kept as sent.
        assert_eq!(
            text(&target("/foo%20bar?x=1").request_uri),
            "/foo%20bar?x=1"
        );
        assert_eq!(text(&target("/a b").request_uri), "/a%20b");
        assert_eq!(text(&target("/a%2fb").request_uri), "/a%2fb");
        // `ForceQuery`.
        assert_eq!(text(&target("/foo?").request_uri), "/foo?");
        // The scheme is lowercased; an opaque target has no path.
        assert_eq!(text(&target("HTTP://h/p").request_uri), "http://h/p");
        let mail = target("mailto:a@b?x=1");
        assert_eq!(text(&mail.request_uri), "mailto:a@b?x=1");
        assert!(mail.path.is_empty());
    }

    #[test]
    fn the_common_target_is_not_copied() {
        assert!(matches!(target("/a/b?c=d").request_uri, Cow::Borrowed(_)));
        assert!(matches!(target("/a/b").path, Cow::Borrowed(_)));
        assert!(matches!(target("/a b").request_uri, Cow::Owned(_)));
    }

    #[test]
    fn go_rejects_what_is_not_a_request_target() {
        for uri in ["", "foo", ":foo", "foo bar"] {
            assert!(target(uri).parse_error, "{uri:?}");
        }
        assert!(!target("*").parse_error);
    }

    #[test]
    fn the_fragment_is_dropped_first() {
        let t = target("/a?b=1#frag?c=2");
        assert_eq!(text(&t.request_uri), "/a?b=1");
        assert_eq!(text(t.query), "b=1");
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
        ] {
            assert_eq!(text(&target(uri).basename()), basename, "{uri}");
        }
        assert_eq!(text(&target("mailto:x").basename()), "");
    }

    /// `internal/url/url_test.go:123-133` `queryUnescapePayloads` (the first eight rows); the `%4` and `%41` rows are
    /// not Coraza's and were added here: a truncated escape stays, and a complete one decodes.
    #[test]
    fn query_unescape_follows_coraza() {
        for (input, output) in [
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
            let got = unescape(input.as_bytes(), Mode::Query);
            assert_eq!(got.as_deref().map(text), Some(output.to_owned()), "{input}");
        }
        assert!(matches!(
            unescape(b"plain", Mode::Query),
            Some(Cow::Borrowed(_))
        ));
    }

    /// `url_test.go` `TestParseQueryOrdered`, including the limit cases.
    #[test]
    fn query_pairs_follow_coraza() {
        let pairs = |query: &str, limit| {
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
