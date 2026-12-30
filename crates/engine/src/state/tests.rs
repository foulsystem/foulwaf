// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The collections end to end: what the fill methods store, and what a compiled target selects from it.
//!
//! The expectations that come from Coraza cite its tests or its source (`coraza v3.9.0:path`); the ones that come
//! from D7 say so.

use regex::bytes::Regex;

use super::*;
use crate::compile::ir::{RegexId, Selector, Target};
use matched::Key;
use select::Text;

fn limit(n: usize) -> NonZeroUsize {
    NonZeroUsize::new(n).expect("a non-zero limit")
}

fn connection() -> Connection {
    Connection {
        client_addr: "192.0.2.1".parse().expect("an address"),
    }
}

fn target(variable: Variable) -> Target {
    Target {
        variable,
        count: false,
        selector: None,
        exceptions: Box::new([]),
    }
}

fn keyed(variable: Variable, key: &str) -> Target {
    Target {
        selector: Some(Selector::Key(key.into())),
        ..target(variable)
    }
}

/// `variable:/regex/`, with the regex at index 0 of the table the test passes.
fn matching(variable: Variable) -> Target {
    Target {
        selector: Some(Selector::Regex(RegexId(0))),
        ..target(variable)
    }
}

fn without(mut target: Target, key: &str) -> Target {
    target.exceptions = Box::new([Selector::Key(key.into())]);
    target
}

fn counted(mut target: Target) -> Target {
    target.count = true;
    target
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// What `target` selects, as (key, value) text.
fn select(c: &Collections<'_>, target: &Target, regexes: &[Regex]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    c.select(target, regexes, &mut out);
    out.iter()
        .map(|s| (text(s.key.bytes()), text(s.value.bytes())))
        .collect()
}

fn values(c: &Collections<'_>, target: &Target) -> Vec<String> {
    select(c, target, &[]).into_iter().map(|(_, v)| v).collect()
}

fn one(c: &Collections<'_>, variable: Variable) -> String {
    let mut found = values(c, &target(variable));
    assert_eq!(found.len(), 1, "{variable:?} has one value");
    found.remove(0)
}

/// No value.
const NONE: [(String, String); 0] = [];

fn pair(key: &str, value: &str) -> (String, String) {
    (key.to_owned(), value.to_owned())
}

// --- request line ---

#[test]
fn request_line_fills_the_scalars() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/dir/fil%65.php#frag?a=1", b"HTTP/1.1");
    assert_eq!(one(&c, Variable::RequestMethod), "GET");
    assert_eq!(one(&c, Variable::RequestProtocol), "HTTP/1.1");
    // `ProcessURI` sets the raw URI before it strips the fragment.
    assert_eq!(one(&c, Variable::RequestUriRaw), "/dir/fil%65.php#frag?a=1");
    assert_eq!(
        one(&c, Variable::RequestLine),
        "GET /dir/fil%65.php#frag?a=1 HTTP/1.1"
    );
    assert_eq!(one(&c, Variable::RequestUri), "/dir/file.php?a=1");
    assert_eq!(one(&c, Variable::RequestFilename), "/dir/file.php");
    assert_eq!(one(&c, Variable::RequestBasename), "file.php");
    assert_eq!(one(&c, Variable::QueryString), "a=1");
    assert_eq!(one(&c, Variable::UriParseError), "1");
    assert_eq!(one(&c, Variable::RemoteAddr), "192.0.2.1");
}

/// `fmt.Sprintf("%s %s %s", ...)` with an empty protocol (`coraza v3.9.0:internal/corazawaf/transaction.go:995`).
#[test]
fn an_empty_protocol_leaves_a_trailing_space_in_the_request_line() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/", b"");
    assert_eq!(one(&c, Variable::RequestLine), "GET / ");
}

/// `TestTxProcessURI`: an absolute-form target loses its scheme and authority; two arguments, the basename of the
/// path.
#[test]
fn an_absolute_form_target_fills_the_arguments() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(
        b"GET",
        b"http://example.com/path/to/file.html?query=string&other=value",
        b"HTTP/1.1",
    );
    assert_eq!(
        one(&c, Variable::RequestUri),
        "/path/to/file.html?query=string&other=value"
    );
    assert_eq!(one(&c, Variable::RequestBasename), "file.html");
    assert_eq!(one(&c, Variable::QueryString), "query=string&other=value");
    assert_eq!(
        select(&c, &target(Variable::ArgsGet), &[]),
        [pair("query", "string"), pair("other", "value")]
    );
}

/// `uri_parse_error_test.go` and `TestProcessURIFallbackOnParseError`: the flag, and the fallback split.
#[test]
fn uri_parse_error_is_set_and_the_query_survives() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/search?q=ATTACK_HERE_XYZ\0&y=1", b"HTTP/1.1");
    assert_eq!(one(&c, Variable::UriParseError), "1");
    assert_eq!(one(&c, Variable::QueryString), "q=ATTACK_HERE_XYZ\0&y=1");
    assert_eq!(
        select(&c, &target(Variable::ArgsGet), &[]),
        [pair("q", "ATTACK_HERE_XYZ\0"), pair("y", "1")]
    );
    assert_eq!(
        one(&c, Variable::RequestUriRaw),
        "/search?q=ATTACK_HERE_XYZ\0&y=1"
    );
    assert_eq!(one(&c, Variable::RequestFilename), "/search");
    assert_eq!(one(&c, Variable::RequestBasename), "search");
}

#[test]
fn a_clean_target_is_not_copied() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/a/b.php?x=1", b"HTTP/1.1");
    for variable in [
        Variable::RequestUri,
        Variable::RequestFilename,
        Variable::RequestBasename,
        Variable::QueryString,
        Variable::RequestMethod,
    ] {
        let mut out = Vec::new();
        let t = target(variable);
        c.select(&t, &[], &mut out);
        assert!(
            matches!(out.first().map(|s| &s.value), Some(Text::Lasting(_))),
            "{variable:?}"
        );
    }
    let mut out = Vec::new();
    let t = target(Variable::ArgsGet);
    c.select(&t, &[], &mut out);
    assert!(matches!(
        out.first().map(|s| &s.value),
        Some(Text::Lasting(_))
    ));
}

// --- arguments ---

/// D141: the values of a key sit together, at the key's first arrival, as `Map.FindAll` lists them
/// (`coraza v3.9.0:internal/collections/map.go:192-215`).
#[test]
fn arguments_group_a_keys_values_at_its_first_arrival_and_decode_values() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/?a=1&b=%41+c&a=2&A=3&=4&k", b"HTTP/1.1");
    assert_eq!(
        select(&c, &target(Variable::ArgsGet), &[]),
        [
            pair("a", "1"),
            pair("a", "2"),
            pair("A", "3"),
            pair("b", "A c"),
            pair("", "4"),
            pair("k", ""),
        ]
    );
    // ARGS is GET, then POST.
    assert_eq!(
        select(&c, &target(Variable::Args), &[]),
        select(&c, &target(Variable::ArgsGet), &[])
    );
}

/// D7: ARGS keys are lowercased at insert, so a lowercase selector finds every spelling. Coraza's `ARGS` is
/// case-sensitive (`docs/TODECIDE.md`); D7 decides, and the keys of `ARGS_NAMES` keep their spelling.
#[test]
fn argument_lookup_ignores_case_and_names_keep_it() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/?Foo=1&foo=2&bar=3", b"HTTP/1.1");
    assert_eq!(
        select(&c, &keyed(Variable::Args, "foo"), &[]),
        [pair("Foo", "1"), pair("foo", "2")]
    );
    assert_eq!(
        select(&c, &target(Variable::ArgsNames), &[]),
        [pair("Foo", "Foo"), pair("foo", "foo"), pair("bar", "bar")]
    );
    assert_eq!(
        select(&c, &keyed(Variable::ArgsGetNames, "foo"), &[]),
        [pair("Foo", "Foo"), pair("foo", "foo")]
    );
}

#[test]
fn args_is_the_union_of_get_and_post() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"POST", b"/?q=1", b"HTTP/1.1");
    c.add_post_argument(Cow::Borrowed(b"Body"), Cow::Borrowed(b"2"));
    assert_eq!(
        select(&c, &target(Variable::Args), &[]),
        [pair("q", "1"), pair("Body", "2")]
    );
    assert_eq!(
        select(&c, &target(Variable::ArgsGet), &[]),
        [pair("q", "1")]
    );
    assert_eq!(
        select(&c, &target(Variable::ArgsNames), &[]),
        [pair("q", "q"), pair("Body", "Body")]
    );
    assert_eq!(
        select(&c, &keyed(Variable::Args, "body"), &[]),
        [pair("Body", "2")]
    );
}

/// `ARGS_COMBINED_SIZE` (`coraza v3.9.0:internal/collections/sized.go`): key and value bytes of GET and POST,
/// keys as the request spelled them, whatever the selector.
#[test]
fn args_combined_size_adds_keys_and_values() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"POST", b"/?Ab=12&c=", b"HTTP/1.1");
    c.add_post_argument(Cow::Borrowed(b"x"), Cow::Borrowed(b"yz"));
    assert_eq!(one(&c, Variable::ArgsCombinedSize), "8");
}

/// `ParseQueryOrdered` limit, `transaction.go:909-941`: a GET or POST list stops at the limit and sets
/// `ARGUMENTS_LIMIT_REACHED`; the two lists count separately.
#[test]
fn the_argument_limit_cuts_each_list_and_sets_the_flag() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(2));
    assert_eq!(one(&c, Variable::ArgumentsLimitReached), "0");
    c.request_line(b"POST", b"/?a=1&b=2&c=3", b"HTTP/1.1");
    assert_eq!(
        select(&c, &target(Variable::ArgsGet), &[]),
        [pair("a", "1"), pair("b", "2")]
    );
    assert_eq!(one(&c, Variable::ArgumentsLimitReached), "1");

    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(2));
    c.request_line(b"POST", b"/?a=1&b=2&&", b"HTTP/1.1");
    assert_eq!(
        one(&c, Variable::ArgumentsLimitReached),
        "0",
        "a trailing separator is not a pair"
    );
    c.add_post_argument(Cow::Borrowed(b"p"), Cow::Borrowed(b"1"));
    c.add_post_argument(Cow::Borrowed(b"q"), Cow::Borrowed(b"2"));
    assert_eq!(one(&c, Variable::ArgumentsLimitReached), "0");
    c.add_post_argument(Cow::Borrowed(b"r"), Cow::Borrowed(b"3"));
    assert_eq!(select(&c, &target(Variable::Args), &[]).len(), 4);
    assert_eq!(one(&c, Variable::ArgumentsLimitReached), "1");
}

// --- PHP-name aliases (D124) ---

/// A GET `user.id` and a POST `a b`, aliased `user_id` and `a_b`, with `x[y]`, which PHP keeps.
fn aliased(snap: &Snapshot) -> Collections<'_> {
    let mut c = Collections::new(snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"POST", b"/?user.id=1&x[y]=2", b"HTTP/1.1");
    c.add_post_argument(Cow::Borrowed(b"a b"), Cow::Borrowed(b"3"));
    c
}

/// `coraza v3.9.0:internal/collections/map.go:122-189` and `testing/engine/php_arg_names.go`: a lookup by key or by
/// regex finds an argument under its PHP name too, after the arguments of its list.
#[test]
fn a_key_or_a_regex_finds_an_argument_under_its_php_name() {
    let snap = Snapshot::new();
    let c = aliased(&snap);
    assert_eq!(
        select(&c, &keyed(Variable::Args, "user_id"), &[]),
        [pair("user_id", "1")]
    );
    assert_eq!(
        select(&c, &keyed(Variable::ArgsGet, "user_id"), &[]),
        [pair("user_id", "1")]
    );
    assert_eq!(
        select(&c, &keyed(Variable::Args, "user.id"), &[]),
        [pair("user.id", "1")]
    );
    let any = [Regex::new("").expect("a regex")];
    assert_eq!(
        select(&c, &matching(Variable::Args), &any),
        [
            pair("user.id", "1"),
            pair("x[y]", "2"),
            pair("user_id", "1"),
            pair("a b", "3"),
            pair("a_b", "3"),
        ]
    );
    // An exception by the alias removes the alias only.
    assert_eq!(
        select(&c, &without(matching(Variable::Args), "user_id"), &any),
        [
            pair("user.id", "1"),
            pair("x[y]", "2"),
            pair("a b", "3"),
            pair("a_b", "3"),
        ]
    );
    assert_eq!(
        values(&c, &counted(keyed(Variable::Args, "user_id"))),
        ["1"]
    );
}

/// `coraza v3.9.0:internal/collections/named.go:195-232`: every listing of the names has the aliases, the whole one
/// included.
#[test]
fn the_names_list_the_php_names() {
    let snap = Snapshot::new();
    let c = aliased(&snap);
    assert_eq!(
        values(&c, &target(Variable::ArgsNames)),
        ["user.id", "x[y]", "user_id", "a b", "a_b"]
    );
    assert_eq!(
        values(&c, &target(Variable::ArgsGetNames)),
        ["user.id", "x[y]", "user_id"]
    );
    assert_eq!(values(&c, &keyed(Variable::ArgsNames, "a_b")), ["a_b"]);
    assert_eq!(values(&c, &counted(target(Variable::ArgsNames))), ["5"]);
}

/// `coraza v3.9.0:internal/collections/map.go:31-33, 191-215`: the walk of every value, the count of it, the size
/// and the macro read do not see the aliases.
#[test]
fn the_whole_collection_the_size_and_the_macros_skip_the_php_names() {
    let snap = Snapshot::new();
    let c = aliased(&snap);
    assert_eq!(
        select(&c, &target(Variable::Args), &[]),
        [pair("user.id", "1"), pair("x[y]", "2"), pair("a b", "3")]
    );
    assert_eq!(values(&c, &counted(target(Variable::Args))), ["3"]);
    assert_eq!(one(&c, Variable::ArgsCombinedSize), "17");
    assert_eq!(c.first_value(Variable::Args, Some(b"user_id")), None);
}

/// The alias is the value again, with its identity, so the transform cache serves both (D51); its name is a value
/// of its own.
#[test]
fn an_alias_shares_the_value_identity() {
    let snap = Snapshot::new();
    let c = aliased(&snap);
    let any = [Regex::new("^user").expect("a regex")];
    let ids = |target: &Target| {
        let mut out = Vec::new();
        c.select(target, &any, &mut out);
        out.iter().map(|s| s.id).collect::<Vec<_>>()
    };
    let values = ids(&matching(Variable::Args));
    assert_eq!(values.len(), 2);
    assert_eq!(values.first(), values.get(1));
    let names = ids(&matching(Variable::ArgsNames));
    assert_eq!(names.len(), 2);
    assert_ne!(names.first(), names.get(1));
}

/// The query reaches `ARGS_GET` without a copy when no name needs an alias (D7, D124).
#[test]
fn a_name_php_keeps_costs_no_alias() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/?a=1&b[c]=2", b"HTTP/1.1");
    assert!(
        c.args_get
            .lists(true)
            .into_iter()
            .flatten()
            .all(|entry| matches!(
                entry.name,
                entries::Name::Own {
                    name: Cow::Borrowed(_),
                    ..
                }
            ))
    );
    assert_eq!(c.args_get.lists(true).into_iter().flatten().count(), 2);
}

// --- headers and cookies ---

#[test]
fn headers_keep_duplicates_and_ignore_case_in_lookup() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.add_header(b"Host", b"example.com");
    c.add_header(b"X-Forwarded-For", b"1.1.1.1");
    c.add_header(b"x-forwarded-for", b"2.2.2.2");
    c.add_header(b"", b"ignored");
    assert_eq!(
        select(&c, &keyed(Variable::RequestHeaders, "x-forwarded-for"), &[]),
        [
            pair("X-Forwarded-For", "1.1.1.1"),
            pair("x-forwarded-for", "2.2.2.2")
        ]
    );
    assert_eq!(
        values(&c, &keyed(Variable::RequestHeaders, "host")),
        ["example.com"]
    );
    assert_eq!(select(&c, &target(Variable::RequestHeaders), &[]).len(), 3);
    assert_eq!(
        select(&c, &target(Variable::RequestHeadersNames), &[]),
        [
            pair("Host", "Host"),
            pair("X-Forwarded-For", "X-Forwarded-For"),
            pair("x-forwarded-for", "x-forwarded-for"),
        ]
    );
}

/// `coraza v3.9.0:testing/engine/headers_padding.go`: a value loses the spaces and tabs at its ends, and stays borrowed.
#[test]
fn header_values_are_trimmed_of_spaces_and_tabs() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.add_header(b"User-Agent", b" () { :; }; echo");
    c.add_header(b"X-Role", b"admin\t");
    c.add_header(b"X-Original-URL", b"\t/admin/users");
    assert_eq!(
        select(&c, &target(Variable::RequestHeaders), &[]),
        [
            pair("User-Agent", "() { :; }; echo"),
            pair("X-Role", "admin"),
            pair("X-Original-URL", "/admin/users"),
        ]
    );
    let mut out = Vec::new();
    let headers = target(Variable::RequestHeaders);
    c.select(&headers, &[], &mut out);
    assert!(out.iter().all(|s| matches!(s.value, Text::Lasting(_))));
}

/// `coraza v3.9.0:internal/corazawaf/transaction_repeated_headers_test.go`: a name sent on several lines is also
/// given joined, after the lines, under its first spelling, by key, by regex and whole; not in the count nor the
/// names, and an exception removes it too. Names come in the order they were first sent, the lines of a name together
/// (D141).
#[test]
fn repeated_header_lines_are_also_given_joined() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.add_header(b"X-B", b"b /*");
    c.add_header(b"X-A", b"a /*");
    c.add_header(b"Host", b"h");
    c.add_header(b"x-a", b"*/ a");
    c.add_header(b"x-b", b"*/ b");
    c.add_header(b"X-A", b"c");
    c.end_headers();
    assert_eq!(
        select(&c, &keyed(Variable::RequestHeaders, "x-a"), &[]),
        [
            pair("X-A", "a /*"),
            pair("x-a", "*/ a"),
            pair("X-A", "c"),
            pair("X-A", "a /*, */ a, c"),
        ]
    );
    let regexes = [Regex::new("^x-b$").expect("a valid pattern")];
    assert_eq!(
        select(&c, &matching(Variable::RequestHeaders), &regexes),
        [
            pair("X-B", "b /*"),
            pair("x-b", "*/ b"),
            pair("X-B", "b /*, */ b"),
        ]
    );
    assert_eq!(
        values(&c, &target(Variable::RequestHeaders))[6..],
        ["b /*, */ b", "a /*, */ a, c"]
    );
    assert_eq!(
        values(&c, &counted(keyed(Variable::RequestHeaders, "x-a"))),
        ["3"]
    );
    assert_eq!(
        values(&c, &counted(target(Variable::RequestHeaders))),
        ["6"]
    );
    assert_eq!(
        select(&c, &target(Variable::RequestHeadersNames), &[]).len(),
        6
    );
    assert_eq!(
        values(&c, &without(target(Variable::RequestHeaders), "x-a")),
        ["b /*", "*/ b", "h", "b /*, */ b"]
    );
}

/// A name sent on one line has no joined value.
#[test]
fn a_header_sent_once_is_given_once() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.add_header(b"X-A", b"a");
    c.add_header(b"X-B", b"b");
    c.end_headers();
    assert_eq!(values(&c, &target(Variable::RequestHeaders)), ["a", "b"]);
}

/// `coraza v3.9.0:internal/cookies/cookies.go:16-68`: trimming, an empty name kept, `=` alone skipped, a pair
/// without `=` under the empty name too, a leading space kept in a second reading, no URL decoding, several headers;
/// the values of a name together, at its first arrival (D141).
#[test]
fn cookies_are_parsed_as_coraza_does() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.add_header(
        b"Cookie",
        b" a=1;  B = %41 ;=payload; \x01=x;=;novalue;;c=d=e ",
    );
    c.add_header(b"cookie", b"a=2");
    c.end_headers();
    assert_eq!(
        select(&c, &target(Variable::RequestCookies), &[]),
        [
            pair("a", "1"),
            pair("a", "2"),
            pair("B", "%41"),
            pair("B", " %41"),
            pair("", "payload"),
            pair("", "x"),
            pair("", "novalue"),
            pair("novalue", ""),
            pair("c", "d=e"),
        ]
    );
    assert_eq!(
        values(&c, &keyed(Variable::RequestCookies, "b")),
        ["%41", " %41"]
    );
    assert_eq!(
        values(&c, &keyed(Variable::RequestCookiesNames, "a")),
        ["a", "a"]
    );
}

/// `AddRequestHeader`: the first `Content-Type` alone chooses the processor (GHSA-w253-m66g-rx24); a leading
/// Unicode space does not hide the prefix.
#[test]
fn reqbody_processor_follows_the_first_content_type() {
    let processor = |headers: &[&'static [u8]]| {
        let snap = Snapshot::new();
        let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
        for value in headers {
            c.add_header(b"Content-Type", value);
        }
        one(&c, Variable::ReqbodyProcessor)
    };
    assert_eq!(processor(&[]), "");
    assert_eq!(
        processor(&[b"application/x-www-form-urlencoded; charset=utf-8"]),
        "URLENCODED"
    );
    assert_eq!(
        processor(&[b"Multipart/Form-Data; boundary=x"]),
        "MULTIPART"
    );
    assert_eq!(
        processor(&[b"  \tapplication/x-www-form-urlencoded"]),
        "URLENCODED"
    );
    assert_eq!(
        processor(&["\u{a0}\u{3000}multipart/form-data".as_bytes()]),
        "MULTIPART"
    );
    assert_eq!(processor(&[b"application/json"]), "");
    assert_eq!(
        processor(&[b"text/plain", b"application/x-www-form-urlencoded"]),
        ""
    );
    assert_eq!(
        processor(&[b"multipart/form-data", b"application/x-www-form-urlencoded"]),
        "MULTIPART"
    );
}

/// `AddRequestHeader` lowers the header name and the `Content-Type` value with Go's `strings.ToLower`, which maps
/// `U+0130` to `i` and the Kelvin sign to `k`, and a value that is not UTF-8 keeps its valid runes lowered
/// (`coraza v3.9.0:internal/corazawaf/transaction.go:451`, `:479`; state-core audit, finding 2).
#[test]
fn header_names_and_content_types_are_lowered_as_go_lowers() {
    let processor = |value: &'static [u8]| {
        let snap = Snapshot::new();
        let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
        c.add_header(b"Content-Type", value);
        one(&c, Variable::ReqbodyProcessor)
    };
    assert_eq!(
        processor("multİpart/form-data; boundary=x".as_bytes()),
        "MULTIPART"
    );
    assert_eq!(
        processor(b"appl\xc4\xb0cation/x-www-form-urlencoded\xff"),
        "URLENCODED"
    );
    assert_eq!(processor(b"multipart/form-data\xff"), "MULTIPART");
    assert_eq!(processor(b"multipart/form\xffdata"), "");

    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.add_header("Coo\u{212a}ie".as_bytes(), b"x=y");
    assert_eq!(
        select(&c, &target(Variable::RequestCookies), &[]),
        [pair("x", "y")]
    );
    c.add_header(b"Coo\xc4kie", b"z=1");
    assert_eq!(
        select(&c, &target(Variable::RequestCookies), &[]),
        [pair("x", "y")]
    );
}

// --- selectors ---

fn id_arguments() -> (Snapshot, Vec<Regex>) {
    (Snapshot::new(), vec![Regex::new("^id_").expect("a regex")])
}

#[test]
fn a_regex_selector_matches_the_lowercased_key() {
    let (snap, regexes) = id_arguments();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/?ID_one=1&other=2&id_two=3", b"HTTP/1.1");
    assert_eq!(
        select(&c, &matching(Variable::Args), &regexes),
        [pair("ID_one", "1"), pair("id_two", "3")]
    );
    assert_eq!(
        select(&c, &matching(Variable::ArgsNames), &regexes),
        [pair("ID_one", "ID_one"), pair("id_two", "id_two")]
    );
}

#[test]
fn an_exception_removes_its_key() {
    let (snap, regexes) = id_arguments();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/?foo=1&Bar=2&id_x=3", b"HTTP/1.1");
    // `ARGS|!ARGS:bar`, and the exception matches whatever the case of the key.
    assert_eq!(
        select(&c, &without(target(Variable::Args), "bar"), &regexes),
        [pair("foo", "1"), pair("id_x", "3")]
    );
    // An exception of a regex selection.
    assert_eq!(
        select(&c, &without(matching(Variable::Args), "id_x"), &regexes),
        NONE
    );
    // A regex exception.
    let mut t = target(Variable::Args);
    t.exceptions = Box::new([Selector::Regex(RegexId(0))]);
    assert_eq!(
        select(&c, &t, &regexes),
        [pair("foo", "1"), pair("Bar", "2")]
    );
}

/// A count of one key is taken after the exceptions; a count of a whole collection or a regex ignores them
/// (`coraza v3.9.0:internal/corazawaf/transaction.go:783-799`).
#[test]
fn a_count_of_a_key_is_taken_after_the_exceptions() {
    let (snap, regexes) = id_arguments();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/?a=1&a=2&b=3&id_c=4", b"HTTP/1.1");
    assert_eq!(
        select(&c, &counted(target(Variable::Args)), &regexes),
        [pair("", "4")]
    );
    assert_eq!(
        select(&c, &counted(keyed(Variable::Args, "a")), &regexes),
        [pair("a", "2")]
    );
    assert_eq!(
        select(&c, &counted(keyed(Variable::Args, "none")), &regexes),
        [pair("none", "0")]
    );
    assert_eq!(
        select(&c, &counted(matching(Variable::Args)), &regexes),
        [pair("", "1")]
    );
    assert_eq!(
        select(&c, &counted(without(target(Variable::Args), "a")), &regexes),
        [pair("", "4")]
    );
    assert_eq!(
        select(
            &c,
            &counted(without(keyed(Variable::Args, "a"), "a")),
            &regexes
        ),
        [pair("a", "0")]
    );
    // A count has no stored value to name.
    let mut out = Vec::new();
    let t = counted(target(Variable::Args));
    c.select(&t, &regexes, &mut out);
    assert_eq!(out.first().map(|s| s.id), Some(None));
    // `&REQUEST_HEADERS:Host` for a request with no `Host`.
    assert_eq!(
        select(&c, &counted(keyed(Variable::RequestHeaders, "host")), &[]),
        [pair("host", "0")]
    );
}

#[test]
fn a_scalar_ignores_selectors_and_counts_as_one() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/", b"HTTP/1.1");
    assert_eq!(values(&c, &keyed(Variable::RequestMethod, "x")), ["GET"]);
    assert_eq!(
        values(&c, &without(target(Variable::RequestMethod), "x")),
        ["GET"]
    );
    assert_eq!(values(&c, &counted(target(Variable::RequestMethod))), ["1"]);
}

#[test]
fn a_selection_replaces_the_buffer() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/?a=1", b"HTTP/1.1");
    let mut out = Vec::new();
    let t = target(Variable::ArgsGet);
    c.select(&t, &[], &mut out);
    c.select(&t, &[], &mut out);
    assert_eq!(out.len(), 1);
}

// --- identities ---

#[test]
fn every_selected_value_has_an_identity_and_names_differ_from_values() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"GET", b"/?a=1&a=1", b"HTTP/1.1");
    c.add_header(b"Host", b"h");
    let ids = |variable| {
        let mut out = Vec::new();
        let t = target(variable);
        c.select(&t, &[], &mut out);
        out.iter().map(|s| s.id).collect::<Vec<_>>()
    };
    let mut all: Vec<_> = [
        Variable::ArgsGet,
        Variable::ArgsGetNames,
        Variable::RequestHeaders,
        Variable::RequestHeadersNames,
        Variable::RequestMethod,
        Variable::RequestUri,
    ]
    .into_iter()
    .flat_map(ids)
    .collect();
    assert!(all.iter().all(Option::is_some));
    let total = all.len();
    all.sort_by_key(|id| id.map(|id| id.0));
    all.dedup();
    assert_eq!(all.len(), total, "two values never share an identity");
}

// --- TX ---

#[test]
fn tx_starts_from_the_snapshot() {
    let mut snap = Snapshot::new();
    snap.insert("blocking_paranoia_level".into(), "2".into());
    let c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    assert_eq!(
        values(&c, &keyed(Variable::Tx, "blocking_paranoia_level")),
        ["2"]
    );
    // No capture before a match (6adf2817).
    assert_eq!(
        select(&c, &counted(matching(Variable::Tx)), &digits()),
        [pair("", "0")]
    );
}

fn digits() -> Vec<Regex> {
    vec![Regex::new("^[0-9]+$").expect("a regex")]
}

#[test]
fn tx_lookup_ignores_case_and_selects_by_regex() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.tx_set(b"Inbound_Anomaly_Score_PL1", Cow::Borrowed(b"5"));
    c.tx_set(b"outbound_anomaly_score", Cow::Borrowed(b"0"));
    assert_eq!(
        values(&c, &keyed(Variable::Tx, "inbound_anomaly_score_pl1")),
        ["5"]
    );
    let regexes = vec![Regex::new("anomaly_score").expect("a regex")];
    assert_eq!(
        select(&c, &matching(Variable::Tx), &regexes),
        [
            pair("inbound_anomaly_score_pl1", "5"),
            pair("outbound_anomaly_score", "0")
        ]
    );
    assert_eq!(values(&c, &counted(keyed(Variable::Tx, "missing"))), ["0"]);
    let excepted = without(
        keyed(Variable::Tx, "inbound_anomaly_score_pl1"),
        "inbound_anomaly_score_pl1",
    );
    assert_eq!(values(&c, &excepted), Vec::<String>::new());
    c.tx_remove(b"OUTBOUND_anomaly_score");
    assert_eq!(select(&c, &matching(Variable::Tx), &regexes).len(), 1);
}

/// `setvar.go:225-279` on a numeric string: the snapshot holds text, `=+` makes it a number.
#[test]
fn tx_change_on_a_numeric_string_from_the_snapshot() {
    let mut snap = Snapshot::new();
    snap.insert("score".into(), "5".into());
    snap.insert("word".into(), "abc".into());
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.tx_change(b"SCORE", b"3", false);
    assert_eq!(values(&c, &keyed(Variable::Tx, "score")), ["8"]);
    c.tx_change(b"score", b"10", true);
    assert_eq!(values(&c, &keyed(Variable::Tx, "score")), ["-2"]);
    c.tx_change(b"word", b"1", false);
    assert_eq!(values(&c, &keyed(Variable::Tx, "word")), ["1"]);
}

#[test]
fn a_tx_write_gets_a_new_identity() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.tx_set(b"k", Cow::Borrowed(b"1"));
    let identity = |c: &Collections<'_>| {
        let mut out = Vec::new();
        let t = keyed(Variable::Tx, "k");
        c.select(&t, &[], &mut out);
        out.first().and_then(|s| s.id)
    };
    let before = identity(&c);
    c.tx_set(b"k", Cow::Borrowed(b"1"));
    assert_ne!(before, identity(&c));
}

#[test]
fn captures_land_in_tx_0_to_9() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.set_capture(0, b"whole".to_vec());
    c.set_capture(1, b"one".to_vec());
    assert_eq!(values(&c, &keyed(Variable::Tx, "0")), ["whole"]);
    assert_eq!(values(&c, &keyed(Variable::Tx, "1")), ["one"]);
    assert_eq!(values(&c, &keyed(Variable::Tx, "2")), Vec::<String>::new());
}

/// The macro read, `coraza v3.9.0:experimental/plugins/macro/macro.go:85-128`: keyed collections give `GetFirst(key)`
/// or, with no key, their first member; singles ignore the key; the rest give their first match.
#[test]
fn first_value_follows_the_macro_expansion() {
    let mut snap = Snapshot::new();
    snap.insert("score".into(), "5".into());
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"POST", b"/p?Foo=1&foo=2", b"HTTP/1.1");
    c.add_header(b"Host", b"example.com");
    c.add_post_argument(Cow::Borrowed(b""), Cow::Borrowed(b"nameless"));
    c.add_post_argument(Cow::Borrowed(b"Body"), Cow::Borrowed(b"3"));
    c.record_match(
        Variable::Args,
        Some(Cow::Borrowed(&b"Foo"[..]).into()),
        Cow::Borrowed(b"1"),
    );
    c.record_match(
        Variable::ArgsGet,
        Some(Cow::Borrowed(&b"foo"[..]).into()),
        Cow::Borrowed(b"2"),
    );
    let read =
        |variable, key: Option<&[u8]>| c.first_value(variable, key).map(|value| text(&value));
    // Keyed: the first value under the key, whatever the case of the key.
    assert_eq!(read(Variable::Args, Some(b"foo")), Some("1".into()));
    assert_eq!(read(Variable::Args, Some(b"BODY")), Some("3".into()));
    assert_eq!(read(Variable::ArgsGet, Some(b"body")), None);
    assert_eq!(
        read(Variable::RequestHeaders, Some(b"host")),
        Some("example.com".into())
    );
    assert_eq!(read(Variable::Tx, Some(b"SCORE")), Some("5".into()));
    assert_eq!(read(Variable::Tx, Some(b"missing")), None);
    assert_eq!(
        read(Variable::MatchedVars, Some(b"args:foo")),
        Some("1".into())
    );
    assert_eq!(
        read(Variable::MatchedVars, Some(b"ARGS_GET:foo")),
        Some("2".into())
    );
    // `*_NAMES` gives the name as received, not the value
    // (`coraza v3.9.0:internal/collections/named.go:183-193`).
    assert_eq!(
        read(Variable::ArgsNames, Some(b"body")),
        Some("Body".into())
    );
    assert_eq!(read(Variable::ArgsNames, None), Some(String::new()));
    assert_eq!(read(Variable::ArgsGetNames, None), Some("Foo".into()));
    // No key is the empty key first, then the first member (`macro.go:91-96`).
    assert_eq!(
        read(Variable::RequestHeaders, None),
        Some("example.com".into())
    );
    assert_eq!(read(Variable::Args, None), Some("nameless".into()));
    assert_eq!(read(Variable::ArgsGet, None), Some("1".into()));
    assert_eq!(read(Variable::RequestCookies, None), None);
    assert_eq!(read(Variable::MatchedVars, None), Some("1".into()));
    // Single: the key is ignored, and a scalar nothing set is empty.
    assert_eq!(
        read(Variable::RequestMethod, Some(b"x")),
        Some("POST".into())
    );
    assert_eq!(read(Variable::MatchedVar, None), Some("2".into()));
    assert_eq!(read(Variable::ReqbodyErrorMsg, None), Some(String::new()));
    // Neither keyed nor single: its first match, the key ignored.
    assert_eq!(
        read(Variable::ArgsCombinedSize, Some(b"k")),
        Some("21".into())
    );
    // Nothing backs it yet.
    assert_eq!(read(Variable::Files, Some(b"f")), None);
    assert_eq!(read(Variable::Xml, None), None);
}

// --- matched variables ---

/// D141: `MATCHED_VARS` groups the matches of a name as every keyed collection does, while `MATCHED_VAR` and
/// `MATCHED_VAR_NAME` stay the last match made (`coraza v3.9.0:internal/corazawaf/transaction.go:655-657`).
#[test]
fn matched_vars_group_a_names_matches_and_matched_var_is_the_last_made() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    for (key, value) in [("a", "1"), ("b", "2"), ("A", "3")] {
        c.record_match(
            Variable::Args,
            Some(Key::Bytes(Cow::Owned(key.as_bytes().to_vec()))),
            Cow::Owned(value.as_bytes().to_vec()),
        );
    }
    assert_eq!(
        select(&c, &target(Variable::MatchedVars), &[]),
        [
            pair("ARGS:a", "1"),
            pair("ARGS:A", "3"),
            pair("ARGS:b", "2")
        ]
    );
    assert_eq!(one(&c, Variable::MatchedVar), "3");
    assert_eq!(one(&c, Variable::MatchedVarName), "ARGS:A");
    // The reset keeps that last match for the next rule.
    c.reset_matched_vars();
    assert_eq!(one(&c, Variable::MatchedVar), "3");
    assert_eq!(select(&c, &target(Variable::MatchedVars), &[]), NONE);
}

/// `matchVariable`, `coraza v3.9.0:internal/corazawaf/transaction.go:628-660`: `NAME` or `NAME:key`, the key as
/// the request spelled it.
#[test]
fn a_match_sets_matched_var_and_its_name() {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    assert_eq!(one(&c, Variable::MatchedVar), "");
    c.record_match(
        Variable::Args,
        Some(Cow::Borrowed(&b"Foo"[..]).into()),
        Cow::Borrowed(b"attack"),
    );
    assert_eq!(one(&c, Variable::MatchedVar), "attack");
    assert_eq!(one(&c, Variable::MatchedVarName), "ARGS:Foo");
    let matched_var = target(Variable::MatchedVar);
    let identity = |c: &Collections<'_>| {
        let mut out = Vec::new();
        c.select(&matched_var, &[], &mut out);
        out.first().and_then(|s| s.id)
    };
    let before = identity(&c);
    c.record_match(Variable::RequestMethod, None, Cow::Owned(b"GET".to_vec()));
    // The last match, under its own identity for the transform cache.
    assert_ne!(before, identity(&c));
    assert_eq!(one(&c, Variable::MatchedVar), "GET");
    assert_eq!(one(&c, Variable::MatchedVarName), "REQUEST_METHOD");
    assert_eq!(
        select(&c, &target(Variable::MatchedVars), &[]),
        [pair("ARGS:Foo", "attack"), pair("REQUEST_METHOD", "GET")]
    );
    assert_eq!(
        values(&c, &keyed(Variable::MatchedVars, "args:foo")),
        ["attack"]
    );
    // Before each rule (`coraza v3.9.0:internal/corazawaf/rulegroup.go:323-324`).
    c.reset_matched_vars();
    assert_eq!(select(&c, &target(Variable::MatchedVars), &[]), NONE);
    assert_eq!(one(&c, Variable::MatchedVar), "GET");
}

#[test]
fn variables_have_names() {
    assert_eq!(Variable::RequestHeaders.name(), "REQUEST_HEADERS");
    assert_eq!(Variable::Tx.name(), "TX");
}

// --- the transaction state ---

#[test]
fn the_state_keeps_the_matched_rules_in_order() {
    let snap = Snapshot::new();
    let mut state = State::new(
        &snap,
        &connection(),
        UniqueId::Absent,
        limit(1000),
        crate::compile::BodyConfig::default(),
    );
    let rule = |id| MatchedRule {
        id,
        severity: None,
        tags: [].into(),
        msg: Vec::new(),
        msg_is_literal: false,
        log_data: Vec::new(),
        matches: Vec::new(),
    };
    assert_eq!(state.take_matched_rules(), []);
    state.push_matched_rule(rule(942_100));
    state.push_matched_rule(rule(949_110));
    assert_eq!(
        state
            .take_matched_rules()
            .iter()
            .map(|r| r.id)
            .collect::<Vec<_>>(),
        [942_100, 949_110]
    );
}

// --- absent collections ---
//
// Each `todo_*` test pins a variable nothing fills; a green `todo_*` test is not a feature.

fn empty_collection(variable: Variable) {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"POST", b"/?a=1", b"HTTP/1.1");
    c.add_header(b"Content-Type", b"multipart/form-data; boundary=x");
    assert_eq!(select(&c, &target(variable), &[]), NONE, "{variable:?}");
    assert_eq!(
        values(&c, &counted(target(variable))),
        ["0"],
        "&{variable:?}"
    );
}

fn empty_scalar(variable: Variable, value: &str) {
    let snap = Snapshot::new();
    let mut c = Collections::new(&snap, &connection(), UniqueId::Absent, limit(1000));
    c.request_line(b"POST", b"/?a=1", b"HTTP/1.1");
    assert_eq!(one(&c, variable), value, "{variable:?}");
}

#[test]
fn files_and_part_headers_resolve_empty_without_a_multipart_body() {
    // The `multipart` body processor fills them (`body/tests.rs`).
    empty_collection(Variable::Files);
    empty_collection(Variable::FilesNames);
    empty_collection(Variable::MultipartPartHeaders);
    empty_collection(Variable::MultipartFilenameCharset);
}

#[test]
fn multipart_scalars_resolve_to_their_defaults_without_a_multipart_body() {
    empty_scalar(Variable::FilesCombinedSize, "0");
    empty_scalar(Variable::MultipartDuplicatePartHeader, "0");
    empty_scalar(Variable::MultipartFileLimitExceeded, "0");
    empty_scalar(Variable::MultipartInvalidQuoting, "0");
    empty_scalar(Variable::MultipartStrictError, "");
}

#[test]
fn xml_is_empty_when_no_body_was_read() {
    // The `xml` body processor fills it (`body/tests.rs`).
    empty_collection(Variable::Xml);
}

#[test]
fn a_request_without_a_body_has_the_body_defaults() {
    empty_scalar(Variable::RequestBody, "");
    empty_scalar(Variable::RequestBodyLength, "0");
    empty_scalar(Variable::ReqbodyError, "0");
    empty_scalar(Variable::ReqbodyErrorMsg, "");
    empty_scalar(Variable::InboundDataError, "");
}

#[test]
fn todo_response_variables_resolve_empty_because_phases_3_and_4_never_run() {
    // D4, D53: not a milestone; flip only if the response side is ever added.
    empty_collection(Variable::ResponseHeaders);
    empty_collection(Variable::ResponseArgs);
    empty_scalar(Variable::ResponseBody, "");
    empty_scalar(Variable::ResponseStatus, "");
}

/// D228, `coraza v3.9.0:internal/corazawaf/waf.go:309`: the bytes the caller gives, with nothing trimmed or refused.
#[test]
fn unique_id_is_the_id_the_caller_gives() {
    let snap = Snapshot::new();
    let id = b" 7-1-10/ ";
    let c = Collections::new(&snap, &connection(), UniqueId::Of(id), limit(1000));
    assert_eq!(one(&c, Variable::UniqueId), " 7-1-10/ ");
    assert_eq!(
        text(&c.first_value(Variable::UniqueId, None).expect("a value")),
        " 7-1-10/ "
    );
}

/// D7: the id is the caller's bytes, not a copy of them.
#[test]
fn unique_id_borrows_the_id() {
    let snap = Snapshot::new();
    let id = b"7-1-10";
    let c = Collections::new(&snap, &connection(), UniqueId::Of(id), limit(1000));
    let unique_id = target(Variable::UniqueId);
    let mut out = Vec::new();
    c.select(&unique_id, &[], &mut out);
    let [selected] = out.as_slice() else {
        panic!("UNIQUE_ID has one value");
    };
    assert!(std::ptr::eq(selected.value.bytes(), id));
}

#[test]
fn unique_id_is_empty_without_an_id() {
    empty_scalar(Variable::UniqueId, "");
}
