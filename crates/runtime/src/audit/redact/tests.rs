// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use proptest::prelude::*;

use super::*;

fn redaction() -> Redaction {
    let names = |names: &[&str]| {
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>()
    };
    Redaction::new(
        &names(&crate::config::DEFAULT_AUDIT_REDACT),
        &names(&crate::config::DEFAULT_AUDIT_REDACT_ARGS),
    )
}

fn matched(variable: &'static str, key: &[u8], value: &[u8]) -> MatchedRule {
    MatchedRule {
        id: 1,
        severity: None,
        tags: [].into(),
        msg: Vec::new(),
        msg_is_literal: false,
        log_data: Vec::new(),
        matches: vec![MatchedValue {
            variable,
            key: Some(key.to_vec().into()),
            value: value.into(),
        }],
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

/// D79: the credentials `audit_redact` lists by default lose their value, whatever the case of their name.
#[test]
fn listed_headers_lose_their_value() {
    let redaction = redaction();
    let seen = Seen::of(&[]);
    for name in ["Authorization", "proxy-authorization", "SET-COOKIE"] {
        assert_eq!(
            text(&redaction.header(name.as_bytes(), b"secret", &seen)),
            "[redacted]"
        );
    }
    assert!(matches!(
        redaction.header(b"Host", b"example.com", &seen),
        Cow::Borrowed(b"example.com")
    ));
}

/// D89: each cookie of a listed `Cookie` loses its value, its name kept.
#[test]
fn each_cookie_loses_its_value() {
    let redaction = redaction();
    let seen = Seen::of(&[]);
    assert_eq!(
        text(&redaction.header(b"Cookie", b"session=abc; theme=dark;flag", &seen)),
        "session=[redacted]; theme=[redacted];flag"
    );
}

/// D89: a header or a cookie a rule matched keeps its value; the others do not.
#[test]
fn a_value_a_rule_matched_is_kept() {
    let redaction = redaction();
    let rules = [
        matched("REQUEST_HEADERS", b"authorization", b"basic x"),
        matched("REQUEST_COOKIES", b"theme", b"<script>"),
    ];
    let seen = Seen::of(&rules);
    assert_eq!(
        text(&redaction.header(b"Authorization", b"Basic x", &seen)),
        "Basic x"
    );
    assert_eq!(
        text(&redaction.header(b"Cookie", b"session=abc; theme=<script>", &seen)),
        "session=[redacted]; theme=<script>"
    );
    // A cookie's name is case-sensitive (RFC 6265 § 5.3).
    assert_eq!(
        text(&redaction.header(b"Cookie", b"Theme=x", &seen)),
        "Theme=[redacted]"
    );
    for (variable, key, value) in [
        ("REQUEST_HEADERS", &b"authorization"[..], &b"basic x"[..]),
        ("REQUEST_COOKIES", b"session", b"abc"),
    ] {
        let found = MatchedValue {
            variable,
            key: Some(key.to_vec().into()),
            value: value.into(),
        };
        assert_eq!(redaction.match_value(&found, false).as_ref(), value);
    }
}

/// D151: an argument whose name holds a listed part loses its value, whatever the case, even when a rule matched it.
#[test]
fn a_password_like_argument_loses_its_value() {
    let redaction = redaction();
    for key in [
        "password",
        "user_PWD",
        "x-api_key",
        "csrfToken",
        "client_secret",
        "apikey",
    ] {
        for variable in ["ARGS", "ARGS_GET", "ARGS_POST"] {
            let found = MatchedValue {
                variable,
                key: Some(key.as_bytes().to_vec().into()),
                value: b"hunter2".as_slice().into(),
            };
            assert!(redaction.hides_match(&found), "{variable}:{key}");
            assert_eq!(text(&redaction.match_value(&found, false)), "[redacted]");
        }
    }
    let name = MatchedValue {
        variable: "ARGS_NAMES",
        key: Some(b"password".to_vec().into()),
        value: b"password".as_slice().into(),
    };
    assert!(!redaction.hides_match(&name));
    let user = MatchedValue {
        variable: "ARGS",
        key: Some(b"user".to_vec().into()),
        value: b"bob".as_slice().into(),
    };
    assert!(!redaction.hides_match(&user));
    assert!(matches!(
        redaction.match_value(&user, false),
        Cow::Borrowed(b"bob")
    ));
}

/// D151, D219: a URI loses each hidden argument's value up to the next `&`, whatever the value holds; the name may be
/// percent-encoded.
#[test]
fn the_uri_hides_the_values_of_hidden_arguments() {
    let redaction = redaction();
    for (given, shown) in [
        (
            "/login?user=bob&password=hunter2",
            "/login?user=bob&password=[redacted]",
        ),
        (
            "/a?Token=t1&token=&x=1;pwd=p w&y=2",
            "/a?Token=[redacted]&token=&x=1;pwd=[redacted]&y=2",
        ),
        ("/p?password=a;b?c=d&e=f", "/p?password=[redacted]&e=f"),
        ("/p?p%61ss%57ord=x&y=1", "/p?p%61ss%57ord=[redacted]&y=1"),
        ("/p?my+pass%77ord=x", "/p?my+pass%77ord=[redacted]"),
        ("/p?bad%zzpassword=x", "/p?bad%zzpassword=[redacted]"),
        ("/p?a=b?password=x&y=1", "/p?a=b?password=[redacted]&y=1"),
        (
            "/p?user%5Bpassword%5D=x",
            "/p?user%5Bpassword%5D=[redacted]",
        ),
        ("password=[redacted]", "password=[redacted]"),
        ("/path/password=x?y", "/path/password=[redacted]"),
        // The engine's name runs from the `&` or the `?` that starts the query to the `=`, whatever it holds.
        ("/l?pass;x=S&y=1", "/l?pass;x=[redacted]&y=1"),
        ("/l?token?=Q", "/l?token?=[redacted]"),
        ("/l?pass x=S&y=1", "/l?pass x=[redacted]&y=1"),
        ("/l?a=b&x=pass y=z", "/l?a=b&x=pass y=[redacted]"),
        // A hidden value is read whole: a name inside it hides nothing more, and the `&` after it still starts one.
        ("/p?password=xpwd=Z&y=1", "/p?password=[redacted]&y=1"),
        (
            "/p?password=a=b=c=d=e&pwd=Z&y=1",
            "/p?password=[redacted]&pwd=[redacted]&y=1",
        ),
        // The path ends at the first `?`: a name does not start before it.
        ("/password?=x", "/password?=x"),
        ("/p?password=", "/p?password="),
        ("/p?pas%2=x&p%=y", "/p?pas%2=x&p%=y"),
        ("no pairs at all", "no pairs at all"),
        ("", ""),
    ] {
        assert_eq!(text(&redaction.uri(given.as_bytes())), shown, "{given}");
    }
    assert!(matches!(redaction.uri(b"/a?b=c"), Cow::Borrowed(_)));
}

/// D219: a text a rule built or read loses the value of each hidden argument up to its end: a transformation may
/// have decoded a space, a `&` or a `;` into the value.
#[test]
fn a_derived_text_hides_what_follows_a_hidden_argument() {
    let redaction = redaction();
    for (given, shown) in [
        (
            "password=correct horse&x=../../etc/passwd",
            "password=[redacted]",
        ),
        ("x=1&password=a;b c", "x=1&password=[redacted]"),
        (
            "Matched Data: pwd=hunter2 found within REQUEST_URI",
            "Matched Data: pwd=[redacted]",
        ),
        ("user=bob&x=1", "user=bob&x=1"),
        // A transformation decoded the name's space, `;` or `?`.
        ("/l?password x=S&q=H", "/l?password x=[redacted]"),
        ("/l?password;x=S", "/l?password;x=[redacted]"),
        ("/l?token?=Q", "/l?token?=[redacted]"),
        ("my pass is x, user=bob", "my pass is x, user=[redacted]"),
    ] {
        let found = MatchedValue {
            variable: "REQUEST_URI",
            key: None,
            value: given.as_bytes().into(),
        };
        assert_eq!(
            text(&redaction.match_value(&found, false)),
            shown,
            "{given}"
        );
    }
}

/// D219: a name is what the engine reads, from the last `&` or `=` (the `?` that starts a query in a URI) to the
/// `=`: the delimiter is not in it, so a part that holds one hides nothing, and a `+` in it is a space.
#[test]
fn a_name_does_not_hold_the_delimiter_before_it() {
    let on = |part: &str| Redaction::new(&[], &[part.to_owned()]);
    for (part, uri, shown) in [
        ("&pass", "/l?a=1&password=x", "/l?a=1&password=x"),
        ("=pass", "/l?a=b=password=x", "/l?a=b=password=x"),
        ("?pass", "/l?password=x", "/l?password=x"),
        ("my pass", "/p?my+pass=x", "/p?my+pass=[redacted]"),
        ("my pass", "/p?my%20pass=x", "/p?my%20pass=[redacted]"),
        (
            "pass",
            "/p?a=1&password=x&b=2",
            "/p?a=1&password=[redacted]&b=2",
        ),
    ] {
        assert_eq!(text(&on(part).uri(uri.as_bytes())), shown, "{part}: {uri}");
    }
}

/// D219: `MATCHED_VARS` keys a match `Collection:name`: the name is what follows the first `:`, the collection one of
/// the three arguments', whatever the case.
#[test]
fn a_matched_vars_key_is_read_as_a_collection_and_a_name() {
    let on = |part: &str| Redaction::new(&[], &[part.to_owned()]);
    let found = |key: &[u8]| MatchedValue {
        variable: "MATCHED_VARS",
        key: Some(key.to_vec().into()),
        value: b"v".as_slice().into(),
    };
    // The colon is not in the name.
    assert!(!on(":a").hides_match(&found(b"ARGS:a")));
    assert!(!on("S:a").hides_match(&found(b"ARGS:a")));
    assert!(on("a").hides_match(&found(b"ARGS:a")));
    assert!(on(":a").hides_match(&found(b"ARGS::a")));
    // The collection is exact, the case aside.
    assert!(!on("password").hides_match(&found(b"ARGSX:password")));
    assert!(!on("password").hides_match(&found(b"ARG:password")));
    assert!(!on("password").hides_match(&found(b"password")));
    assert!(on("password").hides_match(&found(b"args:password")));
    assert!(on("password").hides_match(&found(b"ARGS_GET:password")));
}

/// D219: a rule that matched a hidden argument's value writes no `msg` or `data` of its own, since it copies what it
/// captured there; a rule that matched none shows them, minus the hidden arguments they hold.
#[test]
fn a_rule_that_matched_a_hidden_value_hides_its_texts() {
    let redaction = redaction();
    let mut rule = matched("ARGS", b"password", b"hunter2");
    rule.matches.push(MatchedValue {
        variable: "MATCHED_VARS",
        key: Some(b"ARGS:other".to_vec().into()),
        value: b"x".as_slice().into(),
    });
    assert!(redaction.hides_rule(&rule));
    assert_eq!(
        text(&redaction.rule_text(true, b"Matched hunter2")),
        "[redacted]"
    );
    assert_eq!(text(&redaction.rule_text(true, b"")), "");
    for key in [&b"ARGS:password"[..], b"args_post:user_PWD"] {
        let read = matched("MATCHED_VARS", key, b"hunter2");
        assert!(redaction.hides_rule(&read), "{key:?}");
    }
    for (variable, key) in [
        ("MATCHED_VARS", &b"ARGS:user"[..]),
        ("MATCHED_VARS", b"ARGS_NAMES:password"),
        ("MATCHED_VARS", b"password"),
        ("REQUEST_HEADERS", b"password"),
        ("ARGS_NAMES", b"password"),
    ] {
        let other = matched(variable, key, b"v");
        assert!(!redaction.hides_rule(&other), "{variable}:{key:?}");
    }
    assert_eq!(
        text(&redaction.rule_text(false, b"a=b&pwd=c")),
        "a=b&pwd=[redacted]"
    );
}

/// D219: in a rule that matched a hidden argument, a value that is not an argument's is hidden, whatever its
/// variable (a later link read the argument's value through it); an argument's that is not hidden, a header's and a
/// cookie's are shown.
#[test]
fn a_hidden_rule_hides_every_value_that_is_not_an_arguments() {
    let redaction = redaction();
    for (variable, key, shown) in [
        ("MATCHED_VAR", None, "[redacted]"),
        ("MATCHED_VARS", Some(&b"ARGS:user"[..]), "[redacted]"),
        ("TX", Some(b"1"), "[redacted]"),
        ("REQUEST_URI", None, "[redacted]"),
        ("ARGS_NAMES", Some(b"user"), "[redacted]"),
        ("ARGS", Some(b"user"), "bob"),
        ("ARGS_POST", Some(b"user"), "bob"),
        ("REQUEST_HEADERS", Some(b"referer"), "bob"),
        ("REQUEST_COOKIES", Some(b"theme"), "bob"),
    ] {
        let found = MatchedValue {
            variable,
            key: key.map(|key| key.to_vec().into()),
            value: b"bob".as_slice().into(),
        };
        assert_eq!(
            text(&redaction.match_value(&found, true)),
            shown,
            "{variable}"
        );
        assert_eq!(
            text(&redaction.match_value(&found, false)),
            "bob",
            "{variable}, in a rule that hid nothing"
        );
    }
}

proptest! {
    /// A text with no `=` is returned whole, whatever else it holds.
    #[test]
    fn a_text_without_an_equals_sign_is_returned_whole(given in "[a-zA-Z0-9/?&;_ %+-]{0,32}") {
        let redaction = redaction();
        prop_assert!(matches!(redaction.uri(given.as_bytes()), Cow::Borrowed(same) if same == given.as_bytes()));
        prop_assert!(matches!(redaction.derived(given.as_bytes()), Cow::Borrowed(same) if same == given.as_bytes()));
    }

    /// No value of a hidden argument survives, and what comes before it is kept.
    #[test]
    fn no_hidden_value_survives(prefix in "[a-oq-z/?&=;]{0,12}", value in "[A-Za-z0-9]{1,12}") {
        let given = format!("{prefix}&password={value}&x=1");
        let redaction = redaction();
        prop_assert_eq!(text(&redaction.uri(given.as_bytes())), format!("{prefix}&password=[redacted]&x=1"));
        prop_assert_eq!(text(&redaction.derived(given.as_bytes())), format!("{prefix}&password=[redacted]"));
    }

    /// No hidden value survives however the text is cut up by delimiters, and whatever the name holds besides the
    /// listed part; the pass never panics.
    #[test]
    fn a_marker_after_a_hidden_name_never_survives(
        prefix in "[a-z=&?; %+]{0,12}",
        separator in "[&?; ]{0,2}",
        before in "[a-z;? +]{0,3}",
        after in "[a-z;? +]{0,3}",
    ) {
        let given = format!("{prefix}{separator}{before}password{after}=MARKER{separator}tail");
        let redaction = redaction();
        prop_assert!(!text(&redaction.derived(given.as_bytes())).contains("MARKER"));
        // The query of a URI: its first `?` ends the path.
        let uri = format!("/l?{given}");
        prop_assert!(!text(&redaction.uri(uri.as_bytes())).contains("MARKER"));
    }
}
