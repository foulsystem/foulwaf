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
        tags: Vec::new(),
        msg: Vec::new(),
        log_data: Vec::new(),
        matches: vec![MatchedValue {
            variable,
            key: Some(key.to_vec()),
            value: value.to_vec(),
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
            key: Some(key.to_vec()),
            value: value.to_vec(),
        };
        assert_eq!(redaction.match_value(&found).as_ref(), value);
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
                key: Some(key.as_bytes().to_vec()),
                value: b"hunter2".to_vec(),
            };
            assert!(redaction.hides_match(&found), "{variable}:{key}");
            assert_eq!(text(&redaction.match_value(&found)), "[redacted]");
        }
    }
    let name = MatchedValue {
        variable: "ARGS_NAMES",
        key: Some(b"password".to_vec()),
        value: b"password".to_vec(),
    };
    assert!(!redaction.hides_match(&name));
    let user = MatchedValue {
        variable: "ARGS",
        key: Some(b"user".to_vec()),
        value: b"bob".to_vec(),
    };
    assert!(!redaction.hides_match(&user));
    assert!(matches!(
        redaction.match_value(&user),
        Cow::Borrowed(b"bob")
    ));
}

/// A URI, a body or a message loses the value of each hidden `name=value` it holds, and nothing else.
#[test]
fn pairs_hide_the_values_of_hidden_arguments() {
    let redaction = redaction();
    for (given, shown) in [
        (
            "/login?user=bob&password=hunter2",
            "/login?user=bob&password=[redacted]",
        ),
        (
            "/a?Token=t1&token=&x=1;pwd=p w",
            "/a?Token=[redacted]&token=&x=1;pwd=[redacted] w",
        ),
        ("password=[redacted]", "password=[redacted]"),
        ("/path/password=x?y", "/path/password=[redacted]?y"),
        ("no pairs at all", "no pairs at all"),
        ("", ""),
    ] {
        assert_eq!(text(&redaction.pairs(given.as_bytes())), shown, "{given}");
    }
    assert!(matches!(redaction.pairs(b"/a?b=c"), Cow::Borrowed(_)));
}

/// A secret is hidden wherever it stands, the longest first.
#[test]
fn mask_hides_each_secret() {
    assert_eq!(
        text(&mask(b"a hunter2 b hunter2", &[b"hunter2"])),
        "a [redacted] b [redacted]"
    );
    assert_eq!(text(&mask(b"abcd", &[b"ab", b"abc"])), "[redacted]d");
    assert!(matches!(mask(b"abcd", &[b"", b"x"]), Cow::Borrowed(_)));
    // One secret that is not empty is enough to take the full pass.
    assert_eq!(text(&mask(b"axb", &[b"", b"x"])), "a[redacted]b");
    // Nothing to look for: the text, whatever it holds.
    assert!(matches!(mask(b"abcd", &[]), Cow::Borrowed(_)));
    assert!(matches!(mask(b"", &[b"", b""]), Cow::Borrowed(_)));
    assert_eq!(text(&mask(b"[redacted]", &[b""])), "[redacted]");
}

/// Without a `=` there is no pair to hide, however the text reads: a hidden argument's name with no value, a value
/// where a name should be, a lone separator.
#[test]
fn a_text_without_an_equals_sign_is_returned_as_it_is() {
    let redaction = redaction();
    for given in [
        &b""[..],
        b"password",
        b"/login?password&token;secret ",
        b"the password is hunter2",
        b"&&??;;",
    ] {
        assert!(matches!(redaction.pairs(given), Cow::Borrowed(same) if same == given));
        assert!(matches!(redaction.text(given, &[]), Cow::Borrowed(same) if same == given));
    }
    // One `=` is enough to take the full pass: a hidden name loses its value, a name that is not hidden keeps it.
    assert_eq!(
        text(&redaction.pairs(b"/l?password=x")),
        "/l?password=[redacted]"
    );
    assert_eq!(text(&redaction.pairs(b"/l?user=x")), "/l?user=x");
}

proptest! {
    /// No secret survives a mask, and a text holding none comes back as it was. The secret's bytes are not in
    /// `[redacted]`, so an occurrence in what is shown is one the mask missed.
    #[test]
    fn no_secret_survives_a_mask(
        text in proptest::collection::vec(0_u8..6, 0..64),
        secret in proptest::collection::vec(1_u8..4, 1..4),
    ) {
        let shown = mask(&text, &[&secret]);
        let holds = |haystack: &[u8]| haystack.windows(secret.len()).any(|window| window == secret.as_slice());
        prop_assert_eq!(holds(&text), matches!(shown, Cow::Owned(_)));
        if !holds(&text) {
            prop_assert_eq!(shown.as_ref(), text.as_slice());
        }
        prop_assert!(!holds(&shown));
    }

    /// A text with no `=` is returned whole, whatever else it holds.
    #[test]
    fn pairs_leave_a_text_without_an_equals_sign_whole(given in "[a-zA-Z0-9/?&;_ -]{0,32}") {
        prop_assert!(matches!(redaction().pairs(given.as_bytes()), Cow::Borrowed(same) if same == given.as_bytes()));
    }

    /// No value of a hidden argument survives `pairs`.
    #[test]
    fn no_hidden_value_survives_pairs(prefix in "[a-z/?&=;]{0,12}", value in "[A-Za-z0-9]{1,12}") {
        let given = format!("{prefix}&password={value}&x=1");
        let shown = text(&redaction().pairs(given.as_bytes()));
        prop_assert!(shown.contains("password=[redacted]&x=1"), "{}", shown);
    }
}
