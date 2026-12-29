// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a list's file holds, what a list refuses, and the load errors (D28).

use std::fmt::Write as _;
use std::io;

use super::*;
use crate::config::{Config, ConfigError};

fn parse(lists: &str) -> Result<Config, ConfigError> {
    Config::from_yaml(
        &format!("bind: 127.0.0.1:1\nlists:\n{lists}"),
        Path::new("test.yaml"),
    )
}

fn refused(lists: &str) -> String {
    parse(lists).expect_err("the config is refused").to_string()
}

/// The one list of `keys`, one key a line, built from the source `/dir/a`, which holds `content`.
fn build(keys: &str, content: &[u8]) -> AddressSet {
    let mut text = String::from("  - name: l\n");
    for line in keys.lines() {
        writeln!(text, "    {line}").expect("a String takes any text");
    }
    let config = parse(&text).expect("the test list is valid");
    config.lists[0]
        .build(Path::new("/dir"), &|path| {
            assert_eq!(path, Path::new("/dir/a"));
            Ok(content.to_vec())
        })
        .expect("the file is read")
}

const TEXT: &str = "sources: [{file: a}]";
const JSONL: &str = "sources: [{file: a, format: jsonl, field: ip}]";

fn holds(list: &AddressSet, address: &str) -> bool {
    list.contains(address.parse().expect("a test address"))
}

/// The entries taken, the invalid ones and the too broad ones of the first source.
fn counts(list: &AddressSet) -> (u32, u32, u32) {
    let source = &list.sources[0];
    (source.entries, source.invalid, source.too_broad)
}

#[test]
fn a_text_line_is_its_first_word_before_a_comment() {
    let list = build(
        TEXT,
        b"# a comment\n; another\n\n   \n192.0.2.1\n  198.51.100.0/24 ; SBL1\n203.0.113.7#x\r\n\t2001:db8::/32\tnote\r\n192.0.2.9 \xe9t\xe9",
    );
    assert_eq!(counts(&list), (5, 0, 0));
    for inside in [
        "192.0.2.1",
        "198.51.100.0",
        "198.51.100.255",
        "203.0.113.7",
        "2001:db8:ffff::1",
        "192.0.2.9",
    ] {
        assert!(holds(&list, inside), "{inside}");
    }
    for outside in [
        "192.0.2.0",
        "192.0.2.2",
        "198.51.101.0",
        "198.51.99.255",
        "2001:db9::",
        "::1",
    ] {
        assert!(!holds(&list, outside), "{outside}");
    }
}

/// Read by its first word alone, each would deny less than it says, unseen.
#[test]
fn a_text_line_of_two_addresses_or_a_prefix_apart_is_invalid() {
    for line in [
        "192.0.2.0 /24",
        "192.0.2.0 192.0.2.255 24",
        "192.0.2.0\t2001:db8::/32",
        // Line ends of CR alone.
        "192.0.2.0\r192.0.2.1\r",
    ] {
        let list = build(TEXT, line.as_bytes());
        assert_eq!(counts(&list), (0, 1, 0), "{line:?}");
    }
    // A number or a name is a note.
    let list = build(TEXT, b"192.0.2.1 24\n192.0.2.2 host.test");
    assert_eq!(counts(&list), (2, 0, 0));
}

#[test]
fn a_byte_order_mark_hides_no_entry() {
    let list = build(TEXT, b"\xef\xbb\xbf192.0.2.1\n192.0.2.2");
    assert_eq!(counts(&list), (2, 0, 0));
    assert!(holds(&list, "192.0.2.1"));
    let list = build(JSONL, b"\xef\xbb\xbf{\"ip\":\"192.0.2.1\"}");
    assert_eq!(counts(&list), (1, 0, 0));
}

#[test]
fn a_jsonl_line_is_the_text_at_its_field() {
    let list = build(
        JSONL,
        b"{\"ip\":\"192.0.2.1\",\"other\":1}\n\n \r\n{\"x\":{\"ip\":\"1.1.1.1\"},\"ip\":\"2001:db8::/48\"}\r\n",
    );
    assert_eq!(counts(&list), (2, 0, 0));
    assert!(holds(&list, "192.0.2.1"));
    assert!(holds(&list, "2001:db8::9"));
    assert!(!holds(&list, "1.1.1.1"));
}

/// The last line of each Spamhaus file is one of metadata.
#[test]
fn a_jsonl_object_without_the_field_is_no_entry() {
    let list = build(
        JSONL,
        b"{\"ip\":\"192.0.2.1\"}\n{\"type\":\"metadata\",\"records\":1}\n",
    );
    assert_eq!(counts(&list), (1, 0, 0));
    assert_eq!(list.warnings().count(), 0);
}

#[test]
fn an_entry_that_is_no_address_is_counted_and_the_others_stay() {
    let list = build(
        TEXT,
        b"nope\n192.0.2.1/33\n\xff\xfe\n192.0.2.1\n192.0.2.300\n",
    );
    assert_eq!(counts(&list), (1, 4, 0));
    assert!(holds(&list, "192.0.2.1"));
    let list = build(
        JSONL,
        b"192.0.2.9\n{\"ip\":\"192.0.2.1\"}\n{\"ip\":3}\n[\"192.0.2.9\"]\n{\"ip\":\"192.0.2.9 x\"}\n{\"ip\":\"192.0.2.9\"",
    );
    assert_eq!(counts(&list), (1, 5, 0));
    assert!(holds(&list, "192.0.2.1"));
    assert!(!holds(&list, "192.0.2.9"));
}

#[test]
fn an_entry_broader_than_min_prefix_is_counted_and_left_out() {
    let list = build(
        TEXT,
        b"10.0.0.0/8\n12.0.0.0/7\n0.0.0.0/0\n2001:db8::/29\n2a00::/28\n::/0\n::ffff:16.0.0.0/103\n::ffff:11.0.0.0/104",
    );
    assert_eq!(counts(&list), (3, 0, 5));
    assert_eq!(list.warnings().count(), 1);
    assert!(holds(&list, "10.1.1.1") && holds(&list, "11.1.1.1") && holds(&list, "2001:db8::1"));
    assert!(!holds(&list, "12.0.0.1") && !holds(&list, "16.0.0.1") && !holds(&list, "2a00::1"));

    // Each family's own, the other's default kept.
    let content = b"12.0.0.0/7\n2a00::/28\n192.0.0.0/16\n2001:db8::/48";
    let list = build(&format!("{TEXT}\nmin_prefix: {{ipv4: 7}}"), content);
    assert_eq!(counts(&list), (3, 0, 1));
    assert!(holds(&list, "13.0.0.1") && !holds(&list, "2a00::1"));
    let list = build(
        &format!("{TEXT}\nmin_prefix: {{ipv4: 24, ipv6: 28}}"),
        content,
    );
    assert_eq!(counts(&list), (2, 0, 2));
    assert!(!holds(&list, "192.0.0.1") && holds(&list, "2a00::1"));
    // The widest and the narrowest a list may ask for.
    let list = build(
        &format!("{TEXT}\nmin_prefix: {{ipv4: 0, ipv6: 0}}"),
        b"0.0.0.0/0\n::/0",
    );
    assert!(holds(&list, "0.0.0.0") && holds(&list, "255.255.255.255"));
    assert!(holds(&list, "::") && holds(&list, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"));
    let list = build(
        &format!("{TEXT}\nmin_prefix: {{ipv4: 32, ipv6: 128}}"),
        b"192.0.2.1\n192.0.2.0/31\n2001:db8::1\n2001:db8::/127",
    );
    assert_eq!(counts(&list), (2, 0, 2));
}

#[test]
fn an_ipv4_mapped_address_is_ipv4_in_the_file_and_in_the_request() {
    let list = build(TEXT, b"192.0.2.0/24\n::ffff:198.51.100.1");
    assert!(holds(&list, "::ffff:192.0.2.9"));
    assert!(holds(&list, "198.51.100.1"));
    assert!(holds(&list, "::ffff:198.51.100.1"));
    assert!(!holds(&list, "::ffff:192.0.3.9"));
}

#[test]
fn a_list_is_the_union_of_its_sources_and_counts_each() {
    let config = parse(
        "  - name: l\n    sources: [{file: a}, {file: /abs/b, format: jsonl, field: ip}, {file: c, format: text}]\n",
    )
    .expect("a list of three sources");
    let list = config.lists[0]
        .build(Path::new("/dir"), &|path| match path.to_str() {
            Some("/dir/a") => Ok(b"192.0.2.1\nx\n".to_vec()),
            Some("/abs/b") => Ok(b"{\"ip\":\"192.0.2.2\"}\n{\"ip\":\"192.0.2.1\"}".to_vec()),
            Some("/dir/c") => Ok(b"0.0.0.0/0".to_vec()),
            _ => Err(io::Error::other("another path")),
        })
        .expect("the files are read");
    assert!(holds(&list, "192.0.2.1") && holds(&list, "192.0.2.2") && !holds(&list, "192.0.2.3"));
    let filled = |file: &str, entries, invalid, too_broad| Filled {
        source: Arc::from(file),
        entries,
        invalid,
        too_broad,
    };
    assert_eq!(
        list.sources,
        [
            filled("a", 1, 1, 0),
            filled("/abs/b", 2, 0, 0),
            filled("c", 0, 0, 1)
        ]
    );
    let warnings: Vec<String> = list.warnings().map(|warning| warning.to_string()).collect();
    assert_eq!(
        warnings,
        [
            r#"list "l": took 1 entries of "a", and skipped 1 that are no address or range and 0 broader than `min_prefix`"#,
            r#"list "l": took 0 entries of "c", and skipped 0 that are no address or range and 1 broader than `min_prefix`"#
        ]
    );
}

#[test]
fn a_file_that_cannot_be_read_fails_with_the_list_and_its_path() {
    let config = parse("  - name: l\n    sources: [{file: a}]\n").expect("a list");
    let error = config.lists[0]
        .build(Path::new("/dir"), &|_| Err(io::Error::other("gone")))
        .expect_err("the file is not read");
    assert_eq!(error.to_string(), r#"list "l": cannot read /dir/a: gone"#);
}

#[test]
fn a_file_that_gives_no_address_is_an_empty_list_and_warns() {
    let list = build(TEXT, b"");
    assert_eq!(counts(&list), (0, 0, 0));
    assert!(!holds(&list, "0.0.0.0") && !holds(&list, "::"));
    assert_eq!(list.warnings().count(), 1);
    // A wrong `field`.
    let list = build(JSONL, b"{\"cidr\":\"192.0.2.1\"}");
    assert_eq!(counts(&list), (0, 0, 0));
    assert_eq!(list.warnings().count(), 1);
}

// ---------------------------------------------------------------------------------------------------------------
// The config.

#[test]
fn a_config_without_lists_has_none() {
    let config = Config::from_yaml("bind: 127.0.0.1:1\n", Path::new("test.yaml")).expect("valid");
    assert_eq!(config.lists, []);
}

#[test]
fn a_bad_list_is_refused_with_its_name_and_line() {
    for (list, said) in [
        ("name: ''\n    sources: [{file: a}]", "empty `name`"),
        ("name: l\n    sources: []", "`sources` is an empty list"),
        (
            "name: l\n    sources: [{file: a}, {file: a, format: jsonl, field: ip}]",
            r#"two sources have the label "a""#,
        ),
        (
            "name: l\n    sources: [{http: 'https://h/a?s3cret'}, {http: 'https://h/a?b'}]",
            r#"two sources have the label "https://h/a" in"#,
        ),
        (
            "name: l\n    sources: [{file: a}]\n    min_prefix: {ipv4: 33}",
            "`min_prefix` is over 32",
        ),
        (
            "name: l\n    sources: [{file: a}]\n    min_prefix: {ipv6: 129}",
            "`min_prefix` is over 32 for `ipv4` or 128",
        ),
    ] {
        let error = refused(&format!("  - {list}\n"));
        assert!(error.contains(said), "{error}");
        assert!(error.contains("line 3"), "{error}");
        assert!(
            error.contains(r#"list "l""#) || error.contains(r#"list """#),
            "{error}"
        );
    }
}

#[test]
fn a_bad_source_is_refused_with_its_line() {
    for (source, said) in [
        ("{file: ''}", "`file` is an empty path"),
        ("{file: a, format: jsonl}", "needs `field`"),
        ("{file: a, field: ip}", "`field` is for `format: jsonl`"),
        ("{file: a, format: csv}", "csv"),
        ("{format: text}", "one of `file`, `http` and `crowdsec`"),
        ("{file: }", "one of `file`, `http` and `crowdsec`"),
        (
            "{file: a, http: 'https://h/a'}",
            "one of `file`, `http` and `crowdsec`",
        ),
        ("{file: a, interval: 1h}", "are for `http`"),
        ("{file: a, max_bytes: 1}", "are for `http`"),
        ("{file: a, ca_file: b}", "are for `http`"),
        (
            "{http: 'https://h/a', ca_file: ''}",
            "`ca_file` is an empty path",
        ),
        ("{http: 'https://h/a', max_bytes: 0}", ""),
        (
            "{http: 'https://h/a', interval: 59s}",
            "between 1m and 168h",
        ),
        (
            "{http: 'https://h/a', interval: 169h}",
            "between 1m and 168h",
        ),
        (
            "{http: 'https://h/a', field: ip}",
            "`field` is for `format: jsonl`",
        ),
    ] {
        let error = refused(&format!("  - name: l\n    sources:\n      - {source}\n"));
        assert!(error.contains(said), "{source}: {error}");
        assert!(error.contains("line 5"), "{source}: {error}");
    }
}

#[test]
fn a_duplicate_name_is_refused() {
    let error = refused(
        "  - {name: l, sources: [{file: a}]}\n  - {name: m, sources: [{file: a}]}\n  - {name: l, sources: [{file: b}]}\n",
    );
    assert!(error.contains(r#"list "l": defined twice"#), "{error}");
}

/// No key of a `crowdsec` source may be on another, nor the reverse, whatever the build.
#[test]
fn a_key_of_another_source_is_refused() {
    let lapi = "crowdsec: 'http://lapi', api_key_file: k";
    for (source, said) in [
        (
            "file: a, api_key_file: k",
            "`api_key_file` and `full_interval` are for `crowdsec`",
        ),
        (
            "http: 'https://h/a', api_key_file: k",
            "`api_key_file` and `full_interval` are for `crowdsec`",
        ),
        (
            "file: a, full_interval: 1h",
            "`api_key_file` and `full_interval` are for `crowdsec`",
        ),
        (
            "http: 'https://h/a', full_interval: 1h",
            "`api_key_file` and `full_interval` are for `crowdsec`",
        ),
        (
            &format!("{lapi}, max_bytes: 1"),
            "`max_bytes` and `ca_file` are for `http`",
        ),
        (
            &format!("{lapi}, ca_file: c"),
            "`max_bytes` and `ca_file` are for `http`",
        ),
        (
            &format!("{lapi}, format: text"),
            "are for `file` and `http`",
        ),
        (&format!("{lapi}, field: ip"), "are for `file` and `http`"),
        (&format!("{lapi}, file: a"), "a source has one of"),
        (
            &format!("{lapi}, http: 'https://h/a'"),
            "a source has one of",
        ),
        ("api_key_file: k", "a source has one of"),
    ] {
        let error = refused(&format!(
            "  - name: l\n    sources:\n      - {{{source}}}\n"
        ));
        assert!(error.contains(said), "{source}: {error}");
        assert!(error.contains("line 5"), "{source}: {error}");
    }
}

#[cfg(not(feature = "crowdsec"))]
#[test]
fn a_crowdsec_source_is_refused_by_a_build_without_it() {
    let error = refused(
        "  - name: l\n    sources:\n      - {crowdsec: 'http://s3cret@lapi', api_key_file: s3cret}\n",
    );
    assert!(
        error
            .contains("this build has no `crowdsec` source: it needs the cargo feature `crowdsec`"),
        "{error}"
    );
    assert!(
        error.contains("line 5") && !error.contains("s3cret"),
        "{error}"
    );
}

#[cfg(feature = "crowdsec")]
#[test]
fn a_crowdsec_source_is_a_url_a_key_file_and_an_interval() {
    let of = |intervals: &str| {
        let text = format!("{{crowdsec: 'http://lapi:8080/a', api_key_file: k{intervals}}}");
        match source(&text).origin {
            Origin::Crowdsec(source) => source,
            other => panic!("{other:?}"),
        }
    };
    let made = |interval, full_interval| {
        bans::Source::new(
            "http://lapi:8080/a".to_owned(),
            Some("k".to_owned()),
            Some(Duration::from_secs(interval)),
            Some(Duration::from_secs(full_interval)),
        )
        .unwrap()
    };
    assert_eq!(of(""), made(10, 3600));
    assert_eq!(of(", interval: 1s"), made(1, 3600));
    assert_eq!(of(", interval: 1h"), made(3600, 3600));
    assert_eq!(of(", full_interval: 1m"), made(10, 60));
    assert_eq!(of(", full_interval: 24h"), made(10, 86_400));
    assert_eq!(of(", interval: 1m, full_interval: 1m"), made(60, 60));

    for (source, said) in [
        ("crowdsec: 'http://lapi'", "needs `api_key_file`"),
        (
            "crowdsec: 'http://lapi', api_key_file: ''",
            "needs `api_key_file`",
        ),
        (
            "crowdsec: 'https://lapi/s3cret', api_key_file: k",
            "there is no TLS",
        ),
        (
            "crowdsec: 's3cret', api_key_file: k",
            "does not start with `http://`",
        ),
        (
            "crowdsec: 'http://s3cret@lapi', api_key_file: k",
            "is not valid",
        ),
        (
            "crowdsec: 'http://lapi/?key=s3cret', api_key_file: k",
            "is not valid",
        ),
        (
            "crowdsec: 'http://lapi/v1', api_key_file: k",
            "ends in `/v1`",
        ),
        // Where a key may be put by mistake: the value is not shown.
        (
            "crowdsec: 'http://lapi', api_key: s3cret",
            "unknown field `api_key`",
        ),
        ("api_key: s3cret, crowdsec: lapi", "unknown field `api_key`"),
        ("api_key: s3cret", "unknown field `api_key`"),
        ("crowdsec: {url: lapi, api_key: s3cret}", ""),
    ] {
        let error = refused(&format!(
            "  - name: l\n    sources:\n      - {{{source}}}\n"
        ));
        assert!(
            error.contains(said) && error.contains("line 5"),
            "{source}: {error}"
        );
        assert!(!error.contains("s3cret"), "{source}: {error}");
    }
    let block = refused(
        "  - name: l\n    sources:\n      - interval: 10s\n        api_key: s3cret\n        crowdsec: lapi\n",
    );
    assert!(
        block.contains("line 6") && !block.contains("s3cret"),
        "{block}"
    );
    // Far from the URL, which hides the lines around it too.
    for name in ["key", "apikey", "api-key", "apiKey", "token"] {
        let far = refused(&format!(
            "  - name: l\n    sources:\n      - crowdsec: 'http://lapi'\n        interval: 10s\n\n\n\n\n        {name}: s3cret\n"
        ));
        assert!(
            far.contains(&format!("unknown field `{name}`")) && !far.contains("s3cret"),
            "{far}"
        );
    }

    let two = refused(
        "  - name: l\n    sources: [{crowdsec: 'http://a', api_key_file: k}, {file: f}, {crowdsec: 'http://b', api_key_file: k}]\n",
    );
    assert!(two.contains(r#"list "l": two `crowdsec` sources"#), "{two}");
}

#[cfg(feature = "crowdsec")]
#[test]
fn an_interval_of_a_crowdsec_source_out_of_its_bounds_is_refused() {
    for (intervals, said) in [
        (
            "interval: 999ms",
            "`interval` of `crowdsec` is not between 1s and 1h",
        ),
        (
            "interval: 3601s",
            "`interval` of `crowdsec` is not between 1s and 1h",
        ),
        (
            "full_interval: 59s",
            "`full_interval` is not between 1m and 24h",
        ),
        (
            "full_interval: 86401s",
            "`full_interval` is not between 1m and 24h",
        ),
        (
            "interval: 61s, full_interval: 1m",
            "`full_interval` is shorter than `interval`",
        ),
    ] {
        let error = refused(&format!(
            "  - name: l\n    sources:\n      - {{crowdsec: 'http://lapi', api_key_file: k, {intervals}}}\n"
        ));
        assert!(
            error.contains(said) && error.contains("line 5"),
            "{intervals}: {error}"
        );
    }
}

/// The one source of a config, `source`.
fn source(source: &str) -> Source {
    let config = parse(&format!("  - name: l\n    sources: [{source}]\n")).expect("a source");
    config.lists[0].sources[0].clone()
}

#[test]
fn an_http_source_has_the_defaults_of_d81() {
    let http = |text: &str| {
        let Origin::Http(http) = source(text).origin else {
            panic!("no `http` source: {text}");
        };
        http
    };
    let plain = http("{http: 'https://lists.test/a?key=s3cret'}");
    assert_eq!(plain.interval, Duration::from_secs(3600));
    assert_eq!(plain.max_bytes.get(), 33_554_432);
    assert_eq!(plain.ca_file, None);
    assert_eq!(plain.url.full, "https://lists.test/a?key=s3cret");
    assert_eq!(&*plain.url.label, "https://lists.test/a");
    let debug = format!("{:?}", plain.url);
    assert!(debug.contains("https://lists.test/a") && !debug.contains("s3cret"));
    let set = http("{http: 'https://h/', interval: 1m, max_bytes: 5, ca_file: ca.pem}");
    assert_eq!(set.interval, Duration::from_secs(60));
    assert_eq!(set.max_bytes.get(), 5);
    assert_eq!(set.ca_file.as_deref(), Some("ca.pem"));
    assert_eq!(
        http("{http: 'https://h/', interval: 168h}")
            .interval
            .as_secs(),
        604_800
    );
}

#[test]
fn a_url_is_https_with_a_host_and_no_userinfo_or_fragment() {
    for (url, label) in [
        ("https://h", "https://h"),
        ("https://h?a", "https://h"),
        ("https://h:8443/a?b=/@:", "https://h:8443/a"),
        ("https://[::1]/a@b", "https://[::1]/a@b"),
        ("https://[::1]:443/", "https://[::1]:443/"),
    ] {
        assert_eq!(source(&format!("{{http: '{url}'}}")).label(), label);
    }
    for (url, said) in [
        ("http://h/s3cret", "takes an `https://` URL"),
        ("s3cret", "takes an `https://` URL"),
        ("https://s3cret@h/", "a user or a password"),
        ("https://u:$h/", "a user or a password"),
        ("https://u:$h/#x", "a user or a password"),
        ("https://h/#s3cret", "a fragment"),
        ("https://h#s3cret", "a fragment"),
        ("https:///s3cret", "is not valid"),
        ("https://:443/s3cret", "is not valid"),
        ("https://u:s3cret/x@h/", "is not valid"),
        ("https://h:65536/s3cret", "is not valid"),
        ("https://h/s3cret x", "is not valid"),
        ("https://h/s3cret\u{e9}", "is not valid"),
    ] {
        // Written whole, a scanner takes the password for a real one.
        let url = url.replace('$', "s3cret@");
        let error = refused(&format!("  - name: l\n    sources: [{{http: '{url}'}}]\n"));
        assert!(error.contains(said), "{url}: {error}");
        assert!(!error.contains("s3cret"), "{error}");
    }
}

/// The line of an error is told, and not shown: the URL beside it may hold a secret.
#[test]
fn an_error_beside_a_url_does_not_show_it() {
    for source in [
        "{http: 'https://h/a?s3cret', intervall: 1h}",
        "{http: 'https://h/a?s3cret', interval: 1}",
        "{http: 'https://h/a?s3cret', max_bytes: -1}",
        "{url: 'https://h/a?s3cret'}",
        "'https://h/a?s3cret'",
        "{http: ['https://h/a?s3cret']}",
        "{http: 'https://h/a?s3cret'",
        "{http: 'HTTPS://h/a?token=s3cret', intervall: 1h}",
        "{url: 'h/a?token=s3cret'}",
        "{http: \"\\x68ttps://h/s3cret\", intervall: 1h}",
        // The start of the URL is too far from the error to be shown beside it.
        &format!(
            "{{http: 'https://h/a?{}s3cret', intervall: 1h}}",
            "x".repeat(99)
        ),
        // A very long line has the parser cut those around it, here past the start of the URL.
        &format!(
            "{{http: 'https://h/a?{}s3cret',\n{}intervall: 1h}} # {}",
            "x".repeat(50),
            " ".repeat(99),
            "x".repeat(5000)
        ),
    ] {
        let error = refused(&format!("  - name: l\n    sources:\n      - {source}\n"));
        assert!(error.contains("line "), "{error}");
        assert!(!error.contains("s3cret"), "{source}: {error}");
    }
}

/// Files and `http` sources are one list, and a load fills the files alone.
#[cfg(feature = "lists-http")]
#[test]
fn an_http_source_is_an_empty_feed_beside_the_files() {
    let list = build(
        "sources: [{file: a}, {http: 'https://h/b?s3cret'}]",
        b"192.0.2.1",
    );
    assert!(holds(&list, "192.0.2.1"));
    assert_eq!(list.sources.len(), 1);
    assert_eq!(list.warnings().count(), 0);
    let feed = &list.feeds[0];
    assert_eq!(feed.held.load().filled.entries, 0);
    feed.held
        .store(Arc::new(feed.download.read(b"192.0.2.2\n::1")));
    assert!(holds(&list, "192.0.2.1") && holds(&list, "192.0.2.2"));
    assert!(holds(&list, "::ffff:192.0.2.2") && holds(&list, "::1"));
    assert!(!holds(&list, "192.0.2.3"));
    assert!(!format!("{list:?}").contains("s3cret"));
}

#[cfg(feature = "lists-http")]
#[test]
fn a_feed_is_kept_when_all_of_its_source_is_the_same_and_its_addresses_when_a_body_reads_the_same()
{
    let built = |keys: &str, source: &str, ca: &[u8]| {
        let text = format!("  - name: l\n    {keys}\n    sources: [{{file: f}}, {{{source}}}]\n");
        parse(&text).expect("a list").lists[0]
            .build(Path::new("/dir"), &|path| {
                Ok(if path.ends_with("f") {
                    b"192.0.2.1".to_vec()
                } else {
                    ca.to_vec()
                })
            })
            .expect("the files are read")
    };
    let kept = |list: &AddressSet, by: &mut AddressSet| {
        by.keep_feeds(std::slice::from_ref(list));
        Arc::ptr_eq(&by.feeds[0], &list.feeds[0])
    };
    let (keys, source) = ("min_prefix: {ipv4: 9}", "http: 'https://h/a?b', ca_file: c");
    let list = built(keys, source, b"one");
    let held = list.feeds[0].download.read(b"192.0.2.2");
    list.feeds[0].held.store(Arc::new(held));
    list.feeds[0].last_success.store(7, Ordering::Relaxed);
    assert!(kept(&list, &mut built(keys, source, b"one")));
    for (keys, source, ca, reads_as) in [
        ("min_prefix: {ipv4: 10}", source, "one", false),
        (keys, source, "two", true),
        (keys, "http: 'https://h/a?c', ca_file: c", "one", false),
        (keys, "http: 'https://h/a?b'", "one", true),
        (
            keys,
            "http: 'https://h/a?b', ca_file: c, interval: 2h",
            "one",
            true,
        ),
        (
            keys,
            "http: 'https://h/a?b', ca_file: c, max_bytes: 9",
            "one",
            true,
        ),
        (
            keys,
            "http: 'https://h/a?b', ca_file: c, format: jsonl, field: ip",
            "one",
            false,
        ),
    ] {
        let mut changed = built(keys, source, ca.as_bytes());
        assert!(!kept(&list, &mut changed), "{keys} {source} {ca}");
        let feed = &changed.feeds[0];
        let last_success = feed.last_success.load(Ordering::Relaxed);
        assert_eq!(last_success == 7, reads_as, "{keys} {source} {ca}");
        assert_eq!(
            holds(&changed, "192.0.2.2"),
            reads_as,
            "{keys} {source} {ca}"
        );
    }
    let mut renamed = built(keys, source, b"one");
    renamed.name = Arc::from("m");
    assert!(kept(&list, &mut renamed), "the name of the feed is its own");
}

#[cfg(not(feature = "lists-http"))]
#[test]
fn an_http_source_fails_the_load_of_a_build_without_it() {
    let config =
        parse("  - name: l\n    sources: [{http: 'https://h/a?s3cret'}]\n").expect("a list");
    let error = config.lists[0]
        .build(Path::new("/dir"), &|_| Ok(Vec::new()))
        .expect_err("the build has no `http` source");
    assert_eq!(
        error.to_string(),
        r#"list "l": "https://h/a": this build has no `http` source: it needs the cargo feature `lists-http`"#
    );
}
