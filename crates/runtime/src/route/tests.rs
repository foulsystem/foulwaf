//! The conditions, one test each, the load errors, and the properties of ranges and of the host suffix (D28).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use foulwaf_engine::Connection;
use proptest::prelude::*;

use super::*;
use crate::config::Config;
use crate::geo::Databases;
use crate::geo::tests::{GOOGLE, LINKOPING, databases};

/// A GET of `/` for `example.com`, from 192.0.2.1 to 203.0.113.5:443.
pub(crate) fn request() -> Request {
    Request {
        application: None,
        id: "t".to_owned(),
        connection: Connection {
            client_addr: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        },
        client_port: 40_000,
        server: ([203, 0, 113, 5], 443).into(),
        method: b"GET".to_vec(),
        uri: b"/".to_vec(),
        proto: b"HTTP/1.1".to_vec(),
        headers: vec![(b"Host".to_vec(), b"example.com".to_vec())],
        body: Vec::new(),
        body_truncated: None,
    }
}

fn with_uri(uri: &str) -> Request {
    Request {
        uri: uri.as_bytes().to_vec(),
        ..request()
    }
}

/// A request whose headers are `headers`, and nothing else of `request()` changed.
fn with_headers(headers: &[(&str, &str)]) -> Request {
    Request {
        headers: headers
            .iter()
            .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect(),
        ..request()
    }
}

fn with_client(address: &str) -> Request {
    Request {
        connection: Connection {
            client_addr: address.parse().expect("a test address"),
        },
        ..request()
    }
}

fn with_server(address: &str, port: u16) -> Request {
    Request {
        server: (address.parse::<IpAddr>().expect("a test address"), port).into(),
        ..request()
    }
}

/// The route named `r` that chooses `a`, with `conditions` as its `match`, one condition a line.
fn route(conditions: &str) -> Route {
    let mut routes = String::from("  - name: r\n    application: a\n    match:\n");
    for line in conditions.lines() {
        routes.push_str("      ");
        routes.push_str(line);
        routes.push('\n');
    }
    let mut config = parse(&routes).expect("the test route is valid");
    assert_eq!(config.routes.len(), 1);
    config.routes.remove(0)
}

/// Whether `route` matches `request`, whose client no database locates.
fn matches(route: &Route, request: &Request, lists: &[AddressSet]) -> bool {
    matches_in(&Databases::default(), route, request, lists)
}

fn matches_in(
    databases: &Databases,
    route: &Route,
    request: &Request,
    lists: &[AddressSet],
) -> bool {
    let client = Client::new(request.connection.client_addr, databases);
    route.matches(request, lists, &client)
}

fn holds(conditions: &str, request: &Request) -> bool {
    matches(&route(conditions), request, &[])
}

#[test]
fn an_empty_match_holds_for_every_request() {
    let catch_all = parse("  - name: r\n    application: b\n    match: {}\n")
        .expect("an empty match is a route")
        .routes
        .remove(0);
    assert!(matches(&catch_all, &request(), &[]));
    assert!(matches(&catch_all, &with_uri("/anything?x=1"), &[]));
}

#[test]
fn a_host_is_compared_lowercased_without_its_port_or_a_trailing_dot() {
    for header in [
        "example.com",
        "Example.COM",
        "example.com:8080",
        "example.com.:443",
        "EXAMPLE.com.",
        "example.com:",
        "  example.com  ",
    ] {
        assert!(
            holds(
                "host: {exact: example.com}",
                &with_headers(&[("Host", header)])
            ),
            "{header:?}"
        );
    }
    for header in [
        "example.org",
        "www.example.com",
        "example.com.evil",
        "example.com:80x",
    ] {
        assert!(
            !holds(
                "host: {exact: example.com}",
                &with_headers(&[("Host", header)])
            ),
            "{header:?}"
        );
    }
}

#[test]
fn a_bracketed_address_keeps_its_brackets_and_loses_its_port() {
    for header in ["[::1]:8080", "[::1]", "[::1]:"] {
        assert!(
            holds("host: {exact: '[::1]'}", &with_headers(&[("Host", header)])),
            "{header:?}"
        );
    }
    assert!(!holds(
        "host: {exact: '[::1]'}",
        &with_headers(&[("Host", "[::2]:80")])
    ));
    assert!(!holds(
        "host: {exact: '[::1]'}",
        &with_headers(&[("Host", "[::1]x")])
    ));
    assert!(!holds(
        "host: {exact: '[::1]'}",
        &with_headers(&[("Host", "[::1")])
    ));
    assert!(
        !holds("host: {regex: '.*'}", &with_headers(&[("Host", "[]")])),
        "brackets around nothing are no host"
    );
}

#[test]
fn a_host_that_is_no_host_holds_no_condition() {
    for header in [
        "",
        "a:b:c",
        "::1",
        "example.com:8080:80",
        ".",
        ":80",
        "[]:80x",
    ] {
        for condition in ["host: {regex: '.*'}", "host: {suffix: com}"] {
            assert!(
                !holds(condition, &with_headers(&[("Host", header)])),
                "{condition} {header:?}"
            );
        }
    }
}

#[test]
fn no_host_header_holds_no_host_condition() {
    let none = with_headers(&[("Accept", "*/*")]);
    assert!(!holds("host: {exact: example.com}", &none));
    assert!(!holds("host: {suffix: example.com}", &none));
    assert!(!holds("host: {regex: '.*'}", &none));
}

#[test]
fn several_host_headers_hold_when_they_name_one_host_and_otherwise_never() {
    let same = with_headers(&[("Host", "Example.com"), ("host", "example.com:443")]);
    assert!(holds("host: {exact: example.com}", &same));
    let differ = with_headers(&[("Host", "example.com"), ("Host", "evil.test")]);
    assert!(!holds("host: {exact: example.com}", &differ));
    assert!(!holds("host: {exact: evil.test}", &differ));
    assert!(!holds("host: {regex: '.*'}", &differ));
    let one_bad = with_headers(&[("Host", "example.com"), ("Host", "a:b:c")]);
    assert!(!holds("host: {exact: example.com}", &one_bad));
}

#[test]
fn a_host_suffix_ends_on_a_label() {
    let suffix = "host: {suffix: example.com}";
    for header in [
        "example.com",
        "a.example.com",
        "a.b.example.com:8080",
        "A.Example.COM.",
    ] {
        assert!(
            holds(suffix, &with_headers(&[("Host", header)])),
            "{header:?}"
        );
    }
    for header in [
        "badexample.com",
        "example.com.evil",
        "com",
        "xexample.com",
        "example.co",
    ] {
        assert!(
            !holds(suffix, &with_headers(&[("Host", header)])),
            "{header:?}"
        );
    }
}

#[test]
fn a_host_regex_reads_the_normalised_host() {
    let regex = "host: {regex: '^(www|api)\\.example\\.com$'}";
    assert!(holds(
        regex,
        &with_headers(&[("Host", "WWW.Example.com.:443")])
    ));
    assert!(holds(regex, &with_headers(&[("Host", "api.example.com")])));
    assert!(!holds(regex, &with_headers(&[("Host", "ftp.example.com")])));
}

#[test]
fn a_path_is_exact_a_prefix_or_a_regex_on_the_target_before_the_question_mark() {
    assert!(holds("path: {exact: /admin}", &with_uri("/admin")));
    assert!(holds("path: {exact: /admin}", &with_uri("/admin?x=1")));
    assert!(!holds("path: {exact: /admin}", &with_uri("/admin/")));
    assert!(!holds("path: {exact: /admin}", &with_uri("/Admin")));
    assert!(holds(
        "path: {prefix: /admin}",
        &with_uri("/admin/users?x=1")
    ));
    assert!(holds("path: {prefix: /admin}", &with_uri("/administrator")));
    assert!(!holds("path: {prefix: /admin}", &with_uri("/x/admin")));
    assert!(holds("path: {regex: '^/(a|b)/'}", &with_uri("/b/c?q")));
    assert!(!holds("path: {regex: '^/(a|b)/'}", &with_uri("/c/a/")));
    // The question mark ends the path, so a regex on it cannot read the query.
    assert!(!holds("path: {regex: 'x=1'}", &with_uri("/p?x=1")));
}

#[test]
fn a_path_is_compared_as_sent() {
    assert!(holds("path: {exact: /a%2Fb}", &with_uri("/a%2Fb")));
    assert!(!holds("path: {exact: /a/b}", &with_uri("/a%2Fb")));
    assert!(holds(
        "path: {prefix: /static/}",
        &with_uri("/static/../admin")
    ));
    // The first question mark only.
    assert!(holds("path: {exact: /p}", &with_uri("/p?a=?b")));
}

#[test]
fn a_query_regex_reads_what_follows_the_first_question_mark() {
    assert!(holds("query: {regex: '^a=1&'}", &with_uri("/p?a=1&b=2")));
    assert!(holds("query: {regex: 'b=\\?'}", &with_uri("/p?a=1&b=?")));
    assert!(!holds("query: {regex: '^b'}", &with_uri("/p?a=1&b=2")));
    assert!(holds("query: {regex: '^$'}", &with_uri("/p")));
    assert!(holds("query: {regex: '^$'}", &with_uri("/p?")));
    assert!(!holds("query: {regex: '.'}", &with_uri("/p")));
}

#[test]
fn a_method_and_a_protocol_are_exact() {
    assert!(holds("method: GET", &request()));
    assert!(!holds("method: POST", &request()));
    assert!(!holds("method: get", &request()));
    assert!(holds("proto: HTTP/1.1", &request()));
    assert!(!holds("proto: HTTP/2.0", &request()));
    let empty = Request {
        proto: Vec::new(),
        ..request()
    };
    assert!(!holds("proto: HTTP/1.1", &empty));
}

#[test]
fn a_header_is_present_exact_or_a_regex_on_one_of_its_values() {
    let headers = with_headers(&[
        ("X-Env", "staging"),
        ("x-env", "prod"),
        ("Empty", ""),
        ("Host", "example.com"),
    ]);
    assert!(holds("header: {name: X-ENV, present: true}", &headers));
    assert!(holds("header: {name: empty, present: true}", &headers));
    assert!(!holds("header: {name: x-other, present: true}", &headers));
    assert!(holds("header: {name: x-env, exact: prod}", &headers));
    assert!(holds("header: {name: x-env, exact: staging}", &headers));
    assert!(!holds("header: {name: x-env, exact: Prod}", &headers));
    assert!(holds("header: {name: empty, exact: ''}", &headers));
    assert!(holds("header: {name: x-env, regex: '^pro'}", &headers));
    assert!(!holds("header: {name: x-env, regex: '^dev'}", &headers));
    assert!(!holds("header: {name: x-other, regex: ''}", &headers));
}

#[test]
fn a_client_and_a_server_are_addresses_or_ranges() {
    assert!(holds("client: 192.0.2.1", &request()));
    assert!(holds("client: 192.0.2.0/24", &request()));
    assert!(!holds("client: 192.0.3.0/24", &request()));
    assert!(holds("client: 192.0.2.77/24", &request()));
    assert!(!holds("client: 192.0.2.2", &request()));
    assert!(holds("client: 0.0.0.0/0", &request()));
    assert!(holds("server: 203.0.113.0/24", &request()));
    assert!(!holds("server: 192.0.2.0/24", &request()));
    assert!(holds("client: 2001:db8::/32", &with_client("2001:db8::7")));
    assert!(!holds("client: 2001:db8::/32", &with_client("2001:db9::7")));
    assert!(holds("client: 2001:db8::7", &with_client("2001:db8::7")));
    assert!(!holds("client: 2001:db8::7", &with_client("2001:db8::8")));
    assert!(holds("server: '::1'", &with_server("::1", 80)));
}

#[test]
fn an_ipv4_mapped_address_is_read_as_ipv4_on_both_sides() {
    assert!(holds(
        "client: 192.0.2.0/24",
        &with_client("::ffff:192.0.2.9")
    ));
    assert!(holds("client: '::ffff:192.0.2.0/120'", &request()));
    assert!(holds("client: '::ffff:192.0.2.1'", &request()));
    assert!(holds(
        "client: '::ffff:192.0.2.0/120'",
        &with_client("::ffff:192.0.2.9")
    ));
    assert!(!holds("client: '::ffff:192.0.3.0/120'", &request()));
    assert!(holds("server: '::ffff:203.0.113.5'", &request()));
    assert!(holds(
        "server: 203.0.113.0/24",
        &with_server("::ffff:203.0.113.9", 443)
    ));
}

#[test]
fn a_block_of_ipv6_wider_than_the_mapped_range_takes_no_ipv4_address() {
    // D226: one bit shorter than `::ffff:0:0/96` is a block of IPv6.
    assert!(!holds("client: '::ffff:0:0/95'", &request()));
    assert!(!holds("client: '::/0'", &request()));
    assert!(holds("client: '::ffff:0:0/96'", &request()));
    assert!(holds("client: '::/0'", &with_client("2001:db8::1")));
}

#[test]
fn a_range_with_bits_after_its_prefix_is_masked() {
    let masked = Cidr::parse("192.0.2.77/24").expect("a range");
    assert_eq!(masked, Cidr::parse("192.0.2.0/24").expect("a range"));
    let masked = Cidr::parse("2001:db8:0:0:ffff::1/32").expect("a range");
    assert_eq!(masked, Cidr::parse("2001:db8::/32").expect("a range"));
}

#[test]
fn a_bare_address_is_one_address() {
    assert_eq!(
        Cidr::parse("192.0.2.1").expect("an address"),
        Cidr::parse("192.0.2.1/32").expect("a range")
    );
    assert_eq!(
        Cidr::parse("2001:db8::1").expect("an address"),
        Cidr::parse("2001:db8::1/128").expect("a range")
    );
}

/// The lists `office` (192.0.2.0/24) and `guests` (`2001:db8::/32`), built, and the config that has them, both databases
/// and the route `r`, with `conditions`.
fn with_lists(conditions: &str) -> (Config, Vec<AddressSet>) {
    let config = Config::from_yaml(
        &format!(
            "geo: {{country: c, asn: a}}\n{}  - name: r\n    application: a\n    match: {{{conditions}}}\nlists:\n  - {{name: office, sources: [{{file: office}}]}}\n  - {{name: guests, sources: [{{file: guests}}]}}\n",
            config("")
        ),
        Path::new("test.yaml"),
    )
    .expect("the config is valid");
    let read = |path: &Path| match path.to_str() {
        Some("office") => Ok(b"192.0.2.0/24".to_vec()),
        _ => Ok(b"2001:db8::/32".to_vec()),
    };
    let lists = config
        .lists
        .iter()
        .map(|list| list.build(Path::new(""), &read).expect("the file is read"))
        .collect();
    (config, lists)
}

#[test]
fn a_client_list_holds_when_one_of_its_lists_holds_the_client() {
    let elsewhere = with_client("198.51.100.1");
    let guest = with_client("2001:db8::7");
    for (conditions, office_holds, guest_holds) in [
        ("client_list: office", true, false),
        ("client_list: [guests]", false, true),
        ("client_list: [guests, office]", true, true),
        ("client_list: office, method: POST", false, false),
    ] {
        let (config, lists) = with_lists(conditions);
        let matches = |request: &Request| matches(&config.routes[0], request, &lists);
        assert_eq!(matches(&request()), office_holds, "{conditions}");
        assert_eq!(matches(&guest), guest_holds, "{conditions}");
        assert!(!matches(&elsewhere), "{conditions}");
    }
}

/// D234: every condition of the route must hold, `country`, `asn` and `client_list` among them.
#[test]
fn a_country_an_as_number_and_a_list_must_all_hold() {
    // Sweden, AS 29518, and no country, AS 15169; `office` holds neither.
    let (sweden, google) = (with_client(LINKOPING), with_client(GOOGLE));
    let databases = databases();
    for (conditions, of_sweden, of_google) in [
        ("country: {in: SE}, asn: {in: 29518}", true, false),
        ("country: {in: SE}, asn: {in: 15169}", false, false),
        ("country: {in: unknown}, asn: {in: 15169}", false, true),
        ("country: {in: SE}, client_list: office", false, false),
        ("country: {in: SE}, method: GET", true, false),
        ("country: {in: SE}, method: POST", false, false),
    ] {
        let (config, lists) = with_lists(conditions);
        let matches = |request| matches_in(&databases, &config.routes[0], request, &lists);
        assert_eq!(matches(&sweden), of_sweden, "{conditions}");
        assert_eq!(matches(&google), of_google, "{conditions}");
    }
    let (config, lists) = with_lists("country: {in: unknown}, client_list: office");
    assert!(matches_in(
        &databases,
        &config.routes[0],
        &request(),
        &lists
    ));
    assert!(!matches_in(&databases, &config.routes[0], &google, &lists));
}

#[test]
fn an_unknown_list_is_refused() {
    let error = refused("  - name: x\n    application: a\n    match: {client_list: nope}\n");
    assert!(
        error.contains(r#"route "x": list "nope" is not among `lists`"#),
        "{error}"
    );
}

/// A `match` of a `client_list`, a `country` or an `asn` alone is not the empty one, which only the last route may have.
#[test]
fn a_route_on_a_list_or_a_location_alone_may_come_before_another() {
    for condition in ["client_list: l", "country: {in: SE}", "asn: {in: 1}"] {
        let text = format!(
            "geo: {{country: c, asn: a}}\n{}  - {{name: x, application: a, match: {{{condition}}}}}\n  - {{name: y, application: b, match: {{}}}}\nlists: [{{name: l, sources: [{{file: f}}]}}]\n",
            config("")
        );
        let config = Config::from_yaml(&text, Path::new("test.yaml")).expect("two routes");
        assert_eq!(config.routes.len(), 2);
    }
}

#[test]
fn a_server_port_is_one_of_the_ports() {
    assert!(holds("server_port: 443", &request()));
    assert!(holds("server_port: [80, 443]", &request()));
    assert!(!holds("server_port: [80, 8443]", &request()));
}

#[test]
fn a_condition_given_a_list_holds_when_one_item_does() {
    assert!(holds("method: [POST, GET]", &request()));
    assert!(!holds("method: [POST, PUT]", &request()));
    assert!(holds("path: [{exact: /a}, {prefix: /b}]", &with_uri("/b")));
    assert!(holds(
        "host: [{exact: other.test}, {suffix: example.com}]",
        &request()
    ));
    assert!(holds("client: [10.0.0.0/8, 192.0.2.0/24]", &request()));
    assert!(!holds("client: [10.0.0.0/8, 172.16.0.0/12]", &request()));
    assert!(holds(
        "header: [{name: x-a, present: true}, {name: host, exact: example.com}]",
        &request()
    ));
}

#[test]
fn every_condition_of_a_match_must_hold() {
    let all = "host: {suffix: example.com}\nmethod: GET\npath: {prefix: /api}\nserver_port: 443";
    let api = with_uri("/api/v1");
    assert!(holds(all, &api));
    assert!(!holds(all, &request()));
    assert!(!holds(
        all,
        &Request {
            method: b"POST".to_vec(),
            ..api.clone()
        }
    ));
    assert!(!holds(
        all,
        &Request {
            server: ([203, 0, 113, 5], 80).into(),
            ..api
        }
    ));
}

// ---------------------------------------------------------------------------------------------------------------
// Load: what a config says, and what it refuses.

fn config(routes: &str) -> String {
    format!("bind: 127.0.0.1:1\napplications:\n  - name: a\n  - name: b\nroutes:\n{routes}")
}

fn parse(routes: &str) -> Result<Config, crate::config::ConfigError> {
    Config::from_yaml(&config(routes), Path::new("test.yaml"))
}

fn refused(routes: &str) -> String {
    parse(routes)
        .expect_err("the config is refused")
        .to_string()
}

#[test]
fn routes_parse_in_file_order_with_their_application() {
    let config = parse(
        "  - name: api\n    application: a\n    match: {path: {prefix: /api}}\n  - name: rest\n    application: b\n    match: {}\n",
    )
    .expect("two routes");
    let routes: Vec<_> = config
        .routes
        .iter()
        .map(|route| {
            (
                route.name.as_str(),
                config.applications[route.application].name.as_str(),
            )
        })
        .collect();
    assert_eq!(routes, [("api", "a"), ("rest", "b")]);
    assert_eq!(parse_without_routes().routes, Vec::<Route>::new());
}

fn parse_without_routes() -> Config {
    Config::from_yaml("bind: 127.0.0.1:1\n", Path::new("test.yaml")).expect("no routes")
}

#[test]
fn the_conditions_not_built_yet_are_unknown_keys() {
    for key in ["action: deny", "shadow: b", "shadow_sample: 0.1"] {
        let error = refused(&format!(
            "  - name: x\n    application: a\n    match: {{}}\n    {key}\n"
        ));
        assert!(
            error.contains(key.split(':').next().unwrap_or_default()),
            "{error}"
        );
    }
}

#[test]
fn an_unknown_condition_or_key_names_itself_and_its_line() {
    let error = refused("  - name: x\n    application: a\n    match:\n      hots: {exact: a}\n");
    assert!(
        error.contains("hots") && error.contains("line 9"),
        "{error}"
    );
    let error = refused("  - name: x\n    application: a\n    match:\n      host: {exactly: a}\n");
    assert!(
        error.contains("exactly") && error.contains("line 9"),
        "{error}"
    );
}

#[test]
fn a_route_without_an_application_or_a_match_is_refused() {
    let error = refused("  - name: x\n    match: {}\n");
    assert!(
        error.contains(r#"route "x""#) && error.contains("no `application`"),
        "{error}"
    );
    assert!(error.contains("line 6"), "{error}");
    let error = refused("  - name: x\n    application: a\n");
    assert!(
        error.contains(r#"route "x""#) && error.contains("no `match`"),
        "{error}"
    );
    let error = refused("  - application: a\n    match: {}\n");
    assert!(error.contains("name"), "{error}");
}

#[test]
fn a_route_with_an_empty_name_is_refused() {
    let error = refused("  - name: ''\n    application: a\n    match: {}\n");
    assert!(
        error.contains("empty `name`") && error.contains("line 6"),
        "{error}"
    );
}

#[test]
fn a_duplicate_name_is_refused() {
    let error = refused(
        "  - name: x\n    application: a\n    match: {method: GET}\n  - name: x\n    application: b\n    match: {}\n",
    );
    assert!(
        error.contains(r#"route "x""#) && error.contains("defined twice"),
        "{error}"
    );
}

#[test]
fn an_unknown_application_is_refused() {
    let error = refused("  - name: x\n    application: nope\n    match: {}\n");
    assert!(
        error.contains(r#"route "x""#) && error.contains(r#""nope""#),
        "{error}"
    );
    assert!(error.contains("not among `applications`"), "{error}");
}

#[test]
fn an_empty_match_is_refused_unless_the_route_is_the_last() {
    let error = refused(
        "  - name: all\n    application: a\n    match: {}\n  - name: api\n    application: b\n    match: {method: GET}\n",
    );
    assert!(
        error.contains(r#"route "all""#) && error.contains("last"),
        "{error}"
    );
    parse("  - name: api\n    application: b\n    match: {method: GET}\n  - name: all\n    application: a\n    match: {}\n")
        .expect("an empty match last");
    parse("  - name: all\n    application: a\n    match: {}\n").expect("an empty match alone");
}

#[test]
fn a_bad_regex_is_refused_in_each_condition_that_takes_one() {
    for condition in [
        "host: {regex: '('}",
        "path: {regex: '['}",
        "query: {regex: '*'}",
        "header: {name: x, regex: '(?P<'}",
    ] {
        let error = refused(&format!(
            "  - name: x\n    application: a\n    match:\n      {condition}\n"
        ));
        assert!(
            error.contains(r#"route "x""#) && error.contains("regex"),
            "{condition}: {error}"
        );
        assert!(error.contains("line 6"), "{condition}: {error}");
    }
}

#[test]
fn a_regex_over_the_size_limit_is_refused() {
    let error = refused(
        "  - name: x\n    application: a\n    match:\n      path: {regex: '(a{1000}){1000}'}\n",
    );
    assert!(
        error.contains(r#"route "x""#) && error.contains("regex"),
        "{error}"
    );
}

#[test]
fn a_bad_address_or_range_is_refused() {
    for value in [
        "nope",
        "192.0.2.1/33",
        "2001:db8::/129",
        "192.0.2.1/",
        "192.0.2.1/+8",
        "192.0.2.1/-1",
        "/8",
        "192.0.2.1/8/8",
        "192.0.2.256",
        "192.0.2.1:80",
        "'[::1]'",
        "''",
    ] {
        for key in ["client", "server"] {
            let error = refused(&format!(
                "  - name: x\n    application: a\n    match:\n      {key}: {value}\n"
            ));
            assert!(error.contains(r#"route "x""#), "{key} {value}: {error}");
            assert!(error.contains("line 6"), "{key} {value}: {error}");
        }
    }
}

#[test]
fn a_bad_port_is_refused() {
    for (value, line) in [
        ("0", 6),
        ("65536", 6),
        ("[80, 0]", 6),
        ("-1", 9),
        ("http", 9),
        ("80.5", 9),
    ] {
        let error = refused(&format!(
            "  - name: x\n    application: a\n    match:\n      server_port: {value}\n"
        ));
        assert!(error.contains(&format!("line {line}")), "{value}: {error}");
        assert!(
            line == 9 || error.contains(r#"route "x""#),
            "{value}: {error}"
        );
    }
}

#[test]
fn an_empty_list_or_value_is_refused() {
    for condition in [
        "host: []",
        "host:",
        "path: []",
        "method: []",
        "client: []",
        "client_list: []",
        "client_list:",
        "server_port: []",
        "method: ''",
        "proto: ''",
        "host: {exact: ''}",
        "host: {suffix: ''}",
        "path: {exact: ''}",
        "path: {prefix: ''}",
        "header: {name: '', present: true}",
    ] {
        let error = refused(&format!(
            "  - name: x\n    application: a\n    match:\n      {condition}\n"
        ));
        assert!(error.contains(r#"route "x""#), "{condition}: {error}");
        assert!(error.contains("line 6"), "{condition}: {error}");
    }
}

#[test]
fn a_condition_with_none_or_several_of_its_keys_is_refused() {
    for condition in [
        "host: {}",
        "host: {exact: a, suffix: a}",
        "path: {exact: /a, prefix: /a}",
        "path: {}",
        "header: {name: x}",
        "header: {name: x, present: true, exact: a}",
        "header: {name: x, exact: a, regex: a}",
        "header: {present: true}",
        "header: {name: x, present: false}",
    ] {
        let error = refused(&format!(
            "  - name: x\n    application: a\n    match:\n      {condition}\n"
        ));
        assert!(error.contains("line "), "{condition}: {error}");
    }
}

#[test]
fn a_host_pattern_is_written_as_the_host_is_compared() {
    for pattern in [
        "Example.com",
        "example.com:80",
        "example.com.",
        "'[::1'",
        "'*.example.com'",
        "example.com/x",
        "'a.test,b.test'",
        "'a.test b.test'",
        "exämple.com",
    ] {
        let error = refused(&format!(
            "  - name: x\n    application: a\n    match:\n      host: {{exact: {pattern}}}\n"
        ));
        assert!(
            error.contains(r#"route "x""#) && error.contains("host"),
            "{pattern}: {error}"
        );
    }
    let error = refused(
        "  - name: x\n    application: a\n    match:\n      host: {suffix: .example.com}\n",
    );
    assert!(
        error.contains(r#"route "x""#) && error.contains("leading dot"),
        "{error}"
    );
    parse("  - name: x\n    application: a\n    match:\n      host: {exact: '[::1]'}\n")
        .expect("a bracketed address");
}

#[test]
fn a_path_pattern_with_a_query_is_refused() {
    for test in ["exact", "prefix"] {
        let error = refused(&format!(
            "  - name: x\n    application: a\n    match:\n      path: {{{test}: '/a?b'}}\n"
        ));
        assert!(
            error.contains(r#"route "x""#) && error.contains("`query`"),
            "{test}: {error}"
        );
    }
}

#[test]
fn routes_are_equal_when_their_regexes_are_written_alike() {
    assert_eq!(route("query: {regex: a+}"), route("query: {regex: a+}"));
    assert_ne!(route("query: {regex: a+}"), route("query: {regex: b+}"));
}

#[test]
fn a_condition_of_the_wrong_type_says_what_it_takes() {
    let error = refused("  - name: x\n    application: a\n    match:\n      server_port: true\n");
    assert!(error.contains("an item or a list of items"), "{error}");
}

#[test]
fn a_route_on_the_wrong_shape_is_refused() {
    for routes in [
        "  - 3\n",
        "  - name: x\n    application: [a]\n    match: {}\n",
        "  - name: x\n    application: a\n    match: [method]\n",
        "  - name: x\n    application: a\n    match: {method: {a: b}}\n",
        "  - name: x\n    application: a\n    match: {server_port: [[1]]}\n",
    ] {
        assert!(parse(routes).is_err(), "{routes}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Properties.

/// The first `prefix` bits of `a` and `b`, compared one at a time, from the most significant.
fn naive_equal(a: u128, b: u128, width: u32, prefix: u32) -> bool {
    (0..prefix).all(|bit| {
        let shift = width - 1 - bit;
        (a >> shift) & 1 == (b >> shift) & 1
    })
}

proptest! {
    #[test]
    fn an_ipv4_range_holds_what_the_first_bits_hold(
        network in any::<u32>(),
        prefix in 0u32..=32,
        probe in any::<u32>(),
        noise in any::<u32>(),
    ) {
        let cidr = Cidr::parse(&format!("{}/{prefix}", Ipv4Addr::from(network))).expect("a range");
        let expected = naive_equal(u128::from(network), u128::from(probe), 32, prefix);
        prop_assert_eq!(cidr.contains(IpAddr::V4(Ipv4Addr::from(probe))), expected);
        // An address that differs from the network after the prefix only is always inside.
        let host_bits = u32::MAX.checked_shr(prefix).unwrap_or(0);
        let inside = (network & !host_bits) | (noise & host_bits);
        prop_assert!(cidr.contains(IpAddr::V4(Ipv4Addr::from(inside))));
    }

    #[test]
    fn an_ipv6_range_holds_what_the_first_bits_hold(
        network in any::<u128>(),
        prefix in 0u32..=128,
        probe in any::<u128>(),
        noise in any::<u128>(),
    ) {
        // Left out: the block of IPv4-mapped addresses, which D226's reading moves to IPv4 and a test above holds.
        prop_assume!(!naive_equal(network, 0xffff_0000_0000, 128, prefix.min(96)) || prefix < 96);
        prop_assume!(!naive_equal(probe, 0xffff_0000_0000, 128, 96));
        let cidr = Cidr::parse(&format!("{}/{prefix}", Ipv6Addr::from(network))).expect("a range");
        let expected = naive_equal(network, probe, 128, prefix);
        prop_assert_eq!(cidr.contains(IpAddr::V6(Ipv6Addr::from(probe))), expected);
        let host_bits = u128::MAX.checked_shr(prefix).unwrap_or(0);
        let inside = (network & !host_bits) | (noise & host_bits);
        prop_assume!(!naive_equal(inside, 0xffff_0000_0000, 128, 96));
        prop_assert!(cidr.contains(IpAddr::V6(Ipv6Addr::from(inside))));
    }

    #[test]
    fn a_host_suffix_holds_on_a_label_boundary_only(
        head in "[a-z0-9.]{0,10}",
        labels in prop::collection::vec("[a-z0-9]{1,6}", 1..4),
    ) {
        let suffix = labels.join(".");
        let host = format!("{head}{suffix}");
        let expected = head.is_empty() || head.ends_with('.');
        let conditions = format!("host: {{suffix: {suffix}}}");
        prop_assert_eq!(holds(&conditions, &with_headers(&[("Host", &host)])), expected, "{} {}", host, suffix);
    }

    #[test]
    fn a_host_with_a_port_or_a_dot_or_capitals_is_the_host(
        labels in prop::collection::vec("[a-z0-9]{1,6}", 1..4),
        port in prop::option::of(0u16..),
        dot in any::<bool>(),
        upper in any::<bool>(),
    ) {
        let host = labels.join(".");
        let mut sent = if upper { host.to_uppercase() } else { host.clone() };
        if dot { sent.push('.'); }
        if let Some(port) = port { sent = format!("{sent}:{port}"); }
        let conditions = format!("host: {{exact: {host}}}");
        prop_assert!(holds(&conditions, &with_headers(&[("Host", &sent)])), "{}", sent);
    }

    #[test]
    fn any_bytes_are_a_verdict(
        host in prop::collection::vec(any::<u8>(), 0..24),
        uri in prop::collection::vec(any::<u8>(), 0..24),
    ) {
        let request = Request {
            uri,
            headers: vec![(b"Host".to_vec(), host)],
            ..request()
        };
        let everything = route(
            "host: {regex: ''}\npath: {prefix: /}\nquery: {regex: ''}\nheader: {name: host, present: true}",
        );
        let _ = matches(&everything, &request, &[]);
        let _ = matches(&route("host: {suffix: example.com}"), &request, &[]);
    }
}
