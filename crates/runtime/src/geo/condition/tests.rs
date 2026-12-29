// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The two conditions, in each place that takes them, and what a config may write in them (D28, D234, D250). Where the
//! clients are is what the sources of the test databases say.

use std::cell::OnceCell;
use std::path::Path;

use foulwaf_geoip::Country;

use super::*;
use crate::config::{Config, ConfigError};
use crate::geo::tests::{GOOGLE, LINKOPING, LONDON, databases};
use crate::geo::{Databases, Location};
use crate::request::Request;

/// In no database.
const NOWHERE: &str = "127.0.0.1";

const GEO: &str = "geo: {country: country.mmdb, asn: asn.mmdb}\n";

fn parse(rest: &str) -> Result<Config, ConfigError> {
    Config::from_yaml(
        &format!("bind: 127.0.0.1:1\n{rest}"),
        Path::new("/dir/test.yaml"),
    )
}

/// `condition` in a route, in an `allow` and in a `deny`.
fn everywhere(condition: &str) -> String {
    format!(
        "applications:\n  - {{name: a, allow: {{{condition}}}}}\n  - {{name: d, deny: {{{condition}}}}}\nroutes:\n  - {{name: r, application: a, match: {{{condition}}}}}\n"
    )
}

/// Whether `condition` holds for `client`, which a route, an `allow` and a `deny` agree on.
fn holds_for(condition: &str, client: &Client<'_>) -> bool {
    let config = parse(&format!("{GEO}{}", everywhere(condition)))
        .unwrap_or_else(|error| panic!("{condition}: {error}"));
    let request = Request {
        connection: foulwaf_engine::Connection {
            client_addr: client.address(),
        },
        ..crate::route::tests::request()
    };
    let route = config.routes[0].matches(&request, &[], client);
    for application in &config.applications {
        let found = application.access.check(&[], client);
        assert_eq!(found.is_some(), route, "{condition} {}", application.name);
    }
    route
}

fn holds(condition: &str, client: &str) -> bool {
    let databases = databases();
    holds_for(condition, &Client::new(client.parse().unwrap(), &databases))
}

/// Whether `condition` holds for a client whose country the database gives as `code`.
fn holds_in(condition: &str, code: &str) -> bool {
    let location = Location {
        country: Country {
            country: Some(Code::new(code.as_bytes()).unwrap()),
            ..Country::default()
        },
        ..Location::default()
    };
    let client = Client {
        address: NOWHERE.parse().unwrap(),
        databases: &Databases::default(),
        location: OnceCell::from(location),
    };
    holds_for(condition, &client)
}

#[test]
fn each_form_holds_for_the_clients_it_says() {
    let mapped = format!("::ffff:{LINKOPING}");
    let clients = [LINKOPING, &mapped, LONDON, GOOGLE, NOWHERE];
    for (condition, expected) in [
        // Sweden, Sweden, the United Kingdom, none, none.
        ("country: {in: [SE]}", [true, true, false, false, false]),
        ("country: {in: se}", [true, true, false, false, false]),
        (
            "country: {in: [FR, gB, SE]}",
            [true, true, true, false, false],
        ),
        ("country: {in: [FR]}", [false; 5]),
        ("country: {in: unknown}", [false, false, false, true, true]),
        (
            "country: {in: [SE, unknown]}",
            [true, true, false, true, true],
        ),
        ("country: {not_in: [SE]}", [false, false, true, true, true]),
        ("country: {not_in: Se}", [false, false, true, true, true]),
        (
            "country: {not_in: unknown}",
            [true, true, true, false, false],
        ),
        (
            "country: {not_in: [SE, unknown]}",
            [false, false, true, false, false],
        ),
        // 29518, 29518, none, 15169, none.
        ("asn: {in: [29518]}", [true, true, false, false, false]),
        ("asn: {in: 29518}", [true, true, false, false, false]),
        (
            "asn: {in: [64496, 29518, 15169]}",
            [true, true, false, true, false],
        ),
        ("asn: {in: [64496]}", [false; 5]),
        ("asn: {in: unknown}", [false, false, true, false, true]),
        (
            "asn: {in: [15169, unknown]}",
            [false, false, true, true, true],
        ),
        ("asn: {not_in: [29518]}", [false, false, true, true, true]),
        ("asn: {not_in: 29518}", [false, false, true, true, true]),
        (
            "asn: {not_in: [29518, unknown]}",
            [false, false, false, true, false],
        ),
    ] {
        assert_eq!(
            clients.map(|client| holds(condition, client)),
            expected,
            "{condition}"
        );
    }
}

/// D234: 2.125.160.216 is registered in France, says the source, and is in the United Kingdom.
#[test]
fn a_country_is_where_the_address_is_and_not_where_it_is_registered() {
    let client = "2.125.160.216";
    let databases = databases();
    let country = Client::new(client.parse().unwrap(), &databases)
        .location()
        .country;
    assert_eq!(country.registered_country.unwrap().as_str(), "FR");
    assert!(!holds("country: {in: FR}", client));
    assert!(holds("country: {in: GB}", client));
}

/// D247 left the meaning of DB-IP's `ZZ` to the conditions.
#[test]
fn the_case_of_a_code_does_not_count_and_zz_is_no_country() {
    assert!(holds_in("country: {in: SE}", "se"));
    for unknown in ["unknown", "ZZ", "zz"] {
        assert!(holds_in(&format!("country: {{in: [{unknown}]}}"), "ZZ"));
        assert!(!holds_in(&format!("country: {{in: [{unknown}]}}"), "SE"));
        assert!(holds(&format!("country: {{in: [{unknown}]}}"), NOWHERE));
    }
    assert!(holds_in("country: {not_in: SE}", "ZZ"));
}

/// YAML 1.1 reads an unquoted `NO` as `false`, and `ON` and `Y` as `true`.
#[test]
fn an_unquoted_no_is_norway() {
    let (norway, sweden) = ("2a02:cf40::1", LINKOPING);
    for written in ["NO", "[NO]", "no", "[no]", "[GB, No]", "'NO'"] {
        let condition = format!("country: {{in: {written}}}");
        assert!(holds(&condition, norway), "{condition}");
        assert!(!holds(&condition, sweden), "{condition}");
    }
    // Two letters, though no country has them. `Y` is among the refusals.
    for written in ["ON", "[on]"] {
        assert!(holds_in(&format!("country: {{in: {written}}}"), "ON"));
    }
}

/// The numbers YAML has for the one that is meant.
#[test]
fn an_as_number_is_any_whole_number_of_yaml() {
    for (written, number) in [
        ("0x10", 16),
        ("1_000", 1000),
        ("0", 0),
        ("4294967295", u32::MAX),
    ] {
        for item in [written.to_owned(), format!("[{written}]")] {
            let config = parse(&format!(
                "{GEO}{}",
                everywhere(&format!("asn: {{in: {item}}}"))
            ));
            let expected = parse(&format!(
                "{GEO}{}",
                everywhere(&format!("asn: {{in: [{number}]}}"))
            ));
            assert_eq!(config.unwrap(), expected.unwrap(), "{item}");
        }
    }
}

/// What a config with `condition` at each place that takes one says, with the place each error must name. The default
/// blocks are used by no application.
fn refusals(geo: &str, condition: &str) -> [(String, String); 4] {
    [
        (
            format!("applications: [{{name: a}}]\nroutes: [{{name: r, application: a, match: {{{condition}}}}}]\n"),
            r#"route "r": "#,
        ),
        (
            format!("allow: {{{condition}}}\napplications: [{{name: a, allow: {{}}}}]\n"),
            "`allow`: ",
        ),
        (format!("deny: {{{condition}}}\n"), "`deny`: "),
        (
            format!("applications: [{{name: a, deny: {{{condition}}}}}]\n"),
            r#"application "a": `deny`: "#,
        ),
    ]
    .map(|(rest, place)| {
        let error = parse(&format!("{geo}{rest}")).expect_err(condition);
        (error.to_string(), place.to_owned())
    })
}

#[test]
fn a_bad_condition_is_refused_with_its_place() {
    let not_a_code = |text: &str| {
        format!("`country`: {text:?} is neither a code of two letters, as `FR`, nor `unknown`")
    };
    let not_a_number = |text: &str| {
        format!(
            "`asn`: {text} is no AS number: write a whole number up to 4294967295, without `AS` or quotes, as `64496`, or `unknown`"
        )
    };
    let form = |key: &str| format!("`{key}` takes one of `in` and `not_in`, with a list");
    let empty = |key: &str| format!("`{key}` has an empty list");
    for (condition, said) in [
        ("country: {in: [FRA]}", not_a_code("FRA")),
        ("country: {not_in: [SE, F1]}", not_a_code("F1")),
        ("country: {in: Y}", not_a_code("Y")),
        ("country: {in: [y]}", not_a_code("y")),
        ("country: {in: Unknown}", not_a_code("Unknown")),
        ("country: {in: ''}", not_a_code("")),
        ("country: {in: [12]}", not_a_code("12")),
        ("country: {in: ['É']}", not_a_code("É")),
        ("asn: {in: [AS64496]}", not_a_number("\"AS64496\"")),
        ("asn: {in: AS64496}", not_a_number("\"AS64496\"")),
        ("asn: {in: ['64496']}", not_a_number("\"64496\"")),
        ("asn: {in: [4294967296]}", not_a_number("4294967296")),
        ("asn: {in: [-1]}", not_a_number("-1")),
        ("asn: {not_in: -1}", not_a_number("-1")),
        ("asn: {in: [1.5]}", not_a_number("1.5")),
        ("asn: {in: 1.5}", not_a_number("1.5")),
        ("asn: {in: [64496.0]}", not_a_number("64496.0")),
        ("asn: {in: [NO]}", not_a_number("\"NO\"")),
        ("country: {in: []}", empty("country")),
        ("country: {not_in: }", empty("country")),
        ("asn: {in: }", empty("asn")),
        ("asn: {not_in: []}", empty("asn")),
        ("country: ", form("country")),
        ("asn: ", form("asn")),
        ("country: {}", form("country")),
        ("asn: {}", form("asn")),
        ("country: {in: [SE], not_in: [FR]}", form("country")),
        ("asn: {in: 1, not_in: 1}", form("asn")),
    ] {
        for (error, place) in refusals(GEO, condition) {
            assert!(error.contains("/dir/test.yaml"), "{condition}: {error}");
            assert!(
                error.contains(&format!("{place}{said}")),
                "{condition}: {error}"
            );
        }
    }
}

/// A shape that is not a condition's is refused where it is read, with its line and not its place.
#[test]
fn a_condition_of_the_wrong_shape_is_refused_with_its_line() {
    for (condition, said) in [
        ("country: SE", "expected mapping"),
        ("country: [SE]", "expected mapping"),
        ("asn: 64496", "expected mapping"),
        ("country: {is: SE}", "unknown field `is`"),
        ("country: {in: true}", "boolean"),
        ("country: {in: [~]}", "null"),
        ("asn: {in: [~]}", "expected an AS number or `unknown`"),
    ] {
        for (error, _) in refusals(GEO, condition) {
            assert!(error.contains("line "), "{condition}: {error}");
            assert!(error.contains(said), "{condition}: {error}");
        }
    }
}

#[test]
fn a_condition_whose_database_geo_does_not_name_is_refused() {
    for (key, item, other) in [("country", "SE", "asn"), ("asn", "1", "country")] {
        for geo in [
            String::new(),
            "geo: {}\n".to_owned(),
            format!("geo: {{{other}: a}}\n"),
        ] {
            for (error, place) in refusals(&geo, &format!("{key}: {{not_in: {item}}}")) {
                let said = format!("{place}`{key}` needs a database, and `geo.{key}` names none");
                assert!(error.contains(&said), "{geo}: {error}");
            }
        }
        parse(&format!(
            "geo: {{{key}: a}}\n{}",
            everywhere(&format!("{key}: {{in: {item}}}"))
        ))
        .unwrap();
    }
}
