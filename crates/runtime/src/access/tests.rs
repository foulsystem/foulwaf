// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a block says, what it refuses, and how an application's own replaces the default (D28, D240, D242).

use std::path::Path;

use super::*;
use crate::config::{Config, ConfigError};
use crate::geo::Value;
use crate::geo::tests::{LINKOPING, LONDON, databases};

/// A config with the lists `office` (192.0.2.0/24), `guests` (192.0.2.7 and 198.51.100.0/24), `none` (empty) and
/// `sweden` (`LINKOPING`), both databases, and `rest`.
fn parse(rest: &str) -> Result<Config, ConfigError> {
    Config::from_yaml_with(
        &format!(
            "bind: 127.0.0.1:1\ngeo: {{country: c, asn: a}}\nlists:\n  - {{name: office, sources: [{{file: office}}]}}\n  - {{name: guests, sources: [{{file: guests}}]}}\n  - {{name: none, sources: [{{file: none}}]}}\n  - {{name: sweden, sources: [{{file: sweden}}]}}\n{rest}"
        ),
        Path::new("/dir/test.yaml"),
        &|_| Ok(b"name: filed\ndeny: {lists: nope}\n".to_vec()),
    )
}

fn refused(rest: &str) -> String {
    parse(rest).expect_err("the config is refused").to_string()
}

/// What the application `application` of the config `rest` does to a request of `client`: the action, and the list or
/// the key.
fn said(rest: &str, application: usize, client: &str) -> Option<(Action, &'static str)> {
    let config = parse(rest).expect("the config is valid");
    let lists: Vec<AddressSet> = config
        .lists
        .iter()
        .map(|list| {
            list.build(Path::new(""), &|path| {
                Ok(match path.to_str() {
                    Some("office") => b"192.0.2.0/24".to_vec(),
                    Some("guests") => b"192.0.2.7\n198.51.100.0/24".to_vec(),
                    Some("sweden") => LINKOPING.into(),
                    _ => Vec::new(),
                })
            })
            .expect("the file is read")
        })
        .collect();
    let databases = databases();
    let client = Client::new(client.parse().expect("a test address"), &databases);
    config.applications[application]
        .access
        .check(&lists, &client)
        .map(|found| {
            let by = match found.by {
                By::List(list) => ["office", "guests", "none", "sweden"]
                    .into_iter()
                    .find(|name| **name == *list)
                    .expect("a list of the config"),
                By::Geo(Value::Country(_)) => "country",
                By::Geo(Value::Asn(_)) => "asn",
            };
            (found.action, by)
        })
}

/// One application, `a`, with `blocks`, one a line.
fn alone(blocks: &str) -> String {
    format!(
        "applications:\n  - name: a\n    {}\n",
        blocks.replace('\n', "\n    ")
    )
}

#[test]
fn a_block_matches_when_one_of_its_lists_holds_the_client() {
    for (blocks, client, expected) in [
        (
            "deny: {lists: [office]}",
            "192.0.2.1",
            Some((Action::Deny, "office")),
        ),
        (
            "deny: {lists: office}",
            "::ffff:192.0.2.1",
            Some((Action::Deny, "office")),
        ),
        ("deny: {lists: [office]}", "198.51.100.1", None),
        (
            "deny: {lists: [none, office]}",
            "192.0.2.1",
            Some((Action::Deny, "office")),
        ),
        (
            "deny: {lists: [office], log_only: false}",
            "192.0.2.1",
            Some((Action::Deny, "office")),
        ),
        (
            "deny: {lists: [office], log_only: true}",
            "192.0.2.1",
            Some((Action::WouldDeny, "office")),
        ),
        (
            "allow: {lists: [office]}",
            "192.0.2.1",
            Some((Action::Allow, "office")),
        ),
        ("allow: {lists: [none]}", "192.0.2.1", None),
        // The first in the order written.
        (
            "deny: {lists: [office, guests]}",
            "192.0.2.7",
            Some((Action::Deny, "office")),
        ),
        (
            "deny: {lists: [guests, office]}",
            "192.0.2.7",
            Some((Action::Deny, "guests")),
        ),
    ] {
        assert_eq!(
            said(&alone(blocks), 0, client),
            expected,
            "{blocks} {client}"
        );
    }
}

#[test]
fn allow_wins_over_deny_and_over_log_only() {
    for deny in ["{lists: [office]}", "{lists: [office], log_only: true}"] {
        let blocks = format!("deny: {deny}\nallow: {{lists: [guests]}}");
        assert_eq!(
            said(&alone(&blocks), 0, "192.0.2.7"),
            Some((Action::Allow, "guests"))
        );
        let denied = said(&alone(&blocks), 0, "192.0.2.1");
        assert!(denied.is_some_and(|(action, list)| action != Action::Allow && list == "office"));
    }
}

/// D240: one entry of a block is enough, and the lists come before `country`, which comes before `asn`.
#[test]
fn the_first_entry_that_holds_the_client_answers() {
    let (deny, would) = (Action::Deny, Action::WouldDeny);
    let all = "{lists: sweden, country: {in: SE}, asn: {in: 29518}}";
    for (blocks, expected) in [
        (format!("deny: {all}"), Some((deny, "sweden"))),
        (
            "deny: {asn: {in: 29518}, country: {in: SE}, lists: none}".to_owned(),
            Some((deny, "country")),
        ),
        (
            "deny: {lists: none, country: {in: FR}, asn: {in: 29518}}".to_owned(),
            Some((deny, "asn")),
        ),
        (
            "deny: {country: {in: FR}, asn: {in: 29518}, log_only: true}".to_owned(),
            Some((would, "asn")),
        ),
        (
            "deny: {lists: none, country: {in: FR}, asn: {in: 1}}".to_owned(),
            None,
        ),
        // `allow` wins, whatever entry of each holds.
        (
            format!("allow: {{asn: {{in: 29518}}}}\ndeny: {all}"),
            Some((Action::Allow, "asn")),
        ),
        (
            format!("allow: {{country: {{in: FR}}}}\ndeny: {all}"),
            Some((deny, "sweden")),
        ),
    ] {
        assert_eq!(said(&alone(&blocks), 0, LINKOPING), expected, "{blocks}");
    }
}

/// D240: an application's block replaces the default whole, `log_only` included, and leaves the other block alone.
#[test]
fn an_application_replaces_a_default_block_whole() {
    let config = "allow: {lists: [guests]}
deny: {lists: [office], log_only: true}
applications:
  - name: default
  - {name: own-deny, deny: {lists: [office, guests]}}
  - {name: no-deny, deny: {}}
  - {name: own-allow, allow: {lists: [none]}}
  - {name: no-allow, allow: {}}
";
    let office = "192.0.2.1";
    let guest = "198.51.100.1";
    for (application, of_office, of_guest) in [
        (
            0,
            Some((Action::WouldDeny, "office")),
            Some((Action::Allow, "guests")),
        ),
        (
            1,
            Some((Action::Deny, "office")),
            Some((Action::Allow, "guests")),
        ),
        (2, None, Some((Action::Allow, "guests"))),
        (3, Some((Action::WouldDeny, "office")), None),
        (4, Some((Action::WouldDeny, "office")), None),
    ] {
        assert_eq!(
            said(config, application, office),
            of_office,
            "{application}"
        );
        assert_eq!(said(config, application, guest), of_guest, "{application}");
    }

    let config = "deny: {country: {in: SE}, log_only: true}
applications:
  - name: default
  - {name: own, deny: {asn: {in: 1}}}
  - {name: listed, deny: {lists: none}}
  - {name: none, deny: {}}
";
    for (application, expected) in [
        (0, Some((Action::WouldDeny, "country"))),
        (1, None),
        (2, None),
        (3, None),
    ] {
        assert_eq!(said(config, application, LINKOPING), expected);
        assert_eq!(said(config, application, LONDON), None);
    }
}

#[test]
fn an_application_without_a_block_allows_and_denies_nobody() {
    assert_eq!(said("applications: [{name: a}]\n", 0, "192.0.2.1"), None);
}

#[test]
fn only_a_would_deny_leaves_the_answer_to_the_program() {
    let answer = |action| {
        Match {
            action,
            by: By::List(Arc::from("l")),
        }
        .answer()
    };
    assert_eq!(answer(Action::Allow), Some(Summary::default()));
    assert_eq!(
        answer(Action::Deny),
        Some(Summary {
            denial: Some(Denial {
                status: 403,
                rule_id: 0
            }),
            rule_ids: Vec::new(),
            anomaly_score: 0
        })
    );
    assert_eq!(answer(Action::WouldDeny), None);
}

#[test]
fn a_bad_block_is_refused_at_the_top_level_and_in_an_application() {
    for (block, said) in [
        ("allow: {lists: []}", "`lists` is an empty list"),
        ("deny: {lists: []}", "`lists` is an empty list"),
        ("deny: {lists: }", "`lists` is an empty list"),
        (
            "deny: {log_only: true}",
            "`deny` has `log_only` and no `lists`, `country` or `asn`",
        ),
        (
            "deny: {log_only: false}",
            "`deny` has `log_only` and no `lists`",
        ),
        (
            "allow: {lists: [office], log_only: true}",
            "unknown field `log_only`",
        ),
        ("deny: {lists: [office], log_only: maybe}", "maybe"),
        ("deny: {lists: [office], log_only: yes}", "yes"),
        ("allow:", ""),
        ("deny:", ""),
    ] {
        let error = refused(&format!("{block}\n"));
        assert!(
            error.contains(said) && error.contains("line 8"),
            "{block}: {error}"
        );
        let error = refused(&alone(block));
        assert!(
            error.contains(said) && error.contains("line "),
            "{block}: {error}"
        );
    }
}

#[test]
fn an_unknown_list_is_refused_with_its_place() {
    // At the top level, whether or not an application takes the default.
    for rest in ["", "applications: [{name: a, allow: {}}]\n"] {
        let error = refused(&format!("allow: {{lists: [office, nope]}}\n{rest}"));
        assert!(
            error.ends_with(r#"`allow`: list "nope" is not among `lists`"#),
            "{error}"
        );
    }
    let error = refused(&alone("deny: {lists: [nope]}"));
    assert!(
        error.contains("/dir/test.yaml")
            && error.ends_with(r#"application "a": `deny`: list "nope" is not among `lists`"#),
        "{error}"
    );
    // D107: the file at fault is the application's.
    let error = refused("applications: [{file: app.yaml}]\n");
    assert!(
        error.contains("/dir/app.yaml")
            && error.ends_with(r#"application "filed": `deny`: list "nope" is not among `lists`"#),
        "{error}"
    );
}

#[test]
fn an_entry_with_a_file_has_no_block_of_its_own() {
    for block in ["allow", "deny"] {
        let error = refused(&format!(
            "applications: [{{file: app.yaml, {block}: {{}}}}]\n"
        ));
        assert!(error.contains(&format!("sets `{block}` too")), "{error}");
    }
}
