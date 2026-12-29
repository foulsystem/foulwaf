// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! PHP-name aliases of argument names through the public API (D124): the stages of Coraza's
//! `coraza v3.9.0:testing/engine/php_arg_names.go`, and the probes of GHSA-wfgm-rqhm-7g2r.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::net::{IpAddr, Ipv4Addr};

use foulwaf_engine::{Connection, Program, Resolver, Source, UniqueId, Verdict};

struct NoFiles;

impl Resolver for NoFiles {
    fn resolve(&self, _path: &str) -> Option<Vec<u8>> {
        None
    }
}

fn program(rules: &str) -> Program {
    let text = format!("SecRuleEngine On\nSecRequestBodyAccess On\n{rules}");
    let sources = [Source {
        name: "rules.conf",
        text: text.as_bytes(),
    }];
    Program::compile(&sources, &NoFiles).expect("the rules compile")
}

fn connection() -> Connection {
    Connection {
        client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
    }
}

/// A request with `uri`, and `body` of `content_type` when there is one, through phases 1, 2 and 5.
fn run(program: &Program, uri: &str, body: Option<(&str, &[u8])>) -> Verdict {
    let mut transaction = program.transaction(connection(), UniqueId::Absent, None);
    let method: &[u8] = if body.is_some() { b"POST" } else { b"GET" };
    transaction.request_line(method, uri.as_bytes(), b"HTTP/1.1");
    transaction.request_header(b"Host", b"localhost");
    if let Some((content_type, _)) = body {
        transaction.request_header(b"Content-Type", content_type.as_bytes());
    }
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    if let Some((_, bytes)) = body {
        transaction
            .request_body_chunk(bytes)
            .expect("under the limit");
    }
    let _ = transaction.process_request_body().expect("phase 2"); // in the Verdict
    transaction.process_logging().expect("phase 5")
}

fn ids(verdict: &Verdict) -> Vec<u32> {
    verdict.matched_rules.iter().map(|rule| rule.id).collect()
}

/// `php_arg_names.go`'s rules: a named selector, the names, and the whole collection with its count.
const PROFILE: &str = r#"
SecRule ARGS:user_id "@eq 1" "id:9001,phase:2,pass,log"
SecRule ARGS_NAMES "@streq user_id" "id:9002,phase:2,pass,log"
SecRule ARGS "@eq 1" "id:9003,phase:2,pass,log,chain"
    SecRule &ARGS "@gt 1" ""
"#;

const FORM: &str = "application/x-www-form-urlencoded";

#[test]
fn the_named_selector_and_the_names_see_php_s_name_and_the_count_does_not() {
    let program = program(PROFILE);
    for uri in [
        "/?user_id=1",
        "/?user.id=1",
        "/?%20user+id=1",
        "/?user%5Bid=1",
    ] {
        assert_eq!(ids(&run(&program, uri, None)), [9001, 9002], "{uri}");
    }
}

#[test]
fn a_name_php_keeps_gets_no_alias() {
    let program = program(PROFILE);
    assert_eq!(ids(&run(&program, "/?user[id]=1", None)), [] as [u32; 0]);
}

#[test]
fn a_form_body_and_a_multipart_field_get_php_s_name() {
    let program = program(PROFILE);
    let form = run(&program, "/", Some((FORM, b"user.id=1")));
    assert_eq!(ids(&form), [9001, 9002]);
    let multipart = run(
        &program,
        "/",
        Some((
            "multipart/form-data; boundary=b",
            b"--b\r\nContent-Disposition: form-data; name=\"user.id\"\r\n\r\n1\r\n--b--\r\n",
        )),
    );
    assert_eq!(ids(&multipart), [9001, 9002]);
}

/// GHSA-wfgm-rqhm-7g2r: a virtual patch on one argument sees it under the name PHP gives the application.
#[test]
fn a_virtual_patch_on_an_argument_catches_its_php_spellings() {
    let program =
        program(r#"SecRule ARGS:user_id "!@rx ^[0-9]+$" "id:1,phase:2,deny,status:403,log""#);
    for uri in ["/?user.id=1'+OR+1=1", "/?+user_id=1'+OR+1=1"] {
        let verdict = run(&program, uri, None);
        assert_eq!(ids(&verdict), [1], "{uri}");
        assert_eq!(verdict.interruption.map(|i| i.status), Some(403), "{uri}");
    }
}

/// `coraza v3.9.0:internal/collections/named.go:195-232`: the names list the alias as a name of its own, so a rule on
/// `ARGS_NAMES` runs its actions once for each, as Coraza does.
#[test]
fn a_rule_on_the_names_counts_an_alias_as_a_name() {
    let program = program(
        r#"
SecRule ARGS_NAMES "@rx ^user" "id:1,phase:2,pass,nolog,setvar:tx.n=+1"
SecRule TX:n "@eq 2" "id:2,phase:2,pass,log"
"#,
    );
    assert_eq!(ids(&run(&program, "/?user.id=1", None)), [2]);
    assert_eq!(ids(&run(&program, "/?user_id=1", None)), [] as [u32; 0]);
}
