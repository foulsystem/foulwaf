// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The evaluator, driven the way a caller drives it: SecLang text in, a request through the transaction, a verdict
//! out. Each test names the behaviour it pins and the Coraza line it follows.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Instant;

use super::{Flow, PhaseSlot, Stop, eval_op};
use crate::deadline::Deadline;
use crate::seclang::{RuleEngine, Variable};
use crate::state::State;
use crate::state::select::Selected;
use crate::{
    Connection, Error, Interruption, Outcome, Phase, Program, Resolver, Severity, Source,
    Transaction, UniqueId, Verdict,
};

struct NoFiles;

impl Resolver for NoFiles {
    fn resolve(&self, _path: &str) -> Option<Vec<u8>> {
        None
    }
}

fn program(rules: &str) -> Program {
    let sources = [Source {
        name: "test.conf",
        text: rules.as_bytes(),
    }];
    Program::compile(&sources, &NoFiles).expect("the rules compile")
}

fn transaction(program: &Program) -> Transaction<'_, '_> {
    program.transaction(
        Connection {
            client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        },
        UniqueId::Absent,
        None,
    )
}

/// A GET of `uri` with a `Host` header, through every phase.
fn run(rules: &str, uri: &str) -> Verdict {
    run_request(rules, "GET", uri, &[])
}

/// A request with a `Host` header and `headers`, through every phase.
fn run_request(rules: &str, method: &str, uri: &str, headers: &[(&str, &str)]) -> Verdict {
    let program = program(rules);
    let mut transaction = transaction(&program);
    transaction.request_line(method.as_bytes(), uri.as_bytes(), b"HTTP/1.1");
    transaction.request_header(b"Host", b"example.test");
    for (name, value) in headers {
        transaction.request_header(name.as_bytes(), value.as_bytes());
    }
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    let _ = transaction.process_request_body().expect("phase 2"); // in the Verdict
    transaction.process_logging().expect("phase 5")
}

fn ids(verdict: &Verdict) -> Vec<u32> {
    verdict.matched_rules.iter().map(|rule| rule.id).collect()
}

/// D141: `ARGS` lists the values of `a` together, so the last capture is of `b`'s value `y=y`, whose groups are
/// equal, and the chain of CRS 942130 (`TX:1` is `TX:2`) matches, as it does in Coraza
/// (`coraza v3.9.0:internal/collections/map.go:192-215`); in arrival order the last one is `u=v`, and it would not.
#[test]
fn the_last_capture_is_of_the_last_value_in_a_keys_grouping() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@rx ^(\w+)=(\w+)$" "id:1,phase:1,pass,log,capture,chain"
    SecRule TX:1 "@streq %{TX.2}"
"#,
        "/?a=x=z&b=y=y&a=u=v",
    );
    assert_eq!(ids(&verdict), [1]);
}

/// D140: a negated link with `capture` writes the groups of a value the operator matched, as Coraza's operator does
/// before `!` turns its answer (`coraza v3.9.0:internal/corazawaf/transaction.go:538-547`, `rule.go:886-896`), though
/// that value is no match: rule 1 does not match `xyz`, and rule 2 reads `TX:1`.
#[test]
fn a_negated_link_captures_the_groups_of_a_value_the_operator_matched() {
    let rules = r#"
SecRuleEngine On
SecRule ARGS:a "!@rx ^(x)" "id:1,phase:1,pass,log,capture"
SecRule TX:1 "@streq x" "id:2,phase:1,pass,log"
"#;
    assert_eq!(ids(&run(rules, "/?a=xyz")), [2]);
    // The value the operator does not match is the link's match, and the earlier value's groups stay.
    assert_eq!(ids(&run(rules, "/?a=xyz&a=q")), [1, 2]);
    // Without `capture` nothing is written.
    let plain = rules.replace(",capture", "");
    assert_eq!(ids(&run(&plain, "/?a=xyz")), Vec::<u32>::new());
}

/// D140, the `multiMatch` path: the value as it is, which the operator does not match, is the link's match, and the
/// lowercased one, which it matches, writes its groups.
#[test]
fn a_negated_multimatch_link_captures_the_groups_of_a_value_the_operator_matched() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS:a "!@rx ^(x)" "id:1,phase:1,pass,log,capture,t:lowercase,multiMatch"
SecRule TX:1 "@streq x" "id:2,phase:1,pass,log"
"#,
        "/?a=XYZ",
    );
    assert_eq!(ids(&verdict), [1, 2]);
}

/// The parapet regression (`docs/research/prior-art.md`): actions run once per matched value, not once per rule
/// (`coraza v3.9.0:internal/corazawaf/rule.go:332-355`, `matchVariable` is called for every match).
#[test]
fn each_matched_value_runs_the_actions() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@rx ^[0-9]$" "id:1,phase:1,pass,nolog,setvar:tx.hits=+1"
SecRule TX:hits "@eq 3" "id:2,phase:1,pass,log,msg:'three'"
SecRule TX:hits "@eq 1" "id:3,phase:1,pass,log,msg:'one'"
"#,
        "/?a=1&b=2&c=3&d=x",
    );
    assert_eq!(ids(&verdict), [2]);
}

/// A value that does not match runs nothing: only `a` and `c` match, so the counter is 2.
#[test]
fn a_value_that_does_not_match_runs_no_action() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@rx ^[0-9]$" "id:1,phase:1,pass,nolog,setvar:tx.hits=+1"
SecRule TX:hits "@eq 2" "id:2,phase:1,pass,log"
"#,
        "/?a=1&b=x&c=3",
    );
    assert_eq!(ids(&verdict), [2]);
}

#[test]
fn deny_interrupts_with_its_status() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains evil" "id:10,phase:1,deny,status:406,msg:'evil'"
"#,
        "/evil",
    );
    assert_eq!(
        verdict.interruption,
        Some(Interruption {
            rule_id: 10,
            status: 406,
            phase: Phase::RequestHeaders,
        })
    );
    assert_eq!(verdict.would_interrupt, None);
    assert_eq!(ids(&verdict), [10]);
}

/// `deny` without `status` is 403 (`coraza v3.9.0:internal/actions/deny.go:36-42`).
#[test]
fn deny_defaults_to_403() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains evil" "id:10,phase:2,deny"
"#,
        "/evil",
    );
    assert_eq!(
        verdict.interruption.map(|interruption| interruption.status),
        Some(403)
    );
}

/// An interrupted request skips the rest of its phase and the next phase (`rulegroup.go:217`), but phase 5 runs
/// (D4).
#[test]
fn an_interruption_in_phase_1_skips_phase_2_and_logging_still_runs() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains evil" "id:1,phase:1,deny,msg:'first'"
SecRule REQUEST_URI "@contains evil" "id:2,phase:1,pass,msg:'same phase, after'"
SecRule REQUEST_URI "@contains evil" "id:3,phase:2,pass,msg:'next phase'"
SecRule REQUEST_URI "@contains evil" "id:4,phase:5,pass,msg:'logging'"
"#,
        "/evil",
    );
    assert_eq!(ids(&verdict), [1, 4]);
}

#[test]
fn skip_after_jumps_forward_to_the_marker() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains go" "id:1,phase:1,pass,msg:'skips',skipAfter:END"
SecRule REQUEST_URI "@contains go" "id:2,phase:1,pass,msg:'skipped'"
SecMarker END
SecRule REQUEST_URI "@contains go" "id:3,phase:1,pass,msg:'after'"
"#,
        "/go",
    );
    assert_eq!(ids(&verdict), [1, 3]);
}

/// `skipAfter` is a flow action of a rule that matched: no match, no jump.
#[test]
fn skip_after_does_not_jump_when_the_rule_does_not_match() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains nope" "id:1,phase:1,pass,msg:'no',skipAfter:END"
SecRule REQUEST_URI "@contains go" "id:2,phase:1,pass,msg:'runs'"
SecMarker END
"#,
        "/go",
    );
    assert_eq!(ids(&verdict), [2]);
}

/// A chain fires its disruptive action only when every link matched (`rule.go:406-431`, `:444-466`); the actions of
/// the links before the failing one have already run, as in Coraza.
#[test]
fn a_chain_that_matches_in_part_fires_nothing() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains a" "id:1,phase:1,deny,msg:'chain',chain,setvar:tx.first=+1"
    SecRule REQUEST_METHOD "@streq POST" "setvar:tx.second=+1"
SecRule TX:first "@eq 1" "id:2,phase:1,pass,msg:'first ran'"
SecRule TX:second "@eq 1" "id:3,phase:1,pass,msg:'second ran'"
"#,
        "/a",
    );
    assert_eq!(verdict.interruption, None);
    assert_eq!(ids(&verdict), [2]);
}

/// A matched chain is one matched rule, through its first link, and `deny` fires once.
#[test]
fn a_chain_that_matches_fully_is_one_rule_and_denies() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains a" "id:1,phase:1,deny,status:418,msg:'chain',chain"
    SecRule REQUEST_METHOD "@streq GET" "chain"
        SecRule REQUEST_HEADERS:Host "@contains example" ""
"#,
        "/a",
    );
    assert_eq!(ids(&verdict), [1]);
    assert_eq!(
        verdict.interruption.map(|interruption| interruption.status),
        Some(418)
    );
}

/// `MATCHED_VAR_NAME` and `MATCHED_VAR` are the last link's, and the chain's message is expanded after it
/// (`rule.go:433-442`).
#[test]
fn a_chains_message_reads_what_the_last_link_matched() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains a" "id:1,phase:1,pass,msg:'%{matched_var_name}=%{matched_var}',chain"
    SecRule REQUEST_METHOD "@streq GET" ""
"#,
        "/a",
    );
    assert_eq!(
        verdict
            .matched_rules
            .first()
            .map(|rule| rule.msg.as_slice()),
        Some(&b"REQUEST_METHOD=GET"[..])
    );
}

/// Under `DetectionOnly` every rule runs, the first interruption is recorded and nothing is interrupted
/// (`coraza v3.9.0:internal/corazawaf/transaction.go:375-387`); the rule is still a matched rule.
#[test]
fn detection_only_records_the_first_interruption_and_goes_on() {
    let verdict = run(
        r#"
SecRuleEngine DetectionOnly
SecRule REQUEST_URI "@contains evil" "id:1,phase:1,deny,status:401,msg:'first'"
SecRule REQUEST_URI "@contains evil" "id:2,phase:1,deny,status:402,msg:'second'"
SecRule REQUEST_URI "@contains evil" "id:3,phase:2,pass,msg:'next phase'"
"#,
        "/evil",
    );
    assert_eq!(verdict.interruption, None);
    assert_eq!(
        verdict.would_interrupt,
        Some(Interruption {
            rule_id: 1,
            status: 401,
            phase: Phase::RequestHeaders,
        })
    );
    assert_eq!(ids(&verdict), [1, 2, 3]);
}

/// `ctl:ruleEngine=Off` stops the rules after it, in its phase and in the later ones
/// (`rulegroup.go:347-353`, `transaction.go:1138`).
#[test]
fn ctl_rule_engine_off_stops_the_evaluation() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,pass,msg:'turns off',ctl:ruleEngine=Off"
SecRule REQUEST_URI "@contains x" "id:2,phase:1,pass,msg:'same phase'"
SecRule REQUEST_URI "@contains x" "id:3,phase:2,pass,msg:'next phase'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [1]);
}

/// `ctl:ruleEngine=DetectionOnly` turns blocking off for the rest of the request.
#[test]
fn ctl_rule_engine_detection_only_stops_interrupting() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,pass,nolog,ctl:ruleEngine=DetectionOnly"
SecRule REQUEST_URI "@contains x" "id:2,phase:1,deny,msg:'deny'"
SecRule REQUEST_URI "@contains x" "id:3,phase:2,pass,msg:'still runs'"
"#,
        "/x",
    );
    assert_eq!(verdict.interruption, None);
    assert_eq!(verdict.would_interrupt.map(|i| i.rule_id), Some(2));
    assert_eq!(ids(&verdict), [2, 3]);
}

/// D85: the runtime enforces its own answer only while the engine is `On`, so the verdict says what the mode was at
/// the end: the directive's, then the last `ctl:ruleEngine` that ran.
#[test]
fn the_verdict_holds_the_rule_engine_at_the_end_of_the_transaction() {
    let mode = |directive: &str, ctl: &str| {
        let rules = format!(
            "SecRuleEngine {directive}\nSecRule REQUEST_URI \"@contains x\" \"id:1,phase:1,pass,nolog,{ctl}\"\n"
        );
        run(&rules, "/x").rule_engine
    };
    assert_eq!(mode("On", "t:none"), RuleEngine::On);
    assert_eq!(mode("DetectionOnly", "t:none"), RuleEngine::DetectionOnly);
    assert_eq!(mode("On", "ctl:ruleEngine=Off"), RuleEngine::Off);
    assert_eq!(
        mode("On", "ctl:ruleEngine=DetectionOnly"),
        RuleEngine::DetectionOnly
    );
    assert_eq!(mode("DetectionOnly", "ctl:ruleEngine=On"), RuleEngine::On);
}

#[test]
fn a_nolog_rule_is_not_in_the_verdict_but_runs() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,pass,nolog,setvar:tx.seen=1"
SecRule TX:seen "@eq 1" "id:2,phase:1,pass,msg:'saw it'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [2]);
}

/// A rule that matches nothing is not logged.
#[test]
fn a_rule_that_does_not_match_is_not_in_the_verdict() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains y" "id:1,phase:1,pass,msg:'no'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [] as [u32; 0]);
}

/// `severity`, `tag`, `msg`, `logdata` reach the verdict, macros expanded: `%{TX.0}` is the capture, and
/// `%{MATCHED_VAR_NAME}` is spelled as the request spelled the key (`transaction.go:628-660`).
#[test]
fn the_verdict_carries_severity_tags_message_and_expanded_logdata() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@rx ^(a+)(b+)$" "id:7,phase:2,pass,capture,severity:CRITICAL,tag:'t1',tag:'t2',msg:'found %{tx.1}',logdata:'%{MATCHED_VAR_NAME}=%{MATCHED_VAR} %{tx.0} %{tx.2}'"
"#,
        "/?Name=aabbb",
    );
    let rule = verdict.matched_rules.first().expect("matched");
    assert_eq!(rule.id, 7);
    assert_eq!(rule.severity, Some(Severity::Critical));
    assert_eq!(&*rule.tags, ["t1".into(), "t2".into()]);
    assert_eq!(rule.msg, b"found aa");
    assert_eq!(rule.log_data, b"ARGS:Name=aabbb aabbb bbb");
}

/// D219: a rule's `msg` is literal when its template holds no macro, so a reader that hides what a request put in a
/// text can keep it; one with a macro is not, even when it expands to nothing of the request.
#[test]
fn a_message_is_literal_when_its_template_has_no_macro() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@rx ." "id:1,phase:2,pass,msg:'fixed text',logdata:'%{MATCHED_VAR}'"
SecRule ARGS "@rx ." "id:2,phase:2,pass,msg:'value %{MATCHED_VAR}'"
SecRule ARGS "@rx ." "id:3,phase:2,pass,msg:'%{tx.unset}x'"
SecRule ARGS "@rx ." "id:4,phase:2,pass,log"
"#,
        "/?q=v",
    );
    let literal = |id| {
        verdict
            .matched_rules
            .iter()
            .find(|rule| rule.id == id)
            .map(|rule| (rule.msg.as_slice(), rule.msg_is_literal))
    };
    assert_eq!(literal(1), Some((&b"fixed text"[..], true)));
    assert_eq!(literal(2), Some((&b"value v"[..], false)));
    assert_eq!(literal(3), Some((&b"x"[..], false)));
    assert_eq!(literal(4), Some((&b""[..], false)));
}

/// D219: a chain's message is the starter's template, expanded after the last link: a macro in it reads what a later
/// link matched, so it is not literal; a chain whose starter has literal text keeps it whatever the links read.
#[test]
fn a_chains_message_is_literal_by_the_starters_template() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_METHOD "@streq GET" "id:1,phase:2,pass,msg:'read %{MATCHED_VAR}',chain"
    SecRule ARGS:q "@rx ." ""
SecRule REQUEST_METHOD "@streq GET" "id:2,phase:2,pass,msg:'chain text',chain"
    SecRule ARGS:q "@rx ." ""
"#,
        "/?q=secret",
    );
    let rule = |id| {
        verdict
            .matched_rules
            .iter()
            .find(|rule| rule.id == id)
            .map(|rule| (rule.msg.as_slice(), rule.msg_is_literal))
    };
    assert_eq!(rule(1), Some((&b"read secret"[..], false)));
    assert_eq!(rule(2), Some((&b"chain text"[..], true)));
}

/// The matches of the `index`th logged rule as text: variable, key, value.
fn matches(verdict: &Verdict, index: usize) -> Vec<(&'static str, Option<String>, String)> {
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    verdict.matched_rules[index]
        .matches
        .iter()
        .map(|found| {
            (
                found.variable,
                found.key.as_deref().map(text),
                text(&found.value),
            )
        })
        .collect()
}

/// D150: a logged rule keeps each value it matched, in match order: the variable, the key as the request spelled it
/// (none for a scalar), and the value the operator saw, transformed (`coraza v3.9.0:internal/corazawaf/rule.go:332-338`).
#[test]
fn a_logged_rule_keeps_each_value_it_matched() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS|REQUEST_METHOD "@rx ^[a-z]+$" "id:1,phase:1,pass,log,t:lowercase"
"#,
        "/?Name=AB&n=1&b=CD",
    );
    assert_eq!(
        matches(&verdict, 0),
        [
            ("ARGS", Some("Name".to_owned()), "ab".to_owned()),
            ("ARGS", Some("b".to_owned()), "cd".to_owned()),
            ("REQUEST_METHOD", None, "get".to_owned()),
        ]
    );
}

/// D150: a chain keeps the matches of every link (`coraza v3.9.0:internal/corazawaf/rule.go:429`), and a rule only its
/// own: `MATCHED_VARS` is emptied before each rule.
#[test]
fn a_chain_keeps_the_matches_of_every_link_and_a_rule_only_its_own() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS:a "@rx ." "id:1,phase:1,pass,log,chain"
    SecRule ARGS:b "@rx ." ""
SecRule ARGS:b "@rx ." "id:2,phase:1,pass,log"
"#,
        "/?a=1&b=2",
    );
    assert_eq!(ids(&verdict), [1, 2]);
    let b = ("ARGS", Some("b".to_owned()), "2".to_owned());
    assert_eq!(
        matches(&verdict, 0),
        [("ARGS", Some("a".to_owned()), "1".to_owned()), b.clone()]
    );
    assert_eq!(matches(&verdict, 1), [b]);
}

/// A rule whose `msg` reads `TX` expands it when it matches, before a later setup `SecAction` runs: the setup
/// pre-evaluation (D54) must not move that `SecAction` ahead of it (`coraza v3.9.0:internal/corazawaf/rule.go:346-353`).
#[test]
fn a_harmless_rules_msg_reads_tx_before_the_setup_rules() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_METHOD "@rx ." "id:1,phase:1,pass,log,msg:'a=%{tx.a}',logdata:'b=%{tx.a}'"
SecAction "id:2,phase:1,pass,nolog,setvar:tx.a=5"
"#,
        "/",
    );
    let rule = verdict.matched_rules.first().expect("matched");
    assert_eq!(rule.msg, b"a=");
    assert_eq!(rule.log_data, b"b=");
}

/// A transformation runs before the operator, and `MATCHED_VAR` is what the operator saw (`transaction.go:628-660`).
#[test]
fn the_operator_sees_the_transformed_value() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@streq abc" "id:1,phase:1,pass,t:lowercase,t:urlDecodeUni,msg:'%{matched_var}'"
"#,
        "/?q=%41BC",
    );
    assert_eq!(
        verdict.matched_rules.first().map(|r| r.msg.as_slice()),
        Some(&b"abc"[..])
    );
}

/// D203: an `@rx` that reads characters of a non-ASCII value folds it once for each chain that changes it, and a rule
/// reads the copy of its own chain: `É A` is `Éa` for rules 1 and 4, `ÉA` for rule 2, and rule 3, with no chain, reads
/// the value itself, which the other copies must not stand in for. The rules run in both orders.
#[test]
fn rules_with_different_chains_read_their_own_fold_of_a_non_ascii_value() {
    let rules = r#"
SecRuleEngine On
SecRule ARGS:x "@rx ^.a$" "id:1,phase:1,pass,log,t:lowercase,t:removeWhitespace"
SecRule ARGS:x "@rx ^.a$" "id:2,phase:1,pass,log,t:removeWhitespace"
SecRule ARGS:x "@rx ^.a$" "id:3,phase:1,pass,log"
SecRule ARGS:x "@rx ^.a$" "id:4,phase:1,pass,log,t:lowercase,t:removeWhitespace"
"#;
    assert_eq!(ids(&run(rules, "/?x=%C3%89A")), [1, 4]);
    let reversed = r#"
SecRuleEngine On
SecRule ARGS:x "@rx ^.a$" "id:3,phase:1,pass,log"
SecRule ARGS:x "@rx ^.a$" "id:2,phase:1,pass,log,t:removeWhitespace"
SecRule ARGS:x "@rx ^.a$" "id:1,phase:1,pass,log,t:lowercase,t:removeWhitespace"
"#;
    assert_eq!(ids(&run(reversed, "/?x=%C3%89A")), [1]);
}

/// D203: a chain that leaves the value as it is, here `t:lowercase` on `éa`, shares the copy of the value itself
/// with a rule that has no chain, and both read it right.
#[test]
fn a_chain_that_leaves_a_non_ascii_value_alone_reads_it_as_the_value() {
    let rules = r#"
SecRuleEngine On
SecRule ARGS:x "@rx ^.a$" "id:1,phase:1,pass,log,t:lowercase"
SecRule ARGS:x "@rx ^.a$" "id:2,phase:1,pass,log"
SecRule ARGS:x "@rx ^.$" "id:3,phase:1,pass,log,t:lowercase"
"#;
    assert_eq!(ids(&run(rules, "/?x=%C3%A9a")), [1, 2]);
}

/// D203: a `setvar` that rewrites a non-ASCII `TX` value gives it a new identity, so the next rule reads the new
/// value, not the copy of the old one.
#[test]
fn a_rewritten_non_ascii_tx_value_is_folded_again() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_METHOD "@rx ." "id:1,phase:1,pass,nolog,setvar:'tx.v=é'"
SecRule TX:v "@rx ^.$" "id:2,phase:1,pass,log"
SecRule REQUEST_METHOD "@rx ." "id:3,phase:1,pass,nolog,setvar:'tx.v=éé'"
SecRule TX:v "@rx ^..$" "id:4,phase:1,pass,log"
SecRule TX:v "@rx ^.$" "id:5,phase:1,pass,log"
"#,
        "/",
    );
    assert_eq!(ids(&verdict), [2, 4]);
}

/// `setvar` reads macros, adds, subtracts and deletes (`setvar.go:156-283`).
#[test]
fn setvar_sets_adds_subtracts_and_deletes() {
    let verdict = run(
        r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=5,setvar:tx.a=+3,setvar:tx.a=-1,setvar:tx.b=%{tx.a},setvar:tx.c=1,setvar:!tx.c"
SecRule TX:a "@eq 7" "id:2,phase:1,pass,msg:'a'"
SecRule TX:b "@eq 7" "id:3,phase:1,pass,msg:'b'"
SecRule &TX:c "@eq 0" "id:4,phase:1,pass,msg:'c'"
"#,
        "/",
    );
    assert_eq!(ids(&verdict), [2, 3, 4]);
}

/// The profile's scoring is `setvar` and `@ge`, nothing else (D9): 949110 compares the score with a threshold the
/// setup snapshot (D54) holds, so a different threshold changes the verdict without touching the engine.
#[test]
fn anomaly_scoring_emerges_from_setvar_and_the_threshold_of_the_snapshot() {
    let rules = |threshold: u32| {
        format!(
            r#"
SecRuleEngine On
SecAction "id:900110,phase:1,pass,nolog,setvar:tx.inbound_anomaly_score_threshold={threshold},setvar:tx.critical_anomaly_score=5"
SecRule ARGS "@contains bad" "id:920001,phase:2,pass,msg:'bad',severity:CRITICAL,setvar:'tx.blocking_inbound_anomaly_score=+%{{tx.critical_anomaly_score}}'"
SecRule TX:BLOCKING_INBOUND_ANOMALY_SCORE "@ge %{{tx.inbound_anomaly_score_threshold}}" "id:949110,phase:2,deny,status:403,msg:'Inbound Anomaly Score Exceeded (Total Score: %{{tx.blocking_inbound_anomaly_score}})'"
"#
        )
    };
    let blocked = run(&rules(5), "/?a=bad&b=bad");
    assert_eq!(ids(&blocked), [920_001, 949_110]);
    // Two values matched, so the rule scored twice: 10, per matched value.
    assert_eq!(blocked.blocking_anomaly_score, 10);
    assert_eq!(
        blocked
            .interruption
            .map(|interruption| interruption.rule_id),
        Some(949_110)
    );
    assert_eq!(
        blocked.matched_rules.last().map(|rule| rule.msg.as_slice()),
        Some(&b"Inbound Anomaly Score Exceeded (Total Score: 10)"[..])
    );

    let passed = run(&rules(11), "/?a=bad&b=bad");
    assert_eq!(ids(&passed), [920_001]);
    assert_eq!(passed.blocking_anomaly_score, 10);
    assert_eq!(passed.interruption, None);
}

#[test]
fn initcol_is_a_runtime_error() {
    let program = program(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:5,phase:1,pass,initcol:ip=%{remote_addr}"
"#,
    );
    let mut transaction = transaction(&program);
    transaction.request_line(b"GET", b"/x", b"HTTP/1.1");
    let error = transaction
        .process_request_headers()
        .expect_err("initcol does not run");
    assert!(matches!(error, Error::InitCol { rule_id: 5 }));
}

/// `SecAction` has no target and matches once; `MATCHED_VARS` is emptied before each rule (`rulegroup.go:323-325`).
#[test]
fn matched_vars_is_emptied_before_each_rule() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@rx ." "id:1,phase:1,pass,nolog"
SecRule &MATCHED_VARS "@eq 0" "id:2,phase:1,pass,msg:'emptied'"
"#,
        "/?a=1",
    );
    assert_eq!(ids(&verdict), [2]);
}

/// A rule with no value to inspect does not match, negated or not (`rule.go:273-395`: the operator runs once per
/// value).
#[test]
fn a_negated_operator_on_no_value_does_not_match() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS:missing "!@rx x" "id:1,phase:1,pass,msg:'no value'"
SecRule ARGS:a "!@rx x" "id:2,phase:1,pass,msg:'value'"
"#,
        "/?a=1",
    );
    assert_eq!(ids(&verdict), [2]);
}

// The phase guard (D58). Coraza skips a call out of order silently on `lastPhase` (`transaction.go:1143-1147`,
// `:1364-1376`); the engine returns `Error::PhaseOrder`.

fn is_out_of_order(
    result: &Result<Outcome, Error>,
    expected_called: Phase,
    expected_last: Option<Phase>,
) -> bool {
    matches!(
        result,
        Err(Error::PhaseOrder { called, last }) if *called == expected_called && *last == expected_last
    )
}

#[test]
fn phase_1_twice_is_an_error() {
    let program = program("SecRuleEngine On\n");
    let mut transaction = transaction(&program);
    transaction.request_line(b"GET", b"/", b"HTTP/1.1");
    let _ = transaction.process_request_headers().expect("first call"); // in the Verdict
    assert!(is_out_of_order(
        &transaction.process_request_headers(),
        Phase::RequestHeaders,
        Some(Phase::RequestHeaders),
    ));
}

#[test]
fn phase_2_twice_is_an_error() {
    let program = program("SecRuleEngine On\n");
    let mut transaction = transaction(&program);
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    let _ = transaction.process_request_body().expect("first call"); // in the Verdict
    assert!(is_out_of_order(
        &transaction.process_request_body(),
        Phase::RequestBody,
        Some(Phase::RequestBody),
    ));
}

#[test]
fn the_body_before_the_headers_is_an_error() {
    let program = program("SecRuleEngine On\n");
    let mut transaction = transaction(&program);
    assert!(is_out_of_order(
        &transaction.process_request_body(),
        Phase::RequestBody,
        None,
    ));
}

#[test]
fn the_headers_after_the_body_are_an_error() {
    let program = program("SecRuleEngine On\n");
    let mut transaction = transaction(&program);
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    let _ = transaction.process_request_body().expect("phase 2"); // in the Verdict
    assert!(is_out_of_order(
        &transaction.process_request_headers(),
        Phase::RequestHeaders,
        Some(Phase::RequestBody),
    ));
}

/// A refused call runs nothing: the rules do not run a second time, so the score does not double.
#[test]
fn a_refused_call_does_not_run_the_rules_again() {
    let program = program(
        r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:tx.blocking_inbound_anomaly_score=+5"
"#,
    );
    let mut transaction = transaction(&program);
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    transaction
        .process_request_headers()
        .expect_err("phase 1 again");
    let verdict = transaction.process_logging().expect("phase 5");
    assert_eq!(verdict.blocking_anomaly_score, 5);
}

/// Phase 5 follows whatever ran, or nothing: an integration that stops at an interruption skips the body.
#[test]
fn logging_runs_after_any_phase_or_none() {
    let program = program("SecRuleEngine On\n");
    transaction(&program).process_logging().expect("no phase");
    let mut headers_only = transaction(&program);
    let _ = headers_only.process_request_headers().expect("phase 1"); // in the Verdict
    headers_only.process_logging().expect("after phase 1");
}

// What a chain does around `ctl:ruleEngine=Off` (`rule.go:406-431`: `IsRuleEngineOff` is checked before every link
// after the first; `rulegroup.go:347-353`: the loop stops after the rule).

/// Off from the first link: the next link never runs, so the chain does not match: no message, no interruption, and
/// none of the rules after it.
#[test]
fn rule_engine_off_in_the_first_link_ends_the_chain_unmatched() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,deny,msg:'chain',chain,ctl:ruleEngine=Off,setvar:tx.first=1"
    SecRule REQUEST_METHOD "@streq GET" "setvar:tx.second=1"
SecRule TX:second "@eq 1" "id:2,phase:1,pass,msg:'second ran'"
SecRule TX:first "@eq 1" "id:3,phase:1,pass,msg:'after'"
"#,
        "/x",
    );
    assert_eq!(verdict.interruption, None);
    assert_eq!(ids(&verdict), [] as [u32; 0]);
}

/// Off from the last link: that link matched, so the chain matched; nothing after it runs. The engine is Off, so no
/// interruption is kept.
#[test]
fn rule_engine_off_in_the_last_link_still_matches_the_chain() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,deny,msg:'chain',chain"
    SecRule REQUEST_METHOD "@streq GET" "ctl:ruleEngine=Off"
SecRule REQUEST_URI "@contains x" "id:2,phase:1,pass,msg:'after'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [1]);
    assert_eq!(verdict.interruption, None);
    assert_eq!(verdict.would_interrupt, None);
}

// `skipAfter`: a marker that is absent, or that follows no rule of the phase, is a compile error (pinned in
// `compile/tests.rs`: `skip_after_an_unknown_marker_names_the_rule`).

/// A jump to a marker with no op after it ends the phase (`rulegroup.go:213-354`: the loop ends with the rules).
#[test]
fn skip_after_to_a_marker_at_the_end_ends_the_phase() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains go" "id:1,phase:1,pass,msg:'skips',skipAfter:END"
SecRule REQUEST_URI "@contains go" "id:2,phase:1,pass,msg:'skipped'"
SecMarker END
SecRule REQUEST_URI "@contains go" "id:3,phase:2,pass,msg:'next phase'"
"#,
        "/go",
    );
    assert_eq!(ids(&verdict), [1, 3]);
}

/// A chain whose first link does not match stops there: nothing of the second link runs.
#[test]
fn a_chain_whose_first_link_does_not_match_runs_no_later_link() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains nope" "id:1,phase:1,deny,msg:'chain',chain,setvar:tx.first=+1"
    SecRule REQUEST_METHOD "@streq GET" "setvar:tx.second=+1"
SecRule &TX:first "@eq 0" "id:2,phase:1,pass,msg:'first did not run'"
SecRule &TX:second "@eq 0" "id:3,phase:1,pass,msg:'second did not run'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [2, 3]);
    assert_eq!(verdict.interruption, None);
}

/// A link after the first runs its actions once per matched value, as the first does (`rule.go:332-355`).
#[test]
fn a_later_link_matching_several_values_runs_its_actions_for_each() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_METHOD "@streq GET" "id:1,phase:1,pass,nolog,chain"
    SecRule ARGS "@rx ^[0-9]$" "setvar:tx.hits=+1"
SecRule TX:hits "@eq 3" "id:2,phase:1,pass,msg:'three'"
"#,
        "/?a=1&b=2&c=3&d=x",
    );
    assert_eq!(ids(&verdict), [2]);
}

/// `MATCHED_VARS` is emptied per rule, not per link: a later link sees what the earlier ones matched
/// (`rulegroup.go:323-325` empties it before the rule, `rule.go:406-431` runs the links inside it).
#[test]
fn matched_vars_accumulates_across_the_links_of_a_chain() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS:a "@rx ." "id:1,phase:1,pass,msg:'chain',chain"
    SecRule ARGS:b "@rx ." "chain"
        SecRule &MATCHED_VARS "@eq 2" ""
"#,
        "/?a=1&b=2",
    );
    assert_eq!(ids(&verdict), [1]);
}

/// Under `DetectionOnly` a phase 5 `deny` is only recorded: the first interruption stands as `would_interrupt`, and
/// the phase of the interruption is the logging one.
#[test]
fn detection_only_records_a_phase_5_deny() {
    let verdict = run(
        r#"
SecRuleEngine DetectionOnly
SecRule REQUEST_URI "@contains x" "id:1,phase:5,deny,status:402,msg:'logging'"
"#,
        "/x",
    );
    assert_eq!(verdict.interruption, None);
    assert_eq!(
        verdict.would_interrupt,
        Some(Interruption {
            rule_id: 1,
            status: 402,
            phase: Phase::Logging,
        })
    );
}

/// An earlier interruption stays the one reported: the phase 5 rule does not replace it under `DetectionOnly`.
#[test]
fn detection_only_keeps_the_first_interruption_over_a_phase_5_deny() {
    let verdict = run(
        r#"
SecRuleEngine DetectionOnly
SecRule REQUEST_URI "@contains x" "id:1,phase:1,deny,status:401,msg:'first'"
SecRule REQUEST_URI "@contains x" "id:2,phase:5,deny,status:402,msg:'logging'"
"#,
        "/x",
    );
    assert_eq!(
        verdict
            .would_interrupt
            .map(|interruption| interruption.rule_id),
        Some(1)
    );
    assert_eq!(ids(&verdict), [1, 2]);
}

/// With the engine `On`, the phase 5 `deny` is the verdict's interruption (nobody is left to enforce it, D58).
#[test]
fn a_phase_5_deny_is_the_interruption_of_the_verdict() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:5,deny,msg:'logging'"
"#,
        "/x",
    );
    assert_eq!(
        verdict.interruption,
        Some(Interruption {
            rule_id: 1,
            status: 403,
            phase: Phase::Logging,
        })
    );
}

// `setvar` edge cases (`setvar.go:156-283`).

/// Deleting a key that is not there does nothing (`:220-222`, `Remove` of a missing key).
#[test]
fn setvar_delete_of_a_missing_key_does_nothing() {
    let verdict = run(
        r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:!tx.missing,setvar:tx.kept=1"
SecRule &TX:missing "@eq 0" "id:2,phase:1,pass,msg:'still missing'"
SecRule TX:kept "@eq 1" "id:3,phase:1,pass,msg:'the next setvar ran'"
"#,
        "/",
    );
    assert_eq!(ids(&verdict), [2, 3]);
}

/// `coraza v3.9.0:internal/actions/setvar_nonint_current_test.go`: `=+` and `=-` on a current value that is not an
/// integer count it as 0.
#[test]
fn setvar_add_to_a_non_numeric_value_counts_it_as_zero() {
    let verdict = run(
        r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=abc,setvar:tx.a=+2,setvar:tx.b=0.1,setvar:tx.b=-5"
SecRule TX:a "@streq 2" "id:2,phase:1,pass,msg:'a'"
SecRule TX:b "@streq -5" "id:3,phase:1,pass,msg:'b'"
"#,
        "/",
    );
    assert_eq!(ids(&verdict), [2, 3]);
}

/// A sign before text that is not an integer is not arithmetic (`isRelativeChange`, `setvar.go:132-143`): the text is
/// stored as written, `tx.` included.
#[test]
fn setvar_sign_before_text_stores_it_as_written() {
    let verdict = run(
        r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:tx.a=5,setvar:tx.a=+tx.other,setvar:tx.b=+abc,setvar:tx.c=-abc"
SecRule TX:a "@streq +tx.other" "id:2,phase:1,pass,msg:'a stored as written'"
SecRule TX:b "@streq +abc" "id:3,phase:1,pass,msg:'b stored as written'"
SecRule TX:c "@streq -abc" "id:4,phase:1,pass,msg:'c stored as written'"
"#,
        "/",
    );
    assert_eq!(ids(&verdict), [2, 3, 4]);
}

/// `coraza v3.9.0:testing/engine/setvar_relative.go`: the rule text decides whether a `setvar` is arithmetic; a
/// non-integer operand adds 0, a signed value assigned plainly is stored, an out-of-range operand is its bound and the
/// sum saturates. Here the rules run at setup (the snapshot) and on a request.
#[test]
fn setvar_relative_change_is_decided_by_the_rule_text() {
    let rules = r#"
SecAction "id:9100,phase:1,nolog,setvar:tx.risk=5"
SecRule ARGS:bot_score "@ge 0" "id:9101,phase:1,nolog,setvar:tx.risk=+%{ARGS.bot_score}"
SecRule TX:risk "@streq 5" "id:9103,phase:1,log"

SecAction "id:9104,phase:1,nolog,setvar:tx.a=10"
SecRule ARGS:val "@rx ." "id:9105,phase:1,nolog,setvar:tx.a=%{ARGS.val}"
SecRule TX:a "@streq -3" "id:9106,phase:1,log"

SecAction "id:9107,phase:1,nolog,setvar:tx.s=5"
SecRule ARGS:big "@rx ." "id:9108,phase:1,nolog,setvar:tx.s=+%{ARGS.big}"
SecRule TX:s "@streq 9223372036854775807" "id:9109,phase:1,log"
SecRule ARGS:huge "@rx ." "id:9110,phase:1,nolog,setvar:tx.h=5,setvar:tx.h=+%{ARGS.huge}"
SecRule TX:h "@streq 9223372036854775807" "id:9111,phase:1,log"
SecRule ARGS:neg "@rx ." "id:9112,phase:1,nolog,setvar:tx.g=5,setvar:tx.g=-%{ARGS.neg}"
SecRule TX:g "@streq 9223372036854775807" "id:9113,phase:1,log"

SecAction "id:9114,phase:1,nolog,setvar:tx.t=+abc,setvar:tx.n=tx.x,setvar:tx.u=z,setvar:tx.u=+%{tx.n}"
SecRule TX:t "@streq +abc" "id:9115,phase:1,log"
SecRule TX:u "@streq z" "id:9116,phase:1,log"
"#;
    assert_eq!(ids(&run(rules, "/login?bot_score=x")), [9103, 9115, 9116]);
    assert_eq!(ids(&run(rules, "/login?val=-3")), [9103, 9106, 9115, 9116]);
    assert_eq!(
        ids(&run(
            rules,
            "/login?big=9223372036854775807&huge=99999999999999999999&neg=-99999999999999999999"
        )),
        [9103, 9109, 9111, 9113, 9115, 9116]
    );
}

/// `setvar:tx.x=` stores an empty value, written out or expanded from a macro, not one of the numbers `TX` borrows
/// (`stored`).
#[test]
fn setvar_of_an_empty_value_stores_it_empty() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_METHOD "@rx ." "id:1,phase:1,pass,nolog,setvar:tx.x=,setvar:'tx.y=%{tx.unset}'"
SecRule TX:x "@rx ^$" "id:2,phase:1,pass,msg:'x is empty'"
SecRule TX:y "@rx ^$" "id:3,phase:1,pass,msg:'y is empty'"
SecRule &TX:x "@eq 1" "id:4,phase:1,pass,msg:'x is set'"
SecRule &TX:y "@eq 1" "id:5,phase:1,pass,msg:'y is set'"
"#,
        "/",
    );
    assert_eq!(ids(&verdict), [2, 3, 4, 5]);
}

/// A key that expands to nothing sets nothing (`:115-120`: logged and skipped); no entry with an empty key appears.
#[test]
fn setvar_with_a_key_that_expands_to_nothing_does_nothing() {
    let verdict = run(
        r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:'tx.%{tx.unset}=1',setvar:tx.after=1"
SecRule &TX:/^$/ "@eq 0" "id:2,phase:1,pass,msg:'no empty key'"
SecRule TX:after "@eq 1" "id:3,phase:1,pass,msg:'the next setvar ran'"
"#,
        "/",
    );
    assert_eq!(ids(&verdict), [2, 3]);
}

// The message of a matched rule (`transaction.go:709-716`: the first match whose message is not empty gives the
// message and its data; `rule.go:433-442`: a chain's is expanded once, from the starter, after the last link).

/// The last link of a chain has no `msg` (CRS never gives one to a link): the chain's message is still the
/// starter's.
#[test]
fn a_chain_whose_last_link_has_no_message_keeps_the_starters() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains a" "id:1,phase:1,pass,msg:'starter',logdata:'data',chain"
    SecRule REQUEST_METHOD "@streq GET" "chain"
        SecRule REQUEST_HEADERS:Host "@contains example" ""
"#,
        "/a",
    );
    let rule = verdict.matched_rules.first().expect("matched");
    assert_eq!(
        (rule.msg.as_slice(), rule.log_data.as_slice()),
        (&b"starter"[..], &b"data"[..])
    );
}

/// A message that expands to nothing leaves the data empty too: Coraza keeps the data only of a match that gave a
/// message.
#[test]
fn an_empty_message_drops_the_logdata() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains a" "id:1,phase:1,pass,msg:'%{tx.unset}',logdata:'data'"
"#,
        "/a",
    );
    let rule = verdict.matched_rules.first().expect("matched");
    assert!(rule.msg.is_empty() && rule.log_data.is_empty());
}

/// A rule that matches several values takes the message of the first match whose message is not empty, and the
/// data of that match.
#[test]
fn the_first_non_empty_message_of_several_matches_wins() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS "@rx ^x?$" "id:1,phase:1,pass,msg:'%{matched_var}',logdata:'at %{matched_var_name}'"
"#,
        "/?a=&b=x&c=x",
    );
    let rule = verdict.matched_rules.first().expect("matched");
    assert_eq!(
        (rule.msg.as_slice(), rule.log_data.as_slice()),
        (&b"x"[..], &b"at ARGS:b"[..])
    );
}

/// `ctl:ruleRemoveById` removes the rules after it in its phase (`rulegroup.go:303-318`, the check is per rule,
/// when its turn comes) and the rules of the later phases; the ones before it have run.
#[test]
fn ctl_rule_remove_by_id_acts_on_the_rules_not_run_yet() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,pass,msg:'before'"
SecRule REQUEST_URI "@contains x" "id:2,phase:1,pass,nolog,ctl:ruleRemoveById=3,ctl:ruleRemoveById=4"
SecRule REQUEST_URI "@contains x" "id:3,phase:1,pass,msg:'same phase'"
SecRule REQUEST_URI "@contains x" "id:4,phase:2,pass,msg:'later phase'"
SecRule REQUEST_URI "@contains x" "id:5,phase:2,pass,msg:'kept'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [1, 5]);
}

/// A rule removed in phase 1 is not retroactive: the rules already run keep their place in the verdict.
#[test]
fn ctl_rule_remove_by_id_does_not_undo_the_rules_already_run() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,pass,msg:'ran'"
SecRule REQUEST_URI "@contains x" "id:2,phase:2,pass,nolog,ctl:ruleRemoveById=1"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [1]);
}

/// A range removes both of its ends (`ctl.go:281-304`, `parseRange`; the check at `rulegroup.go:310-317`).
#[test]
fn ctl_rule_remove_by_id_takes_a_range() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,pass,nolog,ctl:ruleRemoveById=11-13"
SecRule REQUEST_URI "@contains x" "id:10,phase:2,pass,msg:'below'"
SecRule REQUEST_URI "@contains x" "id:11,phase:2,pass,msg:'first'"
SecRule REQUEST_URI "@contains x" "id:12,phase:2,pass,msg:'inside'"
SecRule REQUEST_URI "@contains x" "id:13,phase:2,pass,msg:'last'"
SecRule REQUEST_URI "@contains x" "id:14,phase:2,pass,msg:'above'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [10, 14]);
}

/// A removed rule runs nothing of itself, `skipAfter` included: the rules it would have jumped over run.
#[test]
fn a_removed_rule_does_not_skip() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,pass,nolog,ctl:ruleRemoveById=2"
SecRule REQUEST_URI "@contains x" "id:2,phase:1,pass,nolog,skipAfter:END"
SecRule REQUEST_URI "@contains x" "id:3,phase:1,pass,msg:'jumped over'"
SecMarker END
SecRule REQUEST_URI "@contains x" "id:4,phase:1,pass,msg:'after the marker'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [3, 4]);
}

/// `ctl:ruleRemoveByTag` compares the whole tag (`ctl.go:312-318`, `utils.InSlice`): a tag that merely contains
/// the argument is not removed.
#[test]
fn ctl_rule_remove_by_tag_takes_the_whole_tag() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=OWASP_CRS"
SecRule REQUEST_URI "@contains x" "id:2,phase:2,pass,msg:'tagged',tag:'language-php',tag:'OWASP_CRS'"
SecRule REQUEST_URI "@contains x" "id:3,phase:2,pass,msg:'longer tag',tag:'OWASP_CRS/WEB_ATTACK'"
SecRule REQUEST_URI "@contains x" "id:4,phase:2,pass,msg:'no tag'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), [3, 4]);
}

/// The `ctl` of 920539: a JSON body turns 920540 off (`ctl.go:281`). The rule that holds it runs in phase 2.
#[test]
fn ctl_rule_remove_by_id_from_a_later_phase_removes_the_rest_of_that_phase() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:920539,phase:2,pass,nolog,ctl:ruleRemoveById=920540"
SecRule REQUEST_URI "@contains x" "id:920540,phase:2,pass,msg:'unicode'"
"#,
        "/x",
    );
    assert_eq!(ids(&verdict), Vec::<u32>::new());
}

/// A key narrows `ctl:ruleRemoveTargetById` to that one target (`ctl.go:162-175`; the exception matches the key
/// case-insensitively, `transaction.go:781,801`).
#[test]
fn ctl_rule_remove_target_by_id_with_a_key_removes_that_target_only() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2;ARGS:A"
SecRule ARGS "@contains evil" "id:2,phase:2,pass,msg:'evil argument'"
"#;
    assert_eq!(ids(&run(rules, "/?a=evil")), Vec::<u32>::new());
    assert_eq!(ids(&run(rules, "/?b=evil")), [2]);
}

/// A regular-expression key removes every argument it selects.
#[test]
fn ctl_rule_remove_target_by_id_takes_a_regex_key() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2;ARGS:/^json\./"
SecRule ARGS "@contains evil" "id:2,phase:2,pass,msg:'evil argument'"
"#;
    assert_eq!(ids(&run(rules, "/?json.a=evil")), Vec::<u32>::new());
    assert_eq!(ids(&run(rules, "/?jsonx=evil")), [2]);
}

/// The id of `ctl:ruleRemoveTargetById` may be a range (`ctl.go:162-175`).
#[test]
fn ctl_rule_remove_target_by_id_takes_a_range() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=10-11;ARGS"
SecRule ARGS "@contains evil" "id:10,phase:2,pass,msg:'in range'"
SecRule ARGS "@contains evil" "id:11,phase:2,pass,msg:'in range too'"
SecRule ARGS "@contains evil" "id:12,phase:2,pass,msg:'out of range'"
"#,
        "/?a=evil",
    );
    assert_eq!(ids(&verdict), [12]);
}

/// The 941010 pattern: a variable removed by tag (`ctl.go:176-182`, exact tag), the other variables of the rule
/// kept.
#[test]
fn ctl_rule_remove_target_by_tag_removes_the_variable_whole() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_FILENAME "@contains skip" "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=xss-perf-disable;REQUEST_FILENAME"
SecRule REQUEST_FILENAME|ARGS "@contains evil" "id:2,phase:2,pass,msg:'tagged',tag:'xss-perf-disable'"
SecRule REQUEST_FILENAME|ARGS "@contains evil" "id:3,phase:2,pass,msg:'other tag',tag:'xss'"
"#;
    assert_eq!(ids(&run(rules, "/skip-evil")), [3]);
    assert_eq!(ids(&run(rules, "/skip?a=evil")), [2, 3]);
    // Without the `ctl`, nothing is removed.
    assert_eq!(ids(&run(rules, "/evil")), [2, 3]);
}

/// The exception applies to every link of a chain, under the id of the starter (`rule.go:266-286`, `:270`).
#[test]
fn ctl_rule_remove_target_applies_to_the_links_of_a_chain() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2;ARGS:a"
SecRule REQUEST_URI "@contains /" "id:2,phase:2,chain,pass,msg:'chained'"
    SecRule ARGS:a "@contains evil" ""
"#;
    assert_eq!(ids(&run(rules, "/?a=evil")), Vec::<u32>::new());
}

/// `&ARGS` of a variable a `ctl` removed counts zero (`transaction.go:813-821`).
#[test]
fn a_removed_variable_counts_zero() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2;ARGS"
SecRule &ARGS "@eq 0" "id:2,phase:2,pass,msg:'no arguments'"
"#;
    assert_eq!(ids(&run(rules, "/?a=1&b=2")), [2]);
}

/// The overlay is the transaction's: the program is shared and a later transaction does not see a removal (D54).
#[test]
fn a_removal_does_not_outlive_its_transaction() {
    let program = program(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains x" "id:1,phase:1,pass,nolog,ctl:ruleRemoveById=2,ctl:ruleRemoveTargetById=3;ARGS"
SecRule REQUEST_URI "@rx ." "id:2,phase:2,pass,msg:'removable'"
SecRule ARGS "@contains evil" "id:3,phase:2,pass,msg:'argument'"
"#,
    );
    let verdict_of = |uri: &[u8]| {
        let mut transaction = transaction(&program);
        transaction.request_line(b"GET", uri, b"HTTP/1.1");
        transaction.request_header(b"Host", b"example.test");
        let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
        let _ = transaction.process_request_body().expect("phase 2"); // in the Verdict
        transaction.process_logging().expect("phase 5")
    };
    assert_eq!(ids(&verdict_of(b"/x?a=evil")), Vec::<u32>::new());
    assert_eq!(ids(&verdict_of(b"/y?a=evil")), [2, 3]);
}

/// The exception compares the variable only, as Coraza does (`rule.go:243-247`, `c.Variable == v.Variable`): `ARGS`
/// does not narrow `ARGS_GET`.
#[test]
fn ctl_rule_remove_target_of_args_does_not_narrow_args_get() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2-3;ARGS"
SecRule ARGS_GET "@contains evil" "id:2,phase:2,pass,msg:'ARGS_GET'"
SecRule ARGS "@contains evil" "id:3,phase:2,pass,msg:'ARGS'"
"#;
    assert_eq!(ids(&run(rules, "/?a=evil")), [2]);
}

/// A selector of a `ctl` regex ignores case on a lowercased key when it holds a capital, and its dot matches a
/// newline, as a rule's does (`coraza v3.9.0:internal/actions/ctl.go:437-439`, D64, D129).
#[test]
fn ctl_rule_remove_target_regex_key_folds_case_and_is_dot_all() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=2;ARGS:/^JSON_/"
SecRule REQUEST_URI "@contains /" "id:3,phase:1,pass,nolog,ctl:ruleRemoveTargetById=4;ARGS:/^a.b$/"
SecRule ARGS "@contains evil" "id:2,phase:2,pass,msg:'upper-case pattern'"
SecRule ARGS "@contains evil" "id:4,phase:2,pass,msg:'dot'"
"#;
    assert_eq!(ids(&run(rules, "/?JSON_x=evil")), [4]);
    assert_eq!(ids(&run(rules, "/?json_x=evil")), [4]);
    assert_eq!(ids(&run(rules, "/?a%0Ab=evil")), [2]);
}

/// A rule's regex selector and exception match a newline with a dot (`coraza v3.9.0:internal/corazawaf/rule.go:788-793`,
/// D129).
#[test]
fn a_rule_regex_selector_is_dot_all() {
    let rules = r#"
SecRuleEngine On
SecRule ARGS:/^a.b$/ "@contains evil" "id:1,phase:2,pass,msg:'selector'"
SecRule ARGS|!ARGS:/^a.b$/ "@contains evil" "id:2,phase:2,pass,msg:'exception'"
"#;
    assert_eq!(ids(&run(rules, "/?a%0Ab=evil")), [1]);
}

/// A rule that is removed is not run at all, so it does not empty `MATCHED_VARS` (`rulegroup.go:206-218`, before
/// `:281-282`); the same rule not removed does.
#[test]
fn a_removed_rule_leaves_matched_vars_untouched() {
    let after_phase_1 = |remove: &str| {
        let program = program(&format!(
            "SecRuleEngine On\nSecRule REQUEST_URI \"@contains x\" \"id:1,phase:1,pass,nolog{remove}\"\nSecRule REQUEST_URI \"@contains zzz\" \"id:2,phase:1,pass,nolog\"\n"
        ));
        let mut transaction = transaction(&program);
        transaction.request_line(b"GET", b"/x", b"HTTP/1.1");
        transaction.request_header(b"Host", b"example.test");
        let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
        transaction
            .collections()
            .first_value(Variable::MatchedVars, Some(b"REQUEST_URI"))
            .map(std::borrow::Cow::into_owned)
    };
    assert_eq!(after_phase_1(",ctl:ruleRemoveById=2"), Some(b"/x".to_vec()));
    assert_eq!(after_phase_1(""), None);
}

/// The bytes of a match, and whether `MATCHED_VARS` borrows them from the request (D120).
#[derive(Debug, PartialEq, Eq)]
enum Kept<'value> {
    Borrowed(&'value [u8]),
    Copied(&'value [u8]),
}

/// `MATCHED_VARS` after phase 1 of a GET of `/?a=%41` with `Host: example.test` and `X: ABC`. Its values borrow the
/// request when no transformation changed them and the collections did not decode them; the rest are copies
/// (D120). Coraza copies every one (`coraza 4e7f9751:internal/corazawaf/transaction.go:555-573`): the bytes are
/// the same.
fn matched_after_phase_1(rules: &str, check: impl FnOnce(&[Kept<'_>], &[u8])) {
    let program = program(&format!("SecRuleEngine On\n{rules}"));
    let host: &[u8] = b"example.test";
    let mut transaction = transaction(&program);
    transaction.request_line(b"GET", b"/?a=%41", b"HTTP/1.1");
    transaction.request_header(b"Host", host);
    transaction.request_header(b"X", b"ABC");
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    let target = crate::compile::ir::Target {
        variable: Variable::MatchedVars,
        count: false,
        selector: None,
        exceptions: Box::new([]),
    };
    let mut selected = Vec::new();
    transaction
        .collections()
        .select(&target, &[], &mut selected);
    let kept: Vec<_> = selected
        .iter()
        .map(|s| match &s.value {
            crate::state::select::Text::Lasting(bytes) => Kept::Borrowed(bytes),
            crate::state::select::Text::Transient(bytes) => Kept::Copied(bytes),
            crate::state::select::Text::Shared(shared) => Kept::Copied(shared.bytes()),
        })
        .collect();
    check(&kept, host);
}

#[test]
fn a_match_borrows_a_value_no_transformation_changed() {
    matched_after_phase_1(
        r#"
SecRule REQUEST_HEADERS:Host "@contains example" "id:1,phase:1,pass,nolog,t:lowercase,chain"
    SecRule REQUEST_HEADERS:X "@contains abc" "t:lowercase,chain"
    SecRule REQUEST_METHOD "@streq GET" "chain"
    SecRule ARGS:a "@streq A" ""
"#,
        |kept, host| {
            assert_eq!(
                kept,
                [
                    Kept::Borrowed(b"example.test"),
                    Kept::Copied(b"abc"),
                    Kept::Borrowed(b"GET"),
                    Kept::Copied(b"A"),
                ]
            );
            assert!(
                matches!(kept.first(), Some(Kept::Borrowed(bytes)) if std::ptr::eq(*bytes, host))
            );
        },
    );
}

/// `multiMatch` tries the value as it is, then each value a step changed (`rule.go:748-765`).
#[test]
fn multi_match_borrows_the_value_as_it_is_and_copies_the_steps() {
    matched_after_phase_1(
        r#"SecRule REQUEST_HEADERS:X "@rx (?i)abc" "id:1,phase:1,pass,nolog,t:lowercase,multiMatch""#,
        |kept, _| assert_eq!(kept, [Kept::Borrowed(b"ABC"), Kept::Copied(b"abc")]),
    );
}

/// `rule.go:898-915`: a step that changes nothing adds nothing, and a step runs on the last value a step changed.
#[test]
fn multi_match_tries_the_value_each_changing_step_makes() {
    let rules = r#"
SecRuleEngine On
SecRule ARGS:a "@rx ^%41B$" "id:1,phase:1,pass,log,t:lowercase,t:urlDecodeUni,t:removeNulls,t:lowercase,multiMatch"
SecRule ARGS:a "@rx ^%41b$" "id:2,phase:1,pass,log,t:lowercase,t:urlDecodeUni,t:removeNulls,t:lowercase,multiMatch"
SecRule ARGS:a "@rx ^Ab$" "id:3,phase:1,pass,log,t:lowercase,t:urlDecodeUni,t:removeNulls,t:lowercase,multiMatch"
SecRule ARGS:a "@rx ^ab$" "id:4,phase:1,pass,log,t:lowercase,t:urlDecodeUni,t:removeNulls,t:lowercase,multiMatch"
SecRule ARGS:a "@rx ^(AB|aB|%41b )$" "id:5,phase:1,pass,log,t:lowercase,t:urlDecodeUni,t:removeNulls,t:lowercase,multiMatch"
"#;
    assert_eq!(ids(&run(rules, "/?a=%2541B")), [1, 2, 3, 4]);
}

/// `rule.go:898-915`: a step that changes nothing is not a value to try. `ab` is lowercase and has no escape, so the
/// chain makes no other value, and the rule runs its actions once, for one match.
#[test]
fn multi_match_does_not_try_the_value_a_step_left_alone() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS:a "@rx ^ab$" "id:1,phase:1,pass,log,t:lowercase,t:urlDecodeUni,t:lowercase,multiMatch,setvar:tx.n=+1"
SecRule TX:n "@eq 1" "id:2,phase:1,pass,log"
"#,
        "/?a=ab",
    );
    assert_eq!(ids(&verdict), [1, 2]);
    assert_eq!(
        matches(&verdict, 0),
        [("ARGS", Some("a".to_owned()), "ab".to_owned())]
    );
}

/// `rule.go:898-915`: a step that changes the value and a later one that restores it each make a value to try, so a
/// value that comes back is tried again, and a rule it matches runs its actions again. `base64Decode` makes `0` the
/// empty value, and `length` of that is `0` again: the original matches twice, the empty value once.
#[test]
fn multi_match_tries_a_value_a_later_step_restores() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule ARGS:a "@rx ^0$" "id:1,phase:1,pass,log,t:base64Decode,t:length,multiMatch,setvar:tx.zero=+1"
SecRule ARGS:a "@rx ^$" "id:2,phase:1,pass,log,t:base64Decode,t:length,multiMatch,setvar:tx.empty=+1"
SecRule TX:zero "@eq 2" "id:3,phase:1,pass,log"
SecRule TX:empty "@eq 1" "id:4,phase:1,pass,log"
"#,
        "/?a=0",
    );
    assert_eq!(ids(&verdict), [1, 2, 3, 4]);
    let value = |text: &str| ("ARGS", Some("a".to_owned()), text.to_owned());
    assert_eq!(matches(&verdict, 0), [value("0"), value("0")]);
    assert_eq!(matches(&verdict, 1), [value("")]);
}

/// `ctl:ruleRemoveByTag` reaches a chain through the tags of its starter, the only link that has any
/// (`ctl.go:310-316`): the chain is not run, however its links would match.
#[test]
fn ctl_rule_remove_by_tag_removes_a_chain() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,ctl:ruleRemoveByTag=chained"
SecRule REQUEST_URI "@contains /" "id:2,phase:2,chain,pass,msg:'chain',tag:'chained'"
    SecRule ARGS:a "@contains evil" ""
SecRule REQUEST_URI "@contains /" "id:3,phase:2,chain,pass,msg:'other chain',tag:'other'"
    SecRule ARGS:a "@contains evil" ""
"#;
    assert_eq!(ids(&run(rules, "/?a=evil")), [3]);
}

/// `ctl:ruleRemoveTargetByTag` stores the exception under the id of the starter (`ctl.go:176-182`), which the links
/// of the chain read (`rule.go:266-286`).
#[test]
fn ctl_rule_remove_target_by_tag_applies_to_the_links_of_a_chain() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetByTag=chained;ARGS:a"
SecRule REQUEST_URI "@contains /" "id:2,phase:2,chain,pass,msg:'chain',tag:'chained'"
    SecRule ARGS:a "@contains evil" ""
"#;
    assert_eq!(ids(&run(rules, "/?a=evil")), Vec::<u32>::new());
}

/// A non-disruptive action runs when its link matches, not when the chain does (`rule.go:332-355`, `matchVariable`
/// before the loop over the links at `:406-431`): a `ctl` in the first link acts although a later one fails.
#[test]
fn a_ctl_in_the_first_link_of_a_chain_fires_though_the_chain_fails() {
    let verdict = run(
        r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /" "id:1,phase:1,chain,pass,nolog,ctl:ruleRemoveById=2"
    SecRule ARGS:a "@contains never" ""
SecRule REQUEST_URI "@contains /" "id:2,phase:2,pass,msg:'removed by a chain that failed'"
SecRule REQUEST_URI "@contains /" "id:3,phase:2,pass,msg:'kept'"
"#,
        "/?a=evil",
    );
    assert_eq!(ids(&verdict), [3]);
}

/// The same for a link in the middle, and for the link that does not match: its `ctl` does not run.
#[test]
fn a_ctl_in_a_middle_link_fires_when_that_link_matches() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_URI "@contains /" "id:1,phase:1,chain,pass,nolog"
    SecRule ARGS:a "@contains evil" "chain,ctl:ruleRemoveById=2"
    SecRule ARGS:b "@contains never" ""
SecRule REQUEST_URI "@contains /" "id:2,phase:2,pass,msg:'removed'"
"#;
    assert_eq!(ids(&run(rules, "/?a=evil")), Vec::<u32>::new());
    assert_eq!(ids(&run(rules, "/?a=fine")), [2]);
}

/// D85: where the deadline falls inside one operation, which the tests through the public API cannot place: they
/// have no clock to set. These build the `Deadline` by hand, already passed and with its step counter wound, so that
/// the clock is read at the step the test names, and drive one operation, which has no check of its own before it.
///
/// A deadline that falls between two operations of one phase is not tested: the check before an operation reads the
/// clock itself, so it cannot be placed without a clock the test controls.
mod deadline {
    use super::*;
    use crate::deadline::STEPS;

    const HEADERS: usize = 4_000;

    /// A deadline already passed that reads the clock at the `steps`-th step it counts.
    const fn passed_at_step(steps: usize, now: Instant) -> Deadline {
        Deadline::Pending {
            at: now,
            steps: STEPS - steps,
        }
    }

    /// What one operation left behind.
    pub(super) struct Ran {
        pub(super) result: Result<Option<std::num::NonZeroUsize>, Stop>,
        pub(super) interruption: Option<Interruption>,
        pub(super) matched: usize,
        /// `TX:n`.
        pub(super) counter: Option<String>,
        /// The (chain, value) pairs the transform cache holds.
        pub(super) cached: usize,
    }

    /// Runs the one operation of `rule` over `headers` headers, each `x`, with `deadline`.
    pub(super) fn run_op(rule: &str, headers: usize, deadline: Deadline) -> Ran {
        let program = program(&format!("SecRuleEngine On\n{rule}\n"));
        let compiled = program.compiled();
        let connection = Connection {
            client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        };
        let names: Vec<Vec<u8>> = (0..headers).map(|i| format!("h{i}").into_bytes()).collect();
        let mut state = State::new(
            &compiled.initial_tx,
            &connection,
            UniqueId::Absent,
            compiled.settings.argument_limit,
            compiled.settings.body,
        );
        for name in &names {
            state.collections.add_header(name, b"x");
        }
        let mut flow = Flow::new(RuleEngine::On, deadline);
        let op = &compiled.phases[PhaseSlot::RequestHeaders.index()][0];
        let result = eval_op(
            compiled,
            PhaseSlot::RequestHeaders,
            op,
            &mut state,
            &mut flow,
        );
        let counter = state
            .collections
            .first_value(Variable::Tx, Some(b"n"))
            .map(|value| text(&value));
        Ran {
            result,
            interruption: flow.interruption(),
            cached: state.cache.len(),
            matched: state.take_matched_rules().len(),
            counter,
        }
    }

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    const LOG: &str = r#"SecRule REQUEST_HEADERS "@rx ^x" "id:1,phase:1,pass,log""#;

    #[test]
    fn an_operation_over_many_values_stops_at_a_passed_deadline() {
        let ran = run_op(LOG, HEADERS, Deadline::new(Some(Instant::now())));
        assert!(matches!(ran.result, Err(Stop::DeadlineExceeded)));
        assert_eq!(ran.matched, 0);
    }

    #[test]
    fn the_same_operation_without_a_deadline_runs_to_its_end() {
        let ran = run_op(LOG, HEADERS, Deadline::new(None));
        assert!(matches!(ran.result, Ok(None)));
        assert_eq!(ran.matched, 1);
    }

    /// The clock is read at the step of the first hit, and finds the deadline passed: the match was found before
    /// the deadline, so a deny rule still interrupts. One header is two steps (transform, match), the hit the third.
    #[test]
    fn a_match_found_before_the_deadline_is_replayed_and_its_deny_stands() {
        let rule = r#"SecRule REQUEST_HEADERS "@rx ^x" "id:1,phase:1,deny,status:403,log""#;
        let ran = run_op(rule, 1, passed_at_step(3, Instant::now()));
        assert!(matches!(ran.result, Ok(None)));
        assert_eq!(ran.interruption.map(|i| i.rule_id), Some(1));
        assert_eq!(ran.matched, 1);
    }

    /// Two headers are four steps; the clock is read at the fifth, the first hit's: that hit has run its actions, the
    /// second has not, and the operation ends as matched, so its deny stands.
    #[test]
    fn the_hits_after_a_passed_deadline_are_not_replayed_but_the_deny_stands() {
        let rule =
            r#"SecRule REQUEST_HEADERS "@rx ^x" "id:1,phase:1,deny,status:403,log,setvar:tx.n=+1""#;
        let ran = run_op(rule, 2, passed_at_step(5, Instant::now()));
        assert!(matches!(ran.result, Ok(None)));
        assert_eq!(ran.interruption.map(|i| i.rule_id), Some(1));
        assert_eq!(ran.counter.as_deref(), Some("1"));
        assert_eq!(ran.matched, 1);
    }

    /// One header is three steps on the first target, its hit included; the clock is read at the fourth, the first
    /// step of the second target's `collect`: the link matched on the first target, so it ends as matched.
    #[test]
    fn a_deadline_found_in_the_next_target_keeps_the_match_of_the_first() {
        let rule = r#"SecRule REQUEST_HEADERS|REQUEST_HEADERS_NAMES "@rx ^x" "id:1,phase:1,deny,status:403,log""#;
        let ran = run_op(rule, 1, passed_at_step(4, Instant::now()));
        assert!(matches!(ran.result, Ok(None)));
        assert_eq!(ran.interruption.map(|i| i.rule_id), Some(1));
        assert_eq!(ran.matched, 1);
    }

    /// Nothing matched before the deadline, so the operation stops: a passed deadline does not make a link match.
    #[test]
    fn an_operation_that_did_not_match_stops_at_the_deadline() {
        let rule = r#"SecRule REQUEST_HEADERS "@rx ^y" "id:1,phase:1,deny,status:403,log""#;
        let ran = run_op(rule, 1, passed_at_step(2, Instant::now()));
        assert!(matches!(ran.result, Err(Stop::DeadlineExceeded)));
        assert!(ran.interruption.is_none());
        assert_eq!(ran.matched, 0);
    }
}

/// Which links go through the transform cache (D51, `rule.go:471-475`): a link whose chain may change the value (D268),
/// and not `multiMatch`.
/// The cache is invisible in a verdict, so these read how many pairs it holds after one operation over one header.
mod cache {
    use super::deadline::run_op;
    use super::*;

    fn cached(rule: &str) -> usize {
        run_op(rule, 1, Deadline::new(None)).cached
    }

    #[test]
    fn a_link_with_a_chain_transforms_through_the_cache() {
        let rule = r#"SecRule REQUEST_HEADERS "@rx ^1" "id:1,phase:1,pass,t:length""#;
        assert_eq!(cached(rule), 1);
    }

    #[test]
    fn a_chain_that_cannot_change_the_value_is_not_run() {
        let rule = r#"SecRule REQUEST_HEADERS "@rx ^x" "id:1,phase:1,pass,t:lowercase""#;
        assert_eq!(cached(rule), 0);
    }

    #[test]
    fn a_link_without_a_chain_does_not_use_the_cache() {
        let rule = r#"SecRule REQUEST_HEADERS "@rx ^x" "id:1,phase:1,pass,t:none""#;
        assert_eq!(cached(rule), 0);
    }

    #[test]
    fn a_multi_match_link_does_not_use_the_cache() {
        let rule = r#"SecRule REQUEST_HEADERS "@rx ^x" "id:1,phase:1,pass,t:length,multiMatch""#;
        assert_eq!(cached(rule), 0);
    }
}

// --- `coraza v3.9.0:testing/engine` profiles of the request target and headers ---

/// `coraza v3.9.0:testing/engine/uri_fragment.go`: a raw `#` is flagged; in the query it stays there, before the
/// query it leaves the path.
#[test]
fn a_raw_fragment_follows_the_uri_fragment_profile() {
    let rules = r#"
SecRule ARGS_GET:q "@streq ATTACK" "id:9301, phase:1, log, t:none"
SecRule URI_PARSE_ERROR "@eq 1" "id:9302, phase:1, log, t:none"
SecRule QUERY_STRING "@streq lang=en#&q=ATTACK" "id:9303, phase:1, log, t:none"
SecRule REQUEST_FILENAME "@streq /search" "id:9304, phase:1, log, t:none"
"#;
    // The profile leaves 9304 out of the first and third stages without listing it as not triggered.
    assert_eq!(
        ids(&run(rules, "/search?lang=en#&q=ATTACK")),
        [9301, 9302, 9303, 9304]
    );
    assert_eq!(ids(&run(rules, "/search#x?q=ATTACK")), [9301, 9302, 9304]);
    assert_eq!(ids(&run(rules, "/search?lang=en&q=ATTACK")), [9301, 9304]);
}

/// `coraza v3.9.0:testing/engine/uri_opaque.go`: an opaque target is flagged and its decoded rest is the filename; a
/// `CONNECT` authority is neither.
#[test]
fn an_opaque_target_follows_the_uri_opaque_profile() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_FILENAME "@endsWith .git/config" "id:200102,phase:1,pass"
SecRule URI_PARSE_ERROR "@eq 1" "id:200101,phase:1,deny,status:400"
"#;
    let verdict = run_request(rules, "GET", "x:http://shop.example/.git/c%6fnfig?a=b", &[]);
    assert_eq!(ids(&verdict), [200_102, 200_101]);
    assert_eq!(
        verdict
            .interruption
            .map(|interruption| (interruption.rule_id, interruption.status)),
        Some((200_101, 400))
    );
    let verdict = run_request(rules, "CONNECT", "shop.example:443", &[]);
    assert_eq!(ids(&verdict), [0_u32; 0]);
    assert_eq!(verdict.interruption, None);
}

/// `coraza v3.9.0:testing/engine/request_uri.go`: `REQUEST_URI` and `REQUEST_FILENAME` are percent-decoded once,
/// `+` kept; `REQUEST_URI_RAW` and `QUERY_STRING` stay as sent.
#[test]
fn request_uri_follows_the_request_uri_profile() {
    let rules = r#"
SecRule REQUEST_URI "@streq /d x/fA+b.php?q=A+b&r=%26&s=%zz" "id:7101,phase:1,log,pass,t:none"
SecRule REQUEST_URI "@streq /d x/fA+b.php?q=A+b&r=%26&s=%zz" "id:7102,phase:2,log,pass,t:none"
SecRule REQUEST_FILENAME "@streq /d x/fA+b.php" "id:7103,phase:1,log,pass,t:none"
SecRule REQUEST_BASENAME "@streq fA+b.php" "id:7104,phase:1,log,pass,t:none"
SecRule REQUEST_URI_RAW "@streq /d%20x/f%41+b.php?q=%41+b&r=%2526&s=%zz" "id:7105,phase:1,log,pass,t:none"
SecRule QUERY_STRING "@streq q=%41+b&r=%2526&s=%zz" "id:7106,phase:1,log,pass,t:none"
SecRule REQUEST_URI "@streq /a%zz/bA.php?q=A" "id:7131,phase:1,log,pass,t:none"
SecRule REQUEST_FILENAME "@streq /a%zz/bA.php" "id:7132,phase:1,log,pass,t:none"
"#;
    let mut first = ids(&run(rules, "/d%20x/f%41+b.php?q=%41+b&r=%2526&s=%zz"));
    first.sort_unstable();
    assert_eq!(first, [7101, 7102, 7103, 7104, 7105, 7106]);
    assert_eq!(ids(&run(rules, "/a%zz/b%41.php?q=%41")), [7131, 7132]);
}

/// `coraza v3.9.0:testing/engine/headers_padding.go`, the request side: edge spaces and tabs are not part of a
/// header value. The response rules (9167013, 9167014) need phase 3, which the engine does not run.
#[test]
fn header_values_follow_the_headers_padding_profile() {
    let rules = r#"
SecRule REQUEST_HEADERS:User-Agent "@rx ^\(\s*\)\s+\{" "id:9167010,phase:1,t:none,log"
SecRule REQUEST_HEADERS:X-Role "@streq admin" "id:9167011,phase:1,t:none,log"
SecRule REQUEST_HEADERS:X-Original-URL "@beginsWith /admin" "id:9167012,phase:1,t:none,log"
"#;
    let headers = [
        ("User-Agent", " () { :; }; echo"),
        ("X-Role", "admin\t"),
        ("X-Original-URL", "\t/admin/users"),
    ];
    let verdict = run_request(rules, "GET", "/", &headers);
    assert_eq!(ids(&verdict), [9_167_010, 9_167_011, 9_167_012]);
}

/// `coraza v3.9.0:testing/engine/capture_unset.go`: `TX:0` to `TX:10` do not exist before a capture (`6adf2817`).
#[test]
fn no_capture_exists_before_a_match() {
    let rules = r#"
SecRuleEngine On
SecRule &TX "@gt 0" "id:9202,phase:1,log"
SecRule &TX:1 "@eq 0" "id:9200,phase:1,log,setvar:'tx.no_capture=[%{tx.1}]'"
SecRule TX:1 "!@rx ." "id:9201,phase:1,log"
SecRule TX:no_capture "@streq []" "id:9203,phase:1,log"
SecRule &TX:10 "@eq 0" "id:9204,phase:1,log"
"#;
    let verdict = run_request(rules, "GET", "/index.php", &[]);
    assert_eq!(ids(&verdict), [9200, 9203, 9204]);
}

/// `coraza v3.9.0:testing/engine/match_empty_key.go`: a value under an empty key is still named `NAME:`; a count is
/// named `NAME` (`0e2e7af0`).
#[test]
fn an_empty_key_keeps_its_colon_in_matched_var_name() {
    let rules = r#"
SecRuleEngine On
SecRule ARGS_GET "@streq 12345" "chain, id:7101, log, phase:1"
  SecRule MATCHED_VAR_NAME "@streq ARGS_GET:" ""
SecRule &ARGS_GET "@eq 1" "chain, id:7102, log, phase:1"
  SecRule MATCHED_VAR_NAME "@streq ARGS_GET" ""
"#;
    let verdict = run_request(rules, "GET", "/?=12345", &[]);
    assert_eq!(ids(&verdict), [7101, 7102]);
}

/// The count of a key is named `NAME:key`, also when a `ctl` removed its target.
#[test]
fn the_count_of_a_key_is_named_with_its_key() {
    let rules = r#"
SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,ctl:ruleRemoveTargetById=3;ARGS_GET"
SecRule &ARGS_GET:a "@eq 2" "chain, id:2, log, phase:1"
  SecRule MATCHED_VAR_NAME "@streq ARGS_GET:a" ""
SecRule &ARGS_GET:a "@eq 0" "chain, id:3, log, phase:1"
  SecRule MATCHED_VAR_NAME "@streq ARGS_GET:a" ""
SecRule &ARGS_GET:'' "@eq 0" "chain, id:4, log, phase:1"
  SecRule MATCHED_VAR_NAME "@streq ARGS_GET" ""
"#;
    let verdict = run_request(rules, "GET", "/?a=1&a=2", &[]);
    assert_eq!(ids(&verdict), [2, 3, 4]);
}

/// `coraza v3.9.0:testing/engine/count_exceptions.go`: a key or regex exception does not lower the count of a whole
/// collection; an exception of the whole target does, and so does one of the counted key itself (`6d10bfef`).
#[test]
fn a_key_exception_does_not_lower_a_collection_count() {
    let rules = r#"
SecRuleEngine On
SecAction "id:9380,phase:1,pass,log,ctl:ruleRemoveTargetById=9381;ARGS:id,ctl:ruleRemoveTargetById=9382;ARGS:/^i/,ctl:ruleRemoveTargetById=9384;ARGS,ctl:ruleRemoveTargetById=9385;ARGS:id"
SecRule &ARGS "@eq 4" "id:9381,phase:2,pass,log"
SecRule &ARGS "@eq 4" "id:9382,phase:2,pass,log"
SecRule &ARGS|!ARGS:id "@eq 4" "id:9383,phase:2,pass,log"
SecRule &ARGS "@eq 4" "id:9384,phase:2,pass,log"
SecRule &ARGS:id "@eq 0" "id:9385,phase:2,pass,log"
"#;
    let verdict = run_request(rules, "GET", "/api/count?id=1&id=2&id=3&other=4", &[]);
    assert_eq!(ids(&verdict), [9380, 9381, 9382, 9383, 9385]);
}

/// `coraza v3.9.0:testing/engine/macroexpansion.go:33-73,103-111`: a `*_NAMES` macro expands to the name, and a
/// keyless one to the first member (`ec3ec20c`).
#[test]
fn a_names_macro_is_the_name_and_a_keyless_one_the_first_member() {
    let rules = r#"
SecRuleEngine On
SecRule ARGS_GET_NAMES "@streq %{ARGS_GET_NAMES.action}" "id:303,phase:1,log,pass"
SecRule ARGS_GET "@streq %{ARGS_NAMES.action}" "id:304,phase:1,log,pass"
SecRule ARGS:only "@streq %{ARGS}" "id:401,phase:1,log,pass"
"#;
    assert_eq!(ids(&run_request(rules, "GET", "/?action=view", &[])), [303]);
    assert_eq!(ids(&run_request(rules, "GET", "/?only=value", &[])), [401]);
}

/// `coraza v3.9.0:testing/engine/operator_trailing_blank.go`: an operator that compares its operand as text keeps the
/// operand's trailing blank (`5e7aec69`).
#[test]
fn a_text_operand_keeps_its_trailing_blank() {
    let rules = "SecRuleEngine On\n\
SecRule ARGS:v \"@streq foo \" \"id:846,phase:2,pass,log\"\n\
SecRule ARGS:w \"@within .asa .bak .sql \" \"id:847,phase:2,pass,log\"\n\
SecRule ARGS:h \"!@beginsWith Bearer \" \"id:848,phase:2,pass,log\"\n";
    let rows: [(&str, &[u32]); 5] = [
        ("/?v=foo%20", &[846]),
        ("/?v=foo", &[]),
        ("/?w=.sql%20", &[847]),
        ("/?h=Bearerx", &[848]),
        ("/?h=Bearer%20x", &[]),
    ];
    for (uri, want) in rows {
        assert_eq!(ids(&run_request(rules, "GET", uri, &[])), want, "{uri}");
    }
}

/// `coraza v3.9.0:testing/engine/operator_leading_blank.go`: blanks after an optional `!` and before `@name` are not
/// a pattern; a blank before `!` leaves a pattern for `@rx` (`6adf2817`).
#[test]
fn blanks_before_the_operator_name_are_dropped() {
    let rules = "SecRuleEngine On\n\
SecRule ARGS:a \" @streq foo\" \"id:849,phase:2,pass,log\"\n\
SecRule ARGS:b \"! @beginsWith /admin\" \"id:850,phase:2,pass,log\"\n\
SecRule ARGS:c \"\t@beginsWith /admin\" \"id:851,phase:2,pass,log\"\n\
SecRule ARGS:d \" !@within GET POST\" \"id:852,phase:2,pass,log\"\n";
    let rows: [(&str, &[u32]); 6] = [
        ("/?a=foo", &[849]),
        ("/?a=%40streq%20foo", &[]),
        ("/?b=/other", &[850]),
        ("/?b=/admin", &[]),
        ("/?c=/admin/x", &[851]),
        ("/?d=PUT", &[]),
    ];
    for (uri, want) in rows {
        assert_eq!(ids(&run_request(rules, "GET", uri, &[])), want, "{uri}");
    }
}

/// A valid UTF-8 key folds by Unicode, in the request, in `TX` and in a selector (`coraza
/// v3.9.0:internal/strings/strings.go:145-159`; `d7a2a1da`): `É` and `é` are one key, and an `İ` selector is `i`.
#[test]
fn a_key_folds_beyond_ascii() {
    let rules = r#"
SecAction "id:7,phase:1,pass,nolog,setvar:tx.Ü=7"
SecRule TX:ü "@streq 7" "id:8,phase:1,pass,log"
SecRule ARGS:é "@streq 1" "id:1,phase:1,pass,log"
SecRule ARGS|!ARGS:É "@streq 2" "id:2,phase:1,pass,log"
SecRule ARGS:İd "@streq 3" "id:3,phase:1,pass,log"
SecAction "id:4,phase:1,pass,nolog,setvar:tx.Ñ=5"
SecRule TX:ñ "@streq 5" "id:5,phase:1,pass,log"
"#;
    assert_eq!(ids(&run(rules, "/?%C3%89=1")), [8, 1, 5]);
    assert_eq!(ids(&run(rules, "/?%C3%A9=2")), [8, 5]);
    assert_eq!(ids(&run(rules, "/?id=3")), [8, 3, 5]);
}

/// `coraza v3.9.0:testing/engine/variable_key_slash.go` and `variable_key_quoted.go`: a slash inside a key is
/// literal, and the quotes of `ARGS:'key'` are not part of the key (`5e7aec69`).
#[test]
fn a_key_may_hold_a_slash_or_be_quoted() {
    let rules = r#"
SecRuleEngine On
SecRule ARGS:redirect/url "@contains attackA" "id:825,phase:2,log,deny,status:403"
SecRule ARGS|!ARGS:q/x "@contains attackB" "id:826,phase:2,log,deny,status:403"
SecRule ARGS_NAMES|ARGS:a/b|REQUEST_COOKIES "@contains attackC" "id:827,phase:2,log,deny,status:403"
SecRule ARGS:'Password' "@contains attack" "id:835,phase:2,deny,status:403,log"
SecRule ARGS:'Token'|ARGS:'unused' "@contains attack" "id:836,phase:2,deny,status:403,log"
"#;
    let rows: [(&str, &[u32]); 7] = [
        ("/?redirect/url=attackA", &[825]),
        ("/?xredirecturx=attackA", &[]),
        ("/?query=attackB", &[826]),
        ("/?q/x=attackB", &[]),
        ("/?Password=attack", &[835]),
        ("/?Token=attack", &[836]),
        ("/?other=attack", &[]),
    ];
    for (uri, want) in rows {
        assert_eq!(ids(&run_request(rules, "GET", uri, &[])), want, "{uri}");
    }
    let cookie = run_request(rules, "GET", "/?x=1", &[("Cookie", "sid=attackC")]);
    assert_eq!(ids(&cookie), [827]);
}

/// `coraza v3.9.0:testing/engine/action_escaped_quotes.go`: in an action's value, `\"` is `"`, and `\'` is `'` when
/// the value is single-quoted (`2d68021a`).
#[test]
fn an_action_value_resolves_its_escaped_quotes() {
    let rules = r#"
SecRuleEngine On
SecAction "id:853,phase:1,pass,nolog,setvar:'TX.sq=o\'brien'"
SecRule TX:sq "@streq o'brien" "id:854,phase:2,pass,log"
SecAction "id:855,phase:1,pass,nolog,setvar:'TX.dq=\"a\":\"b\"'"
SecRule TX:dq "@streq \"a\":\"b\"" "id:856,phase:2,pass,log"
SecRule ARGS:s1 "@streq 1" "id:857,phase:2,pass,nolog,skipAfter:'END_O\'BRIEN'"
SecRule ARGS:s1 "@streq 0" "id:858,phase:2,pass,log"
SecMarker "END_O'BRIEN"
SecRule ARGS:s1 "@rx ." "id:859,phase:2,pass,log"
SecRule ARGS:s2 "@streq 1" "id:860,phase:2,pass,nolog,skipAfter:'END_\"X\"_FEED'"
SecRule ARGS:s2 "@streq 0" "id:861,phase:2,pass,log"
SecMarker "END_\"X\"_FEED"
SecRule ARGS:s2 "@rx ." "id:862,phase:2,pass,log"
"#;
    let rows: [(&str, &[u32]); 3] = [
        ("/?s1=0&s2=0", &[854, 856, 858, 859, 861, 862]),
        ("/?s1=1&s2=0", &[854, 856, 859, 861, 862]),
        ("/?s1=0&s2=1", &[854, 856, 858, 859, 862]),
    ];
    for (uri, want) in rows {
        assert_eq!(ids(&run_request(rules, "GET", uri, &[])), want, "{uri}");
    }
}

/// `8fae0d03`: an `@rx` writes its ninth group to `TX:9`.
#[test]
fn rx_captures_group_9() {
    let rules = r#"
SecRuleEngine On
SecRule ARGS:a "@rx (a)(b)(c)(d)(e)(f)(g)(h)(i)(j)" "id:1,phase:1,pass,log,capture,chain"
    SecRule TX:9 "@streq i" "chain"
        SecRule &TX:10 "@eq 0" ""
"#;
    let verdict = run_request(rules, "GET", "/?a=abcdefghij", &[]);
    assert_eq!(ids(&verdict), [1]);
}

/// `coraza v3.9.0:testing/engine/pm_capture_first.go`: `@pm` captures its first match as `TX:0` only, so the groups
/// an earlier `@rx` stored in `TX:1` to `TX:9` stay.
#[test]
fn pm_captures_only_tx_0() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_FILENAME "@rx ^/(guest|staff)/" "id:900,phase:1,log,pass,capture,chain"
  SecRule ARGS:filter "@pm union select" "capture,chain"
    SecRule TX:1 "@streq guest" ""
SecRule ARGS:filter "@pm union select" "id:902,phase:1,log,pass,capture,chain"
  SecRule TX:0 "@streq union" ""
SecRule ARGS:filter "@pm union select" "id:903,phase:1,log,pass,capture,chain"
  SecRule TX:1 "@streq select" ""
"#;
    let guest = run_request(rules, "GET", "/guest/r?filter=0+union+select+1", &[]);
    assert_eq!(ids(&guest), [900, 902]);
    let staff = run_request(rules, "GET", "/staff/r?filter=0+union+select+1", &[]);
    assert_eq!(ids(&staff), [902]);
}

/// `coraza v3.9.0:internal/corazawaf/transaction_repeated_headers_test.go`: phase 1 sees a payload split across two
/// lines of one header whole, as a backend that joins them does (`transaction.go:1154-1157`).
#[test]
fn phase_1_sees_repeated_header_lines_joined() {
    let rules = r#"
SecRuleEngine On
SecRule REQUEST_HEADERS:X-A "@streq a /*, */ b" "id:1,phase:1,pass,log"
"#;
    let headers = [("X-A", "a /*"), ("x-a", "*/ b")];
    assert_eq!(ids(&run_request(rules, "GET", "/", &headers)), [1]);
}

/// Runs the rules of `body_rules` on a multipart body of one part named `Aa` with the lines `X-A`, `X-B` and `X-C`, and
/// gives `check` what `variable` selects from what is left, and the variables it selects from.
fn after_a_part(
    body_rules: &str,
    variable: Variable,
    check: impl FnOnce(&[Selected<'_, '_>], &crate::state::Collections<'_>),
) {
    let program = program(&format!(
        r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@beginsWith multipart/" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=MULTIPART"
{body_rules}
"#
    ));
    let mut transaction = transaction(&program);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Host", b"example.test");
    transaction.request_header(b"Content-Type", b"multipart/form-data; boundary=B");
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    transaction
        .request_body_chunk(
            b"--B\r\nContent-Disposition: form-data; name=\"Aa\"\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3\r\n\r\nv\r\n--B--\r\n",
        )
        .expect("under the limit");
    let _ = transaction.process_request_body().expect("phase 2"); // in the Verdict
    let target = target_of(variable);
    let mut selected = Vec::new();
    transaction
        .collections()
        .select(&target, &[], &mut selected);
    check(&selected, transaction.collections());
}

fn target_of(variable: Variable) -> crate::compile::ir::Target {
    crate::compile::ir::Target {
        variable,
        count: false,
        selector: None,
        exceptions: Box::new([]),
    }
}

/// The name a selected key points at, or a failure that says what the key is.
fn shared_key<'selected>(
    selected: &'selected Selected<'_, '_>,
) -> &'selected std::rc::Rc<crate::state::entries::SharedName> {
    match &selected.key {
        crate::state::select::Text::Shared(name) => name,
        other => panic!("the key is not shared: {other:?}"),
    }
}

/// The header lines of a multipart part share the part's form name, which can be as long as the part's headers, and a
/// match of a line points at it: a copy per matched line takes memory in proportion to the lines times the name
/// (D143). The name is held by the entry of each line, by the match of each, and by the part's entry in `ARGS_POST`
/// (D233).
#[test]
fn a_match_of_a_part_header_line_points_at_the_shared_form_name() {
    after_a_part(
        r#"SecRule MULTIPART_PART_HEADERS "@rx ^X" "id:2,phase:2,pass,nolog""#,
        Variable::MultipartPartHeaders,
        |selected, _| {
            // `Content-Disposition` and the three lines, of which the rule matches the three that start with `X`.
            assert_eq!(selected.len(), 4);
            assert_eq!(
                std::rc::Rc::strong_count(shared_key(&selected[0])),
                4 + 3 + 1
            );
        },
    );
}

/// `MATCHED_VARS` shows the name `NAME:key` of each match, and Coraza builds it once for the matches of one key
/// (`coraza v3.9.0:internal/corazawaf/transaction.go:645-652`): a copy of a form name per match, as long as the part's
/// headers, takes memory in proportion to the lines times the name (D143). A link on `MATCHED_VARS` that matches
/// each of them keeps the name as a pointer to the one copy, and so does the match that it makes.
#[test]
fn a_link_on_matched_vars_keeps_the_shared_name_it_selects() {
    after_a_part(
        r#"SecRule MULTIPART_PART_HEADERS "@rx ^X" "id:2,phase:2,pass,nolog,chain"
    SecRule MATCHED_VARS "@rx ^X-" "t:none""#,
        Variable::MatchedVars,
        |selected, collections| {
            // The three matches of the first link, then the three of the second.
            let [first, second, third, rest @ ..] = selected else {
                panic!("{} matches", selected.len());
            };
            assert_eq!(rest.len(), 3);
            let name = shared_key(first);
            assert_eq!(name.bytes(), b"MULTIPART_PART_HEADERS:Aa");
            assert!(std::rc::Rc::ptr_eq(shared_key(second), name));
            assert!(std::rc::Rc::ptr_eq(shared_key(third), name));
            let again = shared_key(&rest[0]);
            assert_eq!(again.bytes(), b"MATCHED_VARS:MULTIPART_PART_HEADERS:Aa");
            assert!(
                rest.iter()
                    .all(|m| std::rc::Rc::ptr_eq(shared_key(m), again))
            );
            // The name of the first link's matches, which the part's key holds, is the key of the second's.
            let target = target_of(Variable::MultipartPartHeaders);
            let mut lines = Vec::new();
            collections.select(&target, &[], &mut lines);
            let name = shared_key(&lines[0]).joined(Variable::MultipartPartHeaders);
            assert_eq!(
                std::rc::Rc::strong_count(name),
                1 + 3,
                "one copy, held by the key and by the three matches"
            );
        },
    );
}

/// The entries of a part sit under one name in several collections (D233), so the matches of several variables point
/// at it, and each variable has its own name for them. An `ARGS` match whose name a rule read first does not leave
/// the matches of the header lines to copy theirs, which is a copy of the form name per line (D143).
#[test]
fn the_matches_of_each_variable_at_a_part_s_name_share_one_name() {
    after_a_part(
        r#"SecRule ARGS "@streq v" "id:2,phase:2,pass,nolog,chain"
    SecRule MATCHED_VARS "@unconditionalMatch" "t:none"
SecRule MULTIPART_PART_HEADERS "@rx ^X" "id:3,phase:2,pass,nolog,chain"
    SecRule MATCHED_VARS "@rx ^X-" "t:none""#,
        Variable::MatchedVars,
        |selected, collections| {
            // The three matches of the last rule's first link, then the three of its second.
            let [first, rest @ ..] = selected else {
                panic!("no match");
            };
            assert_eq!(rest.len(), 5);
            let name = shared_key(first);
            assert_eq!(name.bytes(), b"MULTIPART_PART_HEADERS:Aa");
            let again = shared_key(&rest[2]);
            assert_eq!(again.bytes(), b"MATCHED_VARS:MULTIPART_PART_HEADERS:Aa");
            for (at, matched) in rest.iter().enumerate() {
                let expected = if at < 2 { name } else { again };
                assert!(std::rc::Rc::ptr_eq(shared_key(matched), expected), "{at}");
            }
            // The part's key holds both names, the one the first rule read and the one the second did.
            let target = target_of(Variable::Args);
            let mut args = Vec::new();
            collections.select(&target, &[], &mut args);
            let key = shared_key(&args[0]);
            // In the order the rules asked: the `ARGS` rule matched and read the name of its match, which `joined`
            // below would build on demand, so the list is read before it.
            assert_eq!(
                key.joined_variables(),
                [Variable::Args, Variable::MultipartPartHeaders]
            );
            assert_eq!(key.joined(Variable::Args).bytes(), b"ARGS:Aa");
            assert!(std::rc::Rc::ptr_eq(
                key.joined(Variable::MultipartPartHeaders),
                name
            ));
            assert_eq!(
                std::rc::Rc::strong_count(name),
                1 + 3,
                "one copy, held by the key and by the three matches"
            );
        },
    );
}

/// A logged rule keeps the key of each match in the verdict, and the matches at the form name of a part keep one copy
/// of it, those of every rule that logs them and of every variable that shows it: a copy per matched line takes memory
/// in proportion to the lines times the name (D236). Two parts have two copies, and the keys are the names they hold.
#[test]
fn the_matches_of_logged_rules_at_a_part_s_name_share_one_copy_of_it() {
    let program = program(
        r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@beginsWith multipart/" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=MULTIPART"
SecRule MULTIPART_PART_HEADERS "@rx ^X" "id:2,phase:2,pass,log"
SecRule MULTIPART_PART_HEADERS "@rx ^X-[AB]" "id:3,phase:2,pass,log"
SecRule ARGS "@streq v" "id:4,phase:2,pass,log"
"#,
    );
    let mut transaction = transaction(&program);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Host", b"example.test");
    transaction.request_header(b"Content-Type", b"multipart/form-data; boundary=B");
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    transaction
        .request_body_chunk(
            b"--B\r\nContent-Disposition: form-data; name=\"Aa\"\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3\r\n\r\nv\r\n\
              --B\r\nContent-Disposition: form-data; name=\"Bb\"\r\nX-A: 1\r\n\r\nv\r\n--B--\r\n",
        )
        .expect("under the limit");
    let _ = transaction.process_request_body().expect("phase 2"); // in the Verdict
    let verdict = transaction.process_logging().expect("phase 5");
    assert_eq!(ids(&verdict), [2, 3, 4]);
    // For each key, the addresses of the buffers that hold it.
    let mut copies =
        std::collections::BTreeMap::<&[u8], std::collections::BTreeSet<*const u8>>::new();
    let mut keyed = 0;
    for found in verdict.matched_rules.iter().flat_map(|rule| &rule.matches) {
        let key = found.key.as_deref().expect("every match has a key");
        copies.entry(key).or_default().insert(key.as_ptr());
        keyed += 1;
    }
    // Rule 2 matched four lines, rule 3 three, rule 4 the two values.
    assert_eq!(keyed, 4 + 3 + 2);
    let names: Vec<&[u8]> = copies.keys().copied().collect();
    assert_eq!(names, [b"Aa".as_slice(), b"Bb"]);
    for (name, addresses) in &copies {
        assert_eq!(
            addresses.len(),
            1,
            "{} is held by {} buffers",
            String::from_utf8_lossy(name),
            addresses.len()
        );
    }
}

/// What logged rules keep of their matches is held once however many rules matched it: the keys, the values, which for
/// `ARGS_NAMES` are the keys again, and the values a transformation changed. The elements of a JSON array each have a
/// name as long as the path to it, so a copy per rule takes memory in proportion to the rules times those names (D238).
#[test]
fn the_keys_and_values_logged_rules_matched_are_held_once() {
    let program = program(
        r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@beginsWith application/json" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=JSON"
SecRule ARGS_NAMES "@contains Long" "id:2,phase:2,pass,log"
SecRule ARGS_NAMES|ARGS "@rx ^(json|v|$)" "id:3,phase:2,pass,log"
SecRule ARGS_NAMES "@contains long" "id:4,phase:2,pass,log,t:lowercase"
SecRule ARGS_NAMES "@beginsWith json.long" "id:5,phase:2,pass,log,t:lowercase"
"#,
    );
    let mut transaction = transaction(&program);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Host", b"example.test");
    transaction.request_header(b"Content-Type", b"application/json");
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    transaction
        .request_body_chunk(br#"{"Long":["v","v","",""]}"#)
        .expect("under the limit");
    let _ = transaction.process_request_body().expect("phase 2"); // in the Verdict
    let verdict = transaction.process_logging().expect("phase 5");
    assert_eq!(ids(&verdict), [2, 3, 4, 5]);
    // For each key or value, the addresses of the buffers that hold it.
    let mut copies =
        std::collections::BTreeMap::<&[u8], std::collections::BTreeSet<*const u8>>::new();
    for found in verdict.matched_rules.iter().flat_map(|rule| &rule.matches) {
        let key = found.key.as_deref().expect("every match has a key");
        for held in [key, &found.value] {
            copies.entry(held).or_default().insert(held.as_ptr());
        }
    }
    let held: Vec<(String, usize)> = copies
        .iter()
        .map(|(bytes, buffers)| (String::from_utf8_lossy(bytes).into_owned(), buffers.len()))
        .collect();
    let once = |bytes: &str| (bytes.to_owned(), 1);
    assert_eq!(
        held,
        [
            "",
            "json.Long",
            "json.Long.0",
            "json.Long.1",
            "json.Long.2",
            "json.Long.3",
            "json.long",
            "json.long.0",
            "json.long.1",
            "json.long.2",
            "json.long.3",
            "v"
        ]
        .map(once)
    );
}

/// A value equal to its own key takes the key's buffer, also when the key is the form name of a part, whose buffer the
/// other keys and values do not use (D236, D238).
#[test]
fn a_value_equal_to_a_part_s_name_is_held_with_it() {
    let program = program(
        r#"
SecRuleEngine On
SecRequestBodyAccess On
SecRule REQUEST_HEADERS:Content-Type "@beginsWith multipart/" "id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=MULTIPART"
SecRule ARGS "@streq Aa" "id:2,phase:2,pass,log"
"#,
    );
    let mut transaction = transaction(&program);
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Host", b"example.test");
    transaction.request_header(b"Content-Type", b"multipart/form-data; boundary=B");
    let _ = transaction.process_request_headers().expect("phase 1"); // in the Verdict
    transaction
        .request_body_chunk(
            b"--B\r\nContent-Disposition: form-data; name=\"Aa\"\r\n\r\nAa\r\n--B--\r\n",
        )
        .expect("under the limit");
    let _ = transaction.process_request_body().expect("phase 2"); // in the Verdict
    let verdict = transaction.process_logging().expect("phase 5");
    assert_eq!(ids(&verdict), [2]);
    let found = &verdict.matched_rules[0].matches[0];
    let key = found.key.as_ref().expect("an argument has a key");
    assert_eq!(**key, *b"Aa");
    assert!(std::sync::Arc::ptr_eq(key, &found.value));
}

/// The verdict can leave the thread that evaluated, as it could when its keys were copies: the shared key is an `Arc`,
/// not the `Rc` of the transaction's collections (D236).
#[test]
fn a_verdict_is_send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<Verdict>();
}

/// A rule that expands `%{MATCHED_VAR_NAME}` for each match reads the name of each: one copy of it, as above.
#[test]
fn a_macro_on_the_matched_var_name_builds_the_shared_name_once() {
    after_a_part(
        r#"SecRule MULTIPART_PART_HEADERS "@rx ^X" "id:2,phase:2,pass,nolog,setvar:'tx.n=%{MATCHED_VAR_NAME}'""#,
        Variable::MatchedVars,
        |selected, _| {
            let [first, rest @ ..] = selected else {
                panic!("no match");
            };
            assert_eq!(rest.len(), 2);
            let named = shared_key(first);
            assert_eq!(named.bytes(), b"MULTIPART_PART_HEADERS:Aa");
            assert!(
                rest.iter()
                    .all(|m| std::rc::Rc::ptr_eq(shared_key(m), named))
            );
            assert_eq!(std::rc::Rc::strong_count(named), 1);
        },
    );
}
