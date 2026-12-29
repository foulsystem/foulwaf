// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! D227: a program warns when its body guard (D224) cannot work. The guard is a rule of phase 2 that reads
//! `INBOUND_DATA_ERROR`, and it works only under `SecRequestBodyAccess On`.

use super::{build, crs, unevaluated};
use crate::program::{BodyGuardFault, Program, Source, Warning};

/// D224's rule, as the reference config has it.
const GUARD: &str = "SecRule INBOUND_DATA_ERROR \"@eq 1\" \"id:10001,phase:2,deny,status:403,log,msg:'The request \
                     body is larger than the agent was sent'\"\n";
/// A rule that reads the request, so that a program without the guard still has one.
const OTHER: &str = "SecRule ARGS:x \"@streq bad\" \"id:1,phase:2,deny,status:403\"\n";
const ACCESS: &str = "SecRequestBodyAccess On\n";

/// The body guard warnings of the program `text` compiles to.
fn faults(text: &str) -> Vec<BodyGuardFault> {
    faults_of(&build(text).unwrap_or_else(|error| panic!("{text}: {error}")))
}

fn faults_of(program: &Program) -> Vec<BodyGuardFault> {
    program
        .warnings()
        .into_iter()
        .filter_map(|warning| match warning {
            Warning::BodyGuard(fault) => Some(fault),
            Warning::NotEvaluated(_) => None,
        })
        .collect()
}

/// The fault of a rule that reads the variable with the body access off, written on `line` of the test's source.
fn never_fires(rule_id: u32, line: u32) -> BodyGuardFault {
    BodyGuardFault::NeverFires {
        rule_id,
        file: "test.conf".to_owned(),
        line,
    }
}

#[test]
fn body_access_without_a_rule_on_inbound_data_error_warns() {
    assert_eq!(
        faults(&format!("{ACCESS}{OTHER}")),
        [BodyGuardFault::Missing]
    );
}

#[test]
fn a_rule_on_inbound_data_error_without_body_access_warns_and_names_the_rule() {
    assert_eq!(faults(&format!("{OTHER}{GUARD}")), [never_fires(10_001, 2)]);
    assert_eq!(
        faults(&format!("SecRequestBodyAccess Off\n{GUARD}")),
        [never_fires(10_001, 2)]
    );
}

#[test]
fn the_guard_with_body_access_does_not_warn() {
    assert_eq!(faults(&format!("{ACCESS}{GUARD}{OTHER}")), []);
    assert_eq!(
        faults(&format!("{GUARD}{ACCESS}")),
        [],
        "the directive may follow the rule"
    );
}

#[test]
fn neither_body_access_nor_a_rule_does_not_warn() {
    assert_eq!(faults(OTHER), []);
    assert_eq!(faults(&format!("SecRequestBodyAccess Off\n{OTHER}")), []);
}

#[test]
fn the_last_body_access_directive_decides() {
    assert_eq!(
        faults(&format!("{ACCESS}{GUARD}SecRequestBodyAccess Off\n")),
        [never_fires(10_001, 2)]
    );
    assert_eq!(
        faults(&format!("SecRequestBodyAccess Off\n{OTHER}{ACCESS}")),
        [BodyGuardFault::Missing]
    );
}

#[test]
fn a_guard_removed_at_load_warns() {
    for removal in [
        "SecRuleRemoveById 10001\n",
        "SecRuleRemoveById 10000-10999\n",
        "SecRuleRemoveByTag guard\n",
    ] {
        let guard = GUARD.replace("id:10001,", "id:10001,tag:guard,");
        assert_eq!(
            faults(&format!("{ACCESS}{guard}{OTHER}{removal}")),
            [BodyGuardFault::Missing],
            "{removal}"
        );
    }
    assert_eq!(
        faults(&format!("{ACCESS}SecRuleRemoveById 10001\n{GUARD}")),
        [],
        "a removal written before the rule removes nothing (D54)"
    );
}

#[test]
fn a_rule_of_phase_1_or_5_is_not_a_guard() {
    for phase in [1, 5] {
        let rule = GUARD.replace("phase:2", &format!("phase:{phase}"));
        assert_eq!(
            faults(&format!("{ACCESS}{rule}{OTHER}")),
            [BodyGuardFault::Missing],
            "phase {phase}"
        );
        assert_eq!(faults(&format!("{rule}{OTHER}")), [], "phase {phase}");
    }
}

#[test]
fn a_rule_of_phase_3_is_not_a_guard_and_is_warned_of_first() {
    let rule = GUARD.replace("phase:2", "phase:3");
    let program = build(&format!("{ACCESS}{rule}{OTHER}")).expect("compiles");
    let warnings = program.warnings();
    assert_eq!(warnings.len(), 2);
    assert!(
        matches!(&warnings[0], Warning::NotEvaluated(rule) if rule.rule_id == 10_001 && rule.phase == 3),
        "{warnings:?}"
    );
    assert_eq!(warnings[1], Warning::BodyGuard(BodyGuardFault::Missing));
}

#[test]
fn a_rule_that_passes_is_a_guard() {
    for rule in [
        // It logs each truncated body, as the guard does under `DetectionOnly`.
        "SecRule INBOUND_DATA_ERROR \"@eq 1\" \"id:10001,phase:2,pass,log\"\n",
        // It scores, and a later rule denies on the score: no reading of the rule tells.
        "SecRule INBOUND_DATA_ERROR \"@eq 1\" \"id:10001,phase:2,pass,nolog,setvar:tx.score=+5\"\n",
        // `block` without a `SecDefaultAction` that denies.
        "SecRule INBOUND_DATA_ERROR \"@eq 1\" \"id:10001,phase:2,block\"\n",
    ] {
        assert_eq!(faults(&format!("{ACCESS}{rule}{OTHER}")), [], "{rule}");
        assert_eq!(
            faults(&format!("{rule}{OTHER}")),
            [never_fires(10_001, 1)],
            "{rule}"
        );
    }
    assert_eq!(
        faults(&format!(
            "{ACCESS}{GUARD}SecRuleUpdateActionById 10001 \"pass\"\n"
        )),
        []
    );
}

#[test]
fn a_chain_link_that_reads_the_variable_is_a_guard() {
    let chain = "SecRule REQUEST_METHOD \"@streq POST\" \"id:10001,phase:2,deny,status:403,chain\"\n\
                 \x20   SecRule INBOUND_DATA_ERROR \"@eq 1\"\n";
    assert_eq!(faults(&format!("{ACCESS}{chain}{OTHER}")), []);
    assert_eq!(
        faults(&format!("{chain}{OTHER}")),
        [never_fires(10_001, 1)],
        "the place is the rule's, which is its starter's"
    );
}

#[test]
fn the_variable_among_others_is_read() {
    let rule = "SecRule REQBODY_ERROR|INBOUND_DATA_ERROR \"!@eq 0\" \"id:10001,phase:2,deny\"\n";
    assert_eq!(faults(&format!("{ACCESS}{rule}")), []);
}

#[test]
fn a_count_of_the_variable_is_not_a_guard() {
    // The count of a scalar is 1 with or without a truncated body.
    let rule = "SecRule &INBOUND_DATA_ERROR \"@eq 1\" \"id:10001,phase:2,deny\"\n";
    assert_eq!(
        faults(&format!("{ACCESS}{rule}")),
        [BodyGuardFault::Missing]
    );
    assert_eq!(faults(rule), []);
}

#[test]
fn an_exclusion_of_the_variable_does_not_load() {
    // So no rule that loads holds the variable without reading it or counting it.
    for (variables, reason) in [
        ("ARGS|!INBOUND_DATA_ERROR", "an exclusion needs a selector"),
        ("ARGS|!INBOUND_DATA_ERROR:x", "takes no selector"),
    ] {
        let error = build(&format!(
            "{ACCESS}SecRule {variables} \"@eq 1\" \"id:10001,phase:2,deny\"\n"
        ))
        .expect_err("refused");
        assert!(error.to_string().contains(reason), "{error}");
    }
}

#[test]
fn the_first_rule_that_reads_the_variable_is_the_one_named() {
    let second = GUARD.replace("id:10001", "id:10002");
    assert_eq!(
        faults(&format!("{OTHER}{GUARD}{second}")),
        [never_fires(10_001, 2)]
    );
}

#[test]
fn what_a_ctl_removes_for_one_request_is_not_read() {
    let ctl = "SecRule REQUEST_URI \"@beginsWith /upload\" \"id:2,phase:1,pass,nolog,ctl:ruleRemoveById=10001\"\n";
    assert_eq!(faults(&format!("{ACCESS}{GUARD}{ctl}")), []);
}

#[test]
fn the_rule_engine_mode_changes_nothing() {
    for mode in ["On", "DetectionOnly", "Off"] {
        let engine = format!("SecRuleEngine {mode}\n");
        assert_eq!(
            faults(&format!("{engine}{ACCESS}{OTHER}")),
            [BodyGuardFault::Missing],
            "{mode}"
        );
        assert_eq!(
            faults(&format!("{engine}{ACCESS}{GUARD}")),
            [],
            "{mode}: the operator chose to log"
        );
    }
}

#[test]
fn each_fault_reads_as_one_line_that_names_the_fix() {
    assert_eq!(
        Warning::BodyGuard(BodyGuardFault::Missing).to_string(),
        "SecRequestBodyAccess is On and no rule of phase 2 reads INBOUND_DATA_ERROR: a truncated body passes with \
         what follows its cut not inspected; add the body guard (D224)"
    );
    assert_eq!(
        Warning::BodyGuard(never_fires(10_001, 7)).to_string(),
        "test.conf:7: rule 10001 reads INBOUND_DATA_ERROR, which is never set while SecRequestBodyAccess is Off: \
         the rule never matches and no body is inspected; set SecRequestBodyAccess On (D224)"
    );
}

/// The stock rule set, `crs-setup.conf.example` and `coraza.conf-recommended`, which sets `SecRequestBodyAccess On`
/// and has no rule on `INBOUND_DATA_ERROR`, followed by `extra`.
fn crs_with(extra: &str) -> Program {
    let (mut sources, resolver) = crs(1);
    sources.push(("guard.conf".to_owned(), extra.as_bytes().to_vec()));
    let sources: Vec<Source<'_>> = sources
        .iter()
        .map(|(name, text)| Source { name, text })
        .collect();
    Program::compile(&sources, &resolver).expect("compiles")
}

#[test]
fn the_stock_crs_warns_once_and_not_with_the_guard() {
    let stock = crs_with("");
    assert_eq!(faults_of(&stock), [BodyGuardFault::Missing]);
    assert_eq!(unevaluated(&stock).len(), 149);
    assert_eq!(stock.warnings().len(), 150);
    assert_eq!(
        stock.warnings().last(),
        Some(&Warning::BodyGuard(BodyGuardFault::Missing)),
        "after the rules of phases 3 and 4"
    );

    let guarded = crs_with(GUARD);
    assert_eq!(faults_of(&guarded), []);
    assert_eq!(guarded.warnings().len(), 149);
}
