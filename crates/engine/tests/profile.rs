// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The rule profile through the public API (D190): what a profiled transaction counts and charges, and that an
//! unprofiled one leaves a profile as it was.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use foulwaf_engine::{
    Connection, Outcome, Phase, Program, Resolver, RuleProfile, Source, Transaction, UniqueId,
};
use proptest::prelude::*;

struct NoFiles;

impl Resolver for NoFiles {
    fn resolve(&self, _path: &str) -> Option<Vec<u8>> {
        None
    }
}

/// Rule 2 removes rule 3, rule 4 skips rule 5, rule 6 is a chain of two links, rule 7 denies when the request asks
/// and rule 8 comes after it; rule 9 runs in phase 2 and rule 10 in phase 5, which runs after an interruption.
///
/// Rules 3, 5, 8, 9 and 10 change nothing and read no `TX`, so the setup pre-evaluation (D54) would consume them were
/// rule 1, which reads the request, not ahead of them.
const RULES: &str = "SecRequestBodyAccess On\n\
SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:1,pass,nolog\"\n\
SecAction \"id:2,phase:1,pass,nolog,ctl:ruleRemoveById=3\"\n\
SecAction \"id:3,phase:1,pass,nolog\"\n\
SecAction \"id:4,phase:1,pass,nolog,skipAfter:END\"\n\
SecAction \"id:5,phase:1,pass,nolog\"\n\
SecMarker END\n\
SecRule REQUEST_METHOD \"@streq POST\" \"id:6,phase:1,pass,nolog,chain\"\n\
SecRule REQUEST_URI \"@rx ^/\" \"\"\n\
SecRule REQUEST_HEADERS:X-Deny \"@streq yes\" \"id:7,phase:1,deny,status:403,log\"\n\
SecAction \"id:8,phase:1,pass,nolog\"\n\
SecAction \"id:9,phase:2,pass,nolog\"\n\
SecAction \"id:10,phase:5,pass,nolog\"\n";

/// The program of `rules`, under `SecRuleEngine On`.
fn program(rules: &str) -> Program {
    let rules = format!("SecRuleEngine On\n{rules}");
    let sources = [Source {
        name: "rules.conf",
        text: rules.as_bytes(),
    }];
    Program::compile(&sources, &NoFiles).expect("the rules compile")
}

const CONN: Connection = Connection {
    client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
};

fn request<'request>(
    transaction: &mut Transaction<'request, 'request>,
    headers: &[(&'request [u8], &'request [u8])],
) {
    transaction.request_line(b"POST", b"/", b"HTTP/1.1");
    transaction.request_header(b"Host", b"localhost");
    for (name, value) in headers {
        transaction.request_header(name, value);
    }
}

/// Runs every phase of a request with `headers`.
fn run(
    program: &Program,
    profile: &mut RuleProfile,
    deadline: Option<Instant>,
    headers: &[(&[u8], &[u8])],
) {
    let mut transaction = program.profiled_transaction(CONN, UniqueId::Absent, deadline, profile);
    request(&mut transaction, headers);
    if transaction.process_request_headers().expect("phase 1") == Outcome::Continue {
        let _ = transaction.process_request_body().expect("phase 2");
    }
    transaction.process_logging().expect("phase 5");
}

/// The evaluations of each rule, by id.
fn evaluations(profile: &RuleProfile) -> BTreeMap<u32, u64> {
    profile
        .costs()
        .map(|cost| (cost.rule_id, cost.evaluations))
        .collect()
}

#[test]
fn a_profile_counts_each_op_that_runs_once_per_transaction() {
    let program = program(RULES);
    let mut profile = program.rule_profile();
    run(&program, &mut profile, None, &[]);
    let expected = BTreeMap::from([
        (1, 1),
        (2, 1),
        (3, 0),
        (4, 1),
        (5, 0),
        (6, 1),
        (7, 1),
        (8, 1),
        (9, 1),
        (10, 1),
    ]);
    assert_eq!(evaluations(&profile), expected);
    run(&program, &mut profile, None, &[]);
    assert_eq!(
        evaluations(&profile),
        expected
            .into_iter()
            .map(|(id, runs)| (id, runs * 2))
            .collect()
    );
}

#[test]
fn the_ops_after_an_interruption_are_not_counted_but_phase_5_is() {
    let program = program(RULES);
    let mut profile = program.rule_profile();
    run(&program, &mut profile, None, &[(b"X-Deny", b"yes")]);
    let expected = BTreeMap::from([
        (1, 1),
        (2, 1),
        (3, 0),
        (4, 1),
        (5, 0),
        (6, 1),
        (7, 1),
        (8, 0),
        (9, 0),
        (10, 1),
    ]);
    assert_eq!(evaluations(&profile), expected);
}

#[test]
fn a_deadline_passed_before_phase_1_counts_no_op() {
    let program = program(RULES);
    let mut profile = program.rule_profile();
    run(&program, &mut profile, Some(Instant::now()), &[]);
    assert_eq!(profile, program.rule_profile());
}

#[test]
fn each_cost_names_its_rule_and_phase_in_program_order() {
    let program = program(RULES);
    let phases: Vec<(u32, Phase)> = program
        .rule_profile()
        .costs()
        .map(|cost| (cost.rule_id, cost.phase))
        .collect();
    let mut expected: Vec<(u32, Phase)> = (1..=8).map(|id| (id, Phase::RequestHeaders)).collect();
    expected.push((9, Phase::RequestBody));
    expected.push((10, Phase::Logging));
    assert_eq!(phases, expected);
}

#[test]
fn an_unprofiled_transaction_leaves_a_profile_untouched() {
    let program = program(RULES);
    let mut profile = program.rule_profile();
    run(&program, &mut profile, None, &[]);
    let before = profile.clone();
    let mut transaction = program.transaction(CONN, UniqueId::Absent, None);
    request(&mut transaction, &[]);
    let _ = transaction.process_request_headers().expect("phase 1");
    transaction.process_logging().expect("phase 5");
    assert_eq!(profile, before);
}

#[test]
fn a_reset_zeroes_the_counts_and_keeps_the_rules() {
    let program = program(RULES);
    let mut profile = program.rule_profile();
    run(&program, &mut profile, None, &[]);
    assert_ne!(profile, program.rule_profile());
    profile.reset();
    assert_eq!(profile, program.rule_profile());
}

#[test]
fn a_profile_of_another_program_is_rebuilt_for_this_one() {
    let other = program("SecRule REQUEST_METHOD \"@streq POST\" \"id:99,phase:1,pass,nolog\"\n");
    let mut profile = other.rule_profile();
    run(&other, &mut profile, None, &[]);
    let program = program(RULES);
    run(&program, &mut profile, None, &[]);
    assert_eq!(evaluations(&profile).get(&99), None);
    assert_eq!(evaluations(&profile).get(&1), Some(&1));
}

#[test]
fn a_profile_with_the_shape_but_not_the_rules_of_the_program_is_rebuilt() {
    let other = program("SecRule REQUEST_METHOD \"@streq POST\" \"id:98,phase:1,pass,nolog\"\n");
    let mut profile = other.rule_profile();
    let program = program("SecRule REQUEST_METHOD \"@streq POST\" \"id:99,phase:1,pass,nolog\"\n");
    run(&program, &mut profile, None, &[]);
    assert_eq!(evaluations(&profile), BTreeMap::from([(99, 1)]));
}

#[test]
fn two_profiles_of_one_program_add_up_and_of_two_programs_do_not() {
    let other = program("SecRule REQUEST_METHOD \"@streq POST\" \"id:1,phase:1,pass,nolog\"\n");
    let program = program(RULES);
    let mut first = program.rule_profile();
    run(&program, &mut first, None, &[]);
    let mut second = program.rule_profile();
    run(&program, &mut second, None, &[(b"X-Deny", b"yes")]);
    let mut both = first.clone();
    assert!(both.add(&second));
    let expected: BTreeMap<u32, u64> = evaluations(&first)
        .into_iter()
        .map(|(id, runs)| (id, runs + evaluations(&second)[&id]))
        .collect();
    assert_eq!(evaluations(&both), expected);
    let time = |profile: &RuleProfile| profile.costs().map(|cost| cost.time).sum::<Duration>();
    assert_eq!(time(&both), time(&first) + time(&second));

    let mut kept = other.rule_profile();
    run(&other, &mut kept, None, &[]);
    let before = kept.clone();
    assert!(!kept.add(&first));
    assert_eq!(kept, before);
}

/// A rule that takes long enough that the clock sees it, a regex over a long header, then a cheap one. Each reads the
/// request, so that the setup pre-evaluation (D54) leaves both in the program.
const SLOW: &str = "SecRule REQUEST_HEADERS:X-Long \"@rx (?:a|b)+c\" \"id:1,phase:1,pass,nolog,t:lowercase\"\n\
SecRule REQUEST_METHOD \"@streq POST\" \"id:2,phase:1,pass,nolog\"\n";

#[test]
fn a_rule_that_runs_is_charged_time_and_one_that_does_not_is_not() {
    let program = program(&format!(
        "{SLOW}SecAction \"id:3,phase:1,pass,nolog,ctl:ruleRemoveById=4\"\nSecAction \"id:4,phase:1,pass,nolog\"\n"
    ));
    let long = "ab".repeat(50_000);
    for deadline in [None, Some(Instant::now() + Duration::from_secs(3600))] {
        let mut profile = program.rule_profile();
        run(
            &program,
            &mut profile,
            deadline,
            &[(b"X-Long", long.as_bytes())],
        );
        let time: BTreeMap<u32, Duration> = profile
            .costs()
            .map(|cost| (cost.rule_id, cost.time))
            .collect();
        assert!(time[&1] > Duration::ZERO, "{deadline:?}: {time:?}");
        assert!(time[&1] > time[&2], "{deadline:?}: {time:?}");
        assert_eq!(time[&4], Duration::ZERO, "{deadline:?}: {time:?}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// The ops of a phase are charged no more than the phase took, with or without a deadline.
    #[test]
    fn the_time_charged_fits_in_the_phase(
        value in "[abc]{0,4000}",
        with_deadline in any::<bool>(),
    ) {
        let program = program(SLOW);
        let mut profile = program.rule_profile();
        let deadline = with_deadline.then(|| Instant::now() + Duration::from_secs(3600));
        let mut transaction = program.profiled_transaction(CONN, UniqueId::Absent, deadline, &mut profile);
        request(&mut transaction, &[(b"X-Long", value.as_bytes())]);
        let started = Instant::now();
        let _ = transaction.process_request_headers().expect("phase 1");
        let wall = started.elapsed();
        drop(transaction);
        let charged: Duration = profile.costs().map(|cost| cost.time).sum();
        prop_assert!(charged <= wall, "{charged:?} > {wall:?}");
        prop_assert_eq!(
            profile.costs().map(|cost| cost.evaluations).sum::<u64>(),
            2
        );
    }
}
