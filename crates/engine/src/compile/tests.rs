// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Compiler tests: the CRS corpus against its golden snapshot, then what each pass does to a handful of rules.

use std::collections::BTreeMap;
use std::fs;
use std::num::{NonZeroU16, NonZeroUsize};
use std::path::{Path, PathBuf};

use super::ir::{Disposition, Effect, Matcher, Selector, SetVar};
use super::{Compiled, Op, PHASES, Stats};
use crate::program::{CompileError, Program, Resolver, Source, UnevaluatedRule, Warning};
use crate::seclang::{Severity, Variable};

mod body_guard;
mod fold;
mod needs;
mod reject_first;

/// A resolver over a directory: source names are paths relative to it, and `expand` joins them to the including
/// file's directory.
struct Dir(PathBuf);

impl Resolver for Dir {
    fn expand(&self, from: &str, pattern: &str) -> Vec<String> {
        let parent = Path::new(from).parent().unwrap_or(Path::new(""));
        vec![parent.join(pattern).to_string_lossy().into_owned()]
    }

    fn resolve(&self, name: &str) -> Option<Vec<u8>> {
        fs::read(self.0.join(name)).ok()
    }
}

/// A resolver over a map of named texts.
struct Files(BTreeMap<&'static str, &'static str>);

impl Resolver for Files {
    fn resolve(&self, name: &str) -> Option<Vec<u8>> {
        self.0.get(name).map(|text| text.as_bytes().to_vec())
    }
}

fn repo(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn build(text: &str) -> Result<Program, CompileError> {
    build_with(text, &[])
}

fn build_with(text: &str, files: &[(&'static str, &'static str)]) -> Result<Program, CompileError> {
    let resolver = Files(files.iter().copied().collect());
    Program::compile(
        &[Source {
            name: "test.conf",
            text: text.as_bytes(),
        }],
        &resolver,
    )
}

fn ops(program: &Program, phase: usize) -> &[Op] {
    program
        .compiled()
        .phases
        .get(phase.saturating_sub(1))
        .expect("a phase of 1 to 5")
}

fn invalid(text: &str) -> (String, u32) {
    match build(text) {
        Err(CompileError::Invalid { reason, line, .. }) => (reason, line),
        other => panic!("expected an invalid rule set, got {other:?}"),
    }
}

// The CRS corpus.

/// The sources of a CRS deployment at paranoia level `level`: a site file that sets it, `crs-setup.conf.example`, the
/// rules in file name order, and `coraza.conf-recommended` first, as `coraza-spoa` is configured.
fn crs(level: u8) -> (Vec<(String, Vec<u8>)>, Dir) {
    let third_party = repo("third_party");
    let mut sources = vec![(
        "coraza.conf-recommended".to_owned(),
        fs::read(third_party.join("coraza.conf-recommended")).expect("coraza.conf-recommended"),
    )];
    sources.push((
        "coreruleset/crs-setup.conf.example".to_owned(),
        fs::read(third_party.join("coreruleset/crs-setup.conf.example")).expect("crs-setup"),
    ));
    let site = format!(
        "SecAction \"id:9000001,phase:1,pass,nolog,setvar:tx.crs_setup_version=4310,\
         setvar:tx.blocking_paranoia_level={level}\"\n"
    );
    sources.push(("site.conf".to_owned(), site.into_bytes()));
    let mut rules: Vec<_> = fs::read_dir(third_party.join("coreruleset/rules"))
        .expect("the rules directory")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "conf"))
        .collect();
    rules.sort();
    for path in rules {
        let name = path.file_name().expect("a file name").to_string_lossy();
        sources.push((
            format!("coreruleset/rules/{name}"),
            fs::read(&path).expect("a rule file"),
        ));
    }
    (sources, Dir(third_party))
}

fn compile_crs(level: u8) -> Program {
    let (sources, resolver) = crs(level);
    let sources: Vec<Source<'_>> = sources
        .iter()
        .map(|(name, text)| Source { name, text })
        .collect();
    Program::compile(&sources, &resolver).unwrap_or_else(|error| panic!("PL{level}: {error}"))
}

/// The rules of phases 3 and 4 that `program` warns of.
fn unevaluated(program: &Program) -> Vec<UnevaluatedRule> {
    program
        .warnings()
        .into_iter()
        .filter_map(|warning| match warning {
            Warning::NotEvaluated(rule) => Some(rule),
            Warning::BodyGuard(_) => None,
        })
        .collect()
}

#[test]
fn the_crs_compiles_at_every_paranoia_level() {
    for level in 1..=4 {
        let program = compile_crs(level);
        assert!(program.compiled().stats.ops.iter().sum::<usize>() > 0);
    }
}

#[test]
fn the_warning_lists_the_phase_3_and_4_rules() {
    let program = compile_crs(4);
    let warnings = unevaluated(&program);
    let stats = &program.compiled().stats;
    assert_eq!(warnings.len(), stats.ops[2] + stats.ops[3]);
    assert_eq!(warnings.len(), 149);
    assert!(warnings.iter().all(|w| w.phase == 3 || w.phase == 4));
    assert!(
        warnings
            .iter()
            .all(|w| w.file.contains("RESPONSE-") || w.rule_id == 200_012),
        "only the response files and rule 200012 of coraza.conf-recommended have such rules"
    );
}

/// What `just conformance`'s configuration compiles to at PL4: CRS v4.32.0, its `crs-setup.conf.example`,
/// `coraza.conf-recommended` and the one-rule site file of [`crs`]. Every number is cross-checked below; a change in
/// one is a change in what the compiler keeps, so it is reviewed, not regenerated. The regexes, the chains and the
/// templates are those of phases 1, 2 and 5.
#[test]
fn the_crs_at_pl4_has_the_golden_counts() {
    let program = compile_crs(4);
    let Compiled { stats, .. } = program.compiled();
    assert_eq!(
        *stats,
        Stats {
            ops: [156, 305, 43, 106, 13],
            pre_evaluated: 34,
            rx_operators: 294,
            rx_patterns: 260,
            rx_characters: 158,
            rx_retried: 68,
            selector_patterns: 24,
            chains: 38,
            templates: 444,
        }
    );
}

/// `seclang/corpus.snapshot` counts the directives of every CRS file: each `SecRule` and `SecAction` is a rule and
/// each `chain` action folds one rule into another. The site file adds one `SecAction`.
#[test]
fn every_rule_of_the_corpus_is_an_op_or_a_setup_rule() {
    let mut rules = 0_usize;
    for row in include_str!("../seclang/corpus.snapshot")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
    {
        let columns: Vec<usize> = row
            .split(' ')
            .skip(1)
            .map(|column| column.parse().expect("a count"))
            .collect();
        let [secrule, chain, secaction, ..] = columns.as_slice() else {
            panic!("{row}")
        };
        rules += secrule + secaction - chain;
    }
    let stats = compile_crs(4).compiled().stats.clone();
    assert_eq!(
        stats.ops.iter().sum::<usize>() + stats.pre_evaluated,
        rules + 1
    );
}

/// The 114 response-side regression cases of `crs-inventory.md` are the 36 test files of the `RESPONSE-*`
/// directories; every rule they name is in phase 3, 4 or 5, and all but the phase 5 correlation rule are warned.
#[test]
fn the_warning_covers_the_rules_of_the_response_side_tests() {
    let mut wanted = Vec::new();
    for dir in fs::read_dir(repo("third_party/coreruleset/tests/regression/tests")).expect("tests")
    {
        let dir = dir.expect("an entry").path();
        if !dir
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("RESPONSE-"))
        {
            continue;
        }
        for file in fs::read_dir(&dir).expect("a test directory") {
            let stem = file.expect("an entry").path();
            wanted.push(
                stem.file_stem()
                    .expect("a stem")
                    .to_string_lossy()
                    .parse::<u32>()
                    .expect("an id"),
            );
        }
    }
    assert_eq!(wanted.len(), 36);
    let program = compile_crs(4);
    let warned: Vec<u32> = unevaluated(&program).iter().map(|w| w.rule_id).collect();
    let phase_5: Vec<u32> = ops(&program, 5).iter().map(|op| op.id.0).collect();
    for id in wanted {
        assert!(
            warned.contains(&id) || (id == 980_170 && phase_5.contains(&id)),
            "rule {id} is neither warned nor the phase 5 correlation rule"
        );
    }
}

// The program is shared across threads (D10).

#[test]
fn a_program_is_send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<Program>();
}

#[test]
fn phases_keep_their_own_op_lists() {
    let program = build(
        "SecRule ARGS \"@rx a\" \"id:1,phase:1,pass\"\n\
         SecRule ARGS \"@rx b\" \"id:2,phase:2,pass\"\n\
         SecRule ARGS \"@rx c\" \"id:3,phase:3,pass\"\n\
         SecRule ARGS \"@rx d\" \"id:4,phase:4,pass\"\n\
         SecRule ARGS \"@rx e\" \"id:5,phase:5,pass\"\n",
    )
    .expect("compiles");
    let counts: Vec<usize> = (1..=PHASES)
        .map(|phase| ops(&program, phase).len())
        .collect();
    assert_eq!(
        counts,
        [1, 1, 0, 0, 1],
        "no transaction runs phases 3 and 4"
    );
    let warned: Vec<u32> = unevaluated(&program).iter().map(|w| w.rule_id).collect();
    assert_eq!(warned, [3, 4]);
    assert_eq!(program.request_ops(), 2);
}

/// The rules of phases 3 and 4 leave the program, and a mistake in one is still an error.
#[test]
fn a_mistake_in_a_phase_3_or_4_rule_is_an_error() {
    for phase in [3, 4] {
        for (rule, message) in [
            (
                format!("SecRule ARGS \"@rx (\" \"id:1,phase:{phase},pass\"\n"),
                "regex",
            ),
            (
                format!("SecRule ARGS \"@pmFromFile none.data\" \"id:1,phase:{phase},pass\"\n"),
                "cannot include none.data",
            ),
            (
                format!("SecRule ARGS \"@rx a\" \"id:1,phase:{phase},pass,skipAfter:NONE\"\n"),
                "skips to marker NONE",
            ),
        ] {
            let error = build(&format!("\n{rule}")).expect_err("a mistake");
            let text = error.to_string();
            assert!(text.starts_with("test.conf:2: "), "{text}");
            assert!(text.contains(message), "{text}");
        }
    }
}

/// A rule of phase 3 or 4 is excluded, updated, chained and jumped over as one of any phase before it leaves the
/// program, and what it leaves is its warning.
#[test]
fn exclusions_chains_and_markers_reach_the_phase_3_and_4_rules() {
    for phase in [3, 4] {
        let rules = format!(
            "SecRule ARGS \"@rx a\" \"id:1,phase:{phase},pass,skipAfter:END\"\n\
             SecRule ARGS \"@rx b\" \"id:2,phase:{phase},pass,chain\"\n\
             \x20   SecRule ARGS \"@rx c\" \"t:lowercase\"\n\
             SecMarker END\n\
             SecRule ARGS \"@rx d\" \"id:3,phase:{phase},pass\"\n\
             SecRule ARGS \"@rx e\" \"id:4,phase:{phase},pass,tag:gone\"\n"
        );
        let program = build(&format!(
            "{rules}SecRuleUpdateTargetById 2 \"!ARGS:x\"\nSecRuleUpdateActionById 3 \"deny\"\n\
             SecRuleRemoveByTag gone\n"
        ))
        .expect("compiles");
        let warned: Vec<u32> = unevaluated(&program).iter().map(|w| w.rule_id).collect();
        assert_eq!(warned, [1, 2, 3], "phase {phase}");
        assert_eq!(program.request_ops(), 0);
        for missing in [
            "SecRuleUpdateTargetById 9 \"!ARGS:x\"\n",
            "SecRuleUpdateActionById 9 \"deny\"\n",
        ] {
            assert!(build(&format!("{rules}{missing}")).is_err(), "{missing}");
        }
    }
}

#[test]
fn a_program_without_phase_1_or_2_rules_has_no_request_ops() {
    for text in [
        "",
        "SecRuleEngine On\n",
        "SecRule ARGS \"@rx e\" \"id:5,phase:5,pass\"\n",
        "SecRule ARGS \"@rx c\" \"id:3,phase:3,pass\"\n",
    ] {
        let program = build(text).expect("compiles");
        assert_eq!(program.request_ops(), 0, "{text:?}");
    }
}

#[test]
fn a_chain_is_one_op() {
    let program = build(
        "SecRule ARGS \"@rx a\" \"id:1,phase:2,deny,chain\"\n\
         \x20   SecRule REQUEST_HEADERS:Host \"@rx b\" \"t:lowercase\"\n",
    )
    .expect("compiles");
    let [op] = ops(&program, 2) else {
        panic!("one op")
    };
    assert_eq!(op.links.len(), 2);
    assert_eq!(op.disposition, Disposition::Deny);
}

/// The op takes its metadata and log flags from the starter, so a link's would be dropped: refused at load (D2).
#[test]
fn a_chain_link_with_metadata_is_refused() {
    for action in [
        "msg:'x'",
        "logdata:'x'",
        "tag:'x'",
        "severity:CRITICAL",
        "ver:'x'",
        "log",
        "nolog",
        "auditlog",
        "noauditlog",
    ] {
        let error = build(&format!(
            "SecRule ARGS \"@rx a\" \"id:1,phase:2,deny,chain\"\n\
             SecRule ARGS \"@rx b\" \"{action}\"\n"
        ))
        .expect_err(action);
        assert!(
            matches!(error, CompileError::Invalid { line: 2, .. }),
            "{action}: {error}"
        );
    }
}

#[test]
fn block_takes_the_default_action_of_its_phase() {
    let denies = build(
        "SecDefaultAction \"phase:2,deny,status:403,log\"\n\
         SecRule ARGS \"@rx a\" \"id:1,phase:2,block\"\n",
    )
    .expect("compiles");
    let [op] = ops(&denies, 2) else {
        panic!("one op")
    };
    assert_eq!(op.disposition, Disposition::Deny);
    assert_eq!(op.status.map(std::num::NonZeroU16::get), Some(403));
    assert!(op.log);

    let explicit = build(
        "SecDefaultAction \"phase:2,deny,status:403,log\"\n\
         SecRule ARGS \"@rx a\" \"id:1,phase:2,pass,nolog\"\n",
    )
    .expect("compiles");
    let [op] = ops(&explicit, 2) else {
        panic!("one op")
    };
    assert_eq!(op.disposition, Disposition::Pass);
    assert!(!op.log);
}

#[test]
fn the_built_in_default_applies_without_a_directive() {
    let program = build("SecRule ARGS \"@rx a\" \"id:1,block\"\n").expect("compiles");
    let [op] = ops(&program, 2) else {
        panic!("one op")
    };
    assert_eq!(op.disposition, Disposition::Pass);
    assert!(op.log);
}

/// `coraza v3.9.0:internal/seclang/rule_parser_test.go:212-233` (`TestDefaultActionsForPhase2`): every phase has the
/// built-in `log,auditlog,pass`, and only a `SecDefaultAction` of the same phase replaces it (`2d68021a`).
#[test]
fn every_phase_has_the_built_in_default() {
    let program = build(
        "SecDefaultAction \"phase:5,nolog,noauditlog,pass\"\n\
         SecAction \"id:1,phase:1\"\nSecAction \"id:2,phase:2\"\nSecAction \"id:3,phase:3\"\n\
         SecAction \"id:4,phase:4\"\nSecAction \"id:5,phase:5\"\n",
    )
    .expect("compiles");
    for phase in [1, 2, 5] {
        let [op] = ops(&program, phase) else {
            panic!("one op in phase {phase}")
        };
        let want = op.id.0 != 5;
        assert_eq!(op.log, want, "rule {}", op.id.0);
    }
}

// skipAfter.

#[test]
fn skip_after_counts_the_ops_to_the_one_after_the_marker() {
    let program = build(
        "SecRule ARGS \"@rx a\" \"id:1,phase:1,pass,skipAfter:END\"\n\
         SecRule ARGS \"@rx b\" \"id:2,phase:1,pass\"\n\
         SecMarker END\n\
         SecRule ARGS \"@rx c\" \"id:3,phase:1,pass\"\n",
    )
    .expect("compiles");
    let list = ops(&program, 1);
    assert_eq!(list.len(), 3, "the marker leaves no op");
    assert_eq!(list.first().and_then(|op| op.skip), NonZeroUsize::new(2));
}

#[test]
fn skip_after_at_the_end_jumps_past_the_last_op() {
    let program = build(
        "SecRule ARGS \"@rx a\" \"id:1,phase:1,pass,skipAfter:END\"\n\
         SecMarker END\n",
    )
    .expect("compiles");
    assert_eq!(
        ops(&program, 1).first().and_then(|op| op.skip),
        NonZeroUsize::new(1)
    );
}

#[test]
fn skip_after_names_the_first_marker_after_the_rule() {
    let program = build(
        "SecMarker END\n\
         SecRule ARGS \"@rx a\" \"id:1,phase:1,pass,skipAfter:END\"\n\
         SecRule ARGS \"@rx b\" \"id:2,phase:1,pass\"\n\
         SecMarker END\n\
         SecRule ARGS \"@rx c\" \"id:3,phase:1,pass\"\n",
    )
    .expect("compiles");
    assert_eq!(
        ops(&program, 1).first().and_then(|op| op.skip),
        NonZeroUsize::new(2)
    );
}

#[test]
fn skip_after_an_unknown_marker_names_the_rule() {
    let (reason, line) = invalid("SecRule ARGS \"@rx a\" \"id:77,phase:1,pass,skipAfter:NOPE\"\n");
    assert!(
        reason.contains("rule 77") && reason.contains("NOPE"),
        "{reason}"
    );
    assert_eq!(line, 1);
}

#[test]
fn skip_after_a_marker_before_the_rule_is_an_error() {
    let (reason, _) =
        invalid("SecMarker END\nSecRule ARGS \"@rx a\" \"id:5,phase:1,pass,skipAfter:END\"\n");
    assert!(reason.contains("rule 5"), "{reason}");
}

// Exclusions.

const THREE_RULES: &str = "\
SecRule ARGS \"@rx a\" \"id:100,phase:2,deny,tag:'attack-sqli'\"\n\
SecRule ARGS \"@rx b\" \"id:101,phase:2,deny,tag:'attack-xss'\"\n\
SecRule ARGS \"@rx c\" \"id:102,phase:2,deny,tag:'attack-xss'\"\n";

fn ids(program: &Program, phase: usize) -> Vec<u32> {
    ops(program, phase).iter().map(|op| op.id.0).collect()
}

#[test]
fn remove_by_id_drops_the_rules_loaded_before_it() {
    let program = build(&format!("{THREE_RULES}SecRuleRemoveById 101\n")).expect("compiles");
    assert_eq!(ids(&program, 2), [100, 102]);
}

/// Coraza: "Placing it before has no effect because those rules do not yet exist" (`directives.go:502-503,556-558`).
#[test]
fn a_removal_before_its_rules_has_no_effect() {
    let program = build(&format!(
        "SecRuleRemoveById 101\nSecRuleRemoveByTag attack-xss\n{THREE_RULES}"
    ))
    .expect("compiles");
    assert_eq!(ids(&program, 2), [100, 101, 102]);
}

/// An update of a rule not loaded yet is refused; Coraza v3.9.0 skips it with a warning
/// (`coraza v3.9.0:internal/seclang/directives.go:1934-1941`; `docs/TODECIDE.md`).
#[test]
fn an_update_before_its_rule_is_an_error() {
    let (reason, line) = invalid(&format!(
        "SecRuleUpdateActionById 100 \"pass\"\n{THREE_RULES}"
    ));
    assert!(reason.contains("100"), "{reason}");
    assert_eq!(line, 1);
}

#[test]
fn an_update_of_a_removed_rule_is_an_error() {
    for update in [
        "SecRuleUpdateTargetById 101 \"!ARGS:foo\"",
        "SecRuleUpdateActionById 101 \"pass\"",
    ] {
        let (reason, line) = invalid(&format!("{THREE_RULES}SecRuleRemoveById 101\n{update}\n"));
        assert!(reason.contains("101"), "{reason}");
        assert_eq!(line, 5);
    }
}

/// An update by tag or by range that matches nothing, removed rules included, is not an error
/// (`directives.go:1589-1619,1988-2009`).
#[test]
fn an_update_by_tag_or_range_of_removed_rules_is_not_an_error() {
    let program = build(&format!(
        "{THREE_RULES}SecRuleRemoveById 101-102\nSecRuleUpdateTargetByTag attack-xss \"!ARGS:foo\"\n\
         SecRuleUpdateTargetById 101-102 \"!ARGS:foo\"\n"
    ))
    .expect("compiles");
    assert_eq!(ids(&program, 2), [100]);
}

/// Coraza checks an id against the rules still loaded (`rulegroup.go:27-48`).
#[test]
fn a_removed_rule_frees_its_id() {
    let program = build(&format!(
        "{THREE_RULES}SecRuleRemoveById 101\nSecRule ARGS \"@rx d\" \"id:101,phase:2,deny\"\n"
    ))
    .expect("compiles");
    assert_eq!(ids(&program, 2), [100, 102, 101]);
    let (reason, line) = invalid(&format!(
        "{THREE_RULES}SecRule ARGS \"@rx d\" \"id:101,phase:2,deny\"\n"
    ));
    assert!(reason.contains("already defined"), "{reason}");
    assert_eq!(line, 4);
}

#[test]
fn remove_by_id_takes_ranges() {
    let program = build(&format!("{THREE_RULES}SecRuleRemoveById 100-101\n")).expect("compiles");
    assert_eq!(ids(&program, 2), [102]);
}

#[test]
fn remove_by_tag_drops_the_rules_that_carry_it() {
    let program =
        build(&format!("{THREE_RULES}SecRuleRemoveByTag attack-xss\n")).expect("compiles");
    assert_eq!(ids(&program, 2), [100]);
}

#[test]
fn removing_a_rule_that_does_not_exist_is_not_an_error() {
    let program = build(&format!("{THREE_RULES}SecRuleRemoveById 999\n")).expect("compiles");
    assert_eq!(ids(&program, 2), [100, 101, 102]);
}

#[test]
fn updating_a_rule_that_does_not_exist_is_an_error() {
    let (reason, line) = invalid(&format!(
        "{THREE_RULES}SecRuleUpdateTargetById 999 \"!ARGS:foo\"\n"
    ));
    assert!(reason.contains("999"), "{reason}");
    assert_eq!(line, 4);
}

#[test]
fn update_target_by_id_adds_a_target_to_the_starter() {
    let program = build(&format!(
        "{THREE_RULES}SecRuleUpdateTargetById 101 \"!ARGS:foo\"\n"
    ))
    .expect("compiles");
    let rule = ops(&program, 2).get(1).expect("rule 101");
    let target = rule
        .links
        .first()
        .and_then(|link| link.targets.first())
        .expect("a target");
    assert_eq!(target.exceptions.len(), 1);
    let other = ops(&program, 2).first().expect("rule 100");
    assert!(
        other
            .links
            .first()
            .and_then(|link| link.targets.first())
            .is_some_and(|t| t.exceptions.is_empty())
    );
}

fn starter_targets(program: &Program, phase: usize, index: usize) -> &[super::ir::Target] {
    &ops(program, phase)
        .get(index)
        .and_then(|op| op.links.first())
        .expect("a starter")
        .targets
}

/// Coraza parses the argument with `ParseVariables` on the rule, which appends (`directives.go:1609,1702`): a plain
/// target joins the list, and a `!` one becomes an exception to the targets of its variable.
#[test]
fn update_target_by_id_appends_a_plain_target_and_an_exception() {
    let program = build(&format!(
        "{THREE_RULES}SecRuleUpdateTargetById 101 \"REQUEST_COOKIES:Sess|!ARGS:foo\"\n"
    ))
    .expect("compiles");
    let targets = starter_targets(&program, 2, 1);
    let seen: Vec<_> = targets
        .iter()
        .map(|t| (t.variable, t.exceptions.len()))
        .collect();
    assert_eq!(seen, [(Variable::Args, 1), (Variable::RequestCookies, 0)]);
    assert_eq!(
        targets.get(1).and_then(|t| t.selector.clone()),
        Some(Selector::Key("sess".into()))
    );
}

/// CRS: "Coraza is the exception: it expands ranges correctly everywhere"
/// (`REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf.example:75-84`; `directives.go:1589-1612`).
#[test]
fn update_target_by_id_takes_a_range() {
    let program = build(&format!(
        "{THREE_RULES}SecRuleUpdateTargetById 101-102 \"!ARGS:foo\"\n"
    ))
    .expect("compiles");
    let excepted: Vec<usize> = (0..3)
        .map(|i| {
            starter_targets(&program, 2, i)
                .first()
                .map_or(0, |t| t.exceptions.len())
        })
        .collect();
    assert_eq!(excepted, [0, 1, 1]);
}

/// Every id of the list is updated once, as in Coraza v3.9.0 (`coraza v3.9.0:internal/seclang/directives.go:1555-1565`,
/// `2b9c6a40`); here every single id must exist (D54; v3.9.0 skips a missing one, `docs/TODECIDE.md`).
#[test]
fn update_target_by_id_with_several_ids_updates_each() {
    let program = build(&format!(
        "{THREE_RULES}SecRuleUpdateTargetById 100 102 \"!ARGS:foo\"\n"
    ))
    .expect("compiles");
    let excepted: Vec<usize> = (0..3)
        .map(|i| {
            starter_targets(&program, 2, i)
                .first()
                .map_or(0, |t| t.exceptions.len())
        })
        .collect();
    assert_eq!(excepted, [1, 0, 1]);
    let (reason, _) = invalid(&format!(
        "{THREE_RULES}SecRuleUpdateTargetById 100 999 \"!ARGS:foo\"\n"
    ));
    assert!(reason.contains("999"), "{reason}");
}

/// Coraza changes the rule's own variables, never a chained rule's (`directives.go:1609`, rule `Chain` is another
/// `Rule`).
#[test]
fn update_target_reaches_the_starter_of_a_chain_only() {
    let program = build(
        "SecRule ARGS \"@rx a\" \"id:100,phase:2,deny,chain\"\n\
         SecRule REQUEST_HEADERS \"@rx b\"\n\
         SecRuleUpdateTargetById 100 \"!ARGS:foo\"\n",
    )
    .expect("compiles");
    let links = &ops(&program, 2).first().expect("rule 100").links;
    let excepted: Vec<usize> = links
        .iter()
        .map(|link| link.targets.first().map_or(9, |t| t.exceptions.len()))
        .collect();
    assert_eq!(excepted, [1, 0]);
}

#[test]
fn update_target_by_tag_reaches_every_tagged_rule() {
    let program = build(&format!(
        "{THREE_RULES}SecRuleUpdateTargetByTag attack-xss \"!ARGS:foo\"\n"
    ))
    .expect("compiles");
    let excepted: Vec<usize> = ops(&program, 2)
        .iter()
        .map(|op| {
            op.links
                .first()
                .and_then(|link| link.targets.first())
                .map_or(0, |t| t.exceptions.len())
        })
        .collect();
    assert_eq!(excepted, [0, 1, 1]);
}

#[test]
fn update_action_by_id_replaces_the_disruptive_action_and_adds_the_rest() {
    let program = build(&format!(
        "{THREE_RULES}SecRuleUpdateActionById 100 \"pass,nolog\"\n"
    ))
    .expect("compiles");
    let rule = ops(&program, 2).first().expect("rule 100");
    assert_eq!(rule.disposition, Disposition::Pass);
    assert!(!rule.log);
}

/// A new disruptive action replaces the old one, and only then (`directives.go:1816-1838,1950-1957`): `nolog` and
/// `severity` leave `deny` as it is. A new `severity` or `status` replaces the old, and a `tag` is added
/// (`rule_parser.go:354-405`: the metadata actions `Init` on the rule, the others append).
#[test]
fn update_action_by_id_replaces_what_appears_once_and_adds_what_may_repeat() {
    let program = build(
        "SecRule ARGS \"@rx a\" \"id:100,phase:2,deny,status:403,severity:'CRITICAL',tag:'x'\"\n\
         SecRuleUpdateActionById 100 \"nolog,severity:'NOTICE',status:406,tag:'y'\"\n",
    )
    .expect("compiles");
    let rule = ops(&program, 2).first().expect("rule 100");
    assert_eq!(rule.disposition, Disposition::Deny);
    assert!(!rule.log);
    assert_eq!(rule.severity, Some(Severity::Notice));
    assert_eq!(rule.status.map(NonZeroU16::get), Some(406));
    assert_eq!(&*rule.tags, ["x".into(), "y".into()]);
}

/// The range form of Coraza clears the disruptive action only when the update has one (`directives.go:1837-1839`),
/// like the single-id form (`:1955-1957`); a range of one id is the single-id form (`:1796-1801`).
#[test]
fn update_action_by_id_takes_ranges_and_a_range_of_one_id() {
    let program = build(&format!(
        "{THREE_RULES}SecRuleUpdateActionById 101-102 \"pass\"\nSecRuleUpdateActionById 100-100 \"nolog\"\n"
    ))
    .expect("compiles");
    let seen: Vec<_> = ops(&program, 2)
        .iter()
        .map(|op| (op.disposition, op.log))
        .collect();
    assert_eq!(
        seen,
        [
            (Disposition::Deny, false),
            (Disposition::Pass, true),
            (Disposition::Pass, true)
        ]
    );
    let (reason, _) = invalid(&format!(
        "{THREE_RULES}SecRuleUpdateActionById 999-999 \"pass\"\n"
    ));
    assert!(reason.contains("999"), "{reason}");
}

/// `SecRuleUpdateActionById` "cannot be used to change the ID or phase of a rule" (`directives.go:1716-1727`).
/// Coraza refuses `id` (`:1761-1771`) but not `phase`, a metadata action that `Init`s on the rule; here both are
/// errors, so that no update moves a rule, renumbers it or chains it.
#[test]
fn update_action_by_id_refuses_id_phase_and_chain() {
    for action in ["id:5", "phase:1", "chain"] {
        let (reason, line) = invalid(&format!(
            "{THREE_RULES}SecRuleUpdateActionById 100 \"{action}\"\n"
        ));
        assert!(reason.contains("cannot change"), "{reason}");
        assert_eq!(line, 4);
    }
}

/// A tag matches as a whole string (`utils.InSlice`, `directives.go:1998`; `DeleteByTag` at `:512-520`).
#[test]
fn a_tag_exclusion_matches_the_whole_tag() {
    let program = build(&format!(
        "{THREE_RULES}SecRuleUpdateTargetByTag attack \"!ARGS:foo\"\nSecRuleRemoveByTag attack-\n"
    ))
    .expect("compiles");
    assert_eq!(ids(&program, 2), [100, 101, 102]);
    assert!((0..3).all(|i| {
        starter_targets(&program, 2, i)
            .first()
            .is_some_and(|t| t.exceptions.is_empty())
    }));
}

/// A removal takes the rule whole, its chain with it.
#[test]
fn remove_by_id_takes_a_chain_whole() {
    let program = build(
        "SecRule ARGS \"@rx a\" \"id:100,phase:2,deny,chain\"\nSecRule ARGS \"@rx b\"\n\
         SecRule ARGS \"@rx c\" \"id:101,phase:2,deny\"\nSecRuleRemoveById 100\n",
    )
    .expect("compiles");
    assert_eq!(ids(&program, 2), [101]);
}

#[test]
fn exclusions_apply_in_source_order() {
    let program = build(&format!(
        "{THREE_RULES}SecRuleUpdateActionById 100 \"pass\"\nSecRuleRemoveById 101\n\
         SecRule ARGS \"@rx d\" \"id:103,phase:2,deny\"\n"
    ))
    .expect("compiles");
    assert_eq!(ids(&program, 2), [100, 102, 103]);
    let dispositions: Vec<_> = ops(&program, 2).iter().map(|op| op.disposition).collect();
    assert_eq!(
        dispositions,
        [Disposition::Pass, Disposition::Deny, Disposition::Deny]
    );
}

// Setup pre-evaluation.

#[test]
fn constant_setup_rules_run_once_and_leave_the_program() {
    let program = build(
        "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.a=5,setvar:tx.b=%{tx.a}\"\n\
         SecRule &TX:a \"@eq 1\" \"id:2,phase:1,pass,nolog,setvar:tx.c=+3\"\n\
         SecRule &TX:d \"@eq 0\" \"id:3,phase:1,pass,nolog,setvar:tx.d=7\"\n\
         SecRule ARGS \"@rx x\" \"id:4,phase:1,pass,nolog\"\n",
    )
    .expect("compiles");
    let compiled = program.compiled();
    assert_eq!(compiled.stats.pre_evaluated, 3);
    assert_eq!(ids(&program, 1), [4]);
    let tx: Vec<(&str, &str)> = compiled
        .initial_tx
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(tx, [("a", "5"), ("b", "5"), ("c", "3"), ("d", "7")]);
}

/// `ctl:auditEngine` has no effect (D58), so a setup rule that carries it is still pre-evaluated.
#[test]
fn a_ctl_audit_engine_does_not_end_the_setup_prefix() {
    let program =
        build("SecAction \"id:1,phase:1,pass,nolog,ctl:auditEngine=Off,setvar:tx.a=1\"\n")
            .expect("compiles");
    assert_eq!(program.compiled().stats.pre_evaluated, 1);
    assert_eq!(ids(&program, 1), Vec::<u32>::new());
    let tx: Vec<(&str, &str)> = program
        .compiled()
        .initial_tx
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(tx, [("a", "1")]);
}

#[test]
fn a_rule_that_reads_the_request_ends_the_setup_prefix() {
    let program = build(
        "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.a=1\"\n\
         SecRule REQUEST_METHOD \"@rx x\" \"id:2,phase:1,pass,nolog,setvar:tx.b=1\"\n\
         SecAction \"id:3,phase:1,pass,nolog,setvar:tx.c=1\"\n",
    )
    .expect("compiles");
    assert_eq!(program.compiled().stats.pre_evaluated, 1);
    assert_eq!(ids(&program, 1), [2, 3]);
}

/// A rule that jumps is not harmless: stepping over it would pre-evaluate a rule it may skip.
#[test]
fn a_skip_after_rule_ends_the_setup_prefix() {
    let program = build(
        "SecRule REQUEST_METHOD \"@streq GET\" \"id:1,phase:1,pass,nolog,skipAfter:END\"\n\
         SecAction \"id:2,phase:1,pass,nolog,setvar:tx.a=1\"\n\
         SecMarker END\n",
    )
    .expect("compiles");
    assert_eq!(program.compiled().stats.pre_evaluated, 0);
    assert!(program.compiled().initial_tx.is_empty());
    assert_eq!(ids(&program, 1), [1, 2]);

    let unconditional = build(
        "SecAction \"id:1,phase:1,pass,nolog,skipAfter:END\"\n\
         SecAction \"id:2,phase:1,pass,nolog,setvar:tx.a=1\"\n\
         SecMarker END\n",
    )
    .expect("compiles");
    assert_eq!(unconditional.compiled().stats.pre_evaluated, 0);
    assert_eq!(ids(&unconditional, 1), [1, 2]);
}

#[test]
fn a_rule_that_logs_is_not_setup() {
    let program = build("SecAction \"id:1,phase:1,pass,log,setvar:tx.a=1\"\n").expect("compiles");
    assert_eq!(program.compiled().stats.pre_evaluated, 0);
}

#[test]
fn a_setvar_in_a_phase_2_rule_is_not_setup() {
    let program = build("SecAction \"id:1,phase:2,pass,nolog,setvar:tx.a=1\"\n").expect("compiles");
    assert_eq!(program.compiled().stats.pre_evaluated, 0);
    let [op] = ops(&program, 2) else {
        panic!("one op")
    };
    assert!(matches!(
        op.links.first().and_then(|link| link.effects.first()),
        Some(Effect::SetVar {
            operation: SetVar::Set(_),
            ..
        })
    ));
}

#[test]
fn initcol_compiles_to_a_run_time_error_op() {
    let program = build("SecAction \"id:1,phase:1,pass,nolog,initcol:ip=%{remote_addr}\"\n")
        .expect("compiles");
    let [op] = ops(&program, 1) else {
        panic!("one op")
    };
    assert!(matches!(
        op.links.first().and_then(|link| link.effects.first()),
        Some(Effect::InitCol)
    ));
}

// Regexes, chains, templates.

#[test]
fn equal_regexes_compile_once() {
    let program = build(
        "SecRule ARGS \"@rx a+\" \"id:1,phase:2,pass\"\n\
         SecRule ARGS_NAMES \"@rx a+\" \"id:2,phase:2,pass\"\n\
         SecRule ARGS \"@rx b\" \"id:3,phase:2,pass\"\n",
    )
    .expect("compiles");
    let stats = &program.compiled().stats;
    assert_eq!((stats.rx_operators, stats.rx_patterns), (3, 2));
}

#[test]
fn equal_transformation_chains_share_an_id() {
    let program = build(
        "SecRule ARGS \"@rx a\" \"id:1,phase:2,pass,t:none,t:lowercase\"\n\
         SecRule ARGS_NAMES \"@rx b\" \"id:2,phase:2,pass,t:lowercase\"\n\
         SecRule ARGS \"@rx c\" \"id:3,phase:2,pass,t:none\"\n\
         SecRule ARGS \"@rx d\" \"id:4,phase:2,pass\"\n",
    )
    .expect("compiles");
    let chains: Vec<_> = ops(&program, 2)
        .iter()
        .map(|op| op.links.first().map(|link| link.transformations))
        .collect();
    assert_eq!(chains.first(), chains.get(1));
    assert_eq!(chains.get(2), chains.get(3));
    assert_ne!(chains.first(), chains.get(2));
    assert_eq!(program.compiled().stats.chains, 2);
}

#[test]
fn a_bad_regex_names_its_rule_place() {
    let (reason, line) = invalid("\nSecRule ARGS \"@rx (\" \"id:1,phase:2,pass\"\n");
    assert!(reason.contains("regex"), "{reason}");
    assert_eq!(line, 2);
}

#[test]
fn a_missing_pm_file_is_an_error() {
    let error = build("SecRule ARGS \"@pmFromFile nope.data\" \"id:1,phase:2,pass\"\n")
        .expect_err("no such file");
    assert!(
        matches!(error, CompileError::Unresolved { line: 1, .. }),
        "{error}"
    );
}

/// `directiveSecArgumentsLimit` refuses a limit of 0 or less (`coraza v3.9.0:internal/seclang/directives.go:2164-2166`).
#[test]
fn arguments_limit_zero_is_refused() {
    let error = build("SecArgumentsLimit 0\n").expect_err("a limit of 0");
    assert!(
        matches!(error, CompileError::Invalid { line: 1, .. }),
        "{error}"
    );
    build("SecArgumentsLimit 1\n").expect("compiles");
}

#[test]
fn rx_prefilter_is_accepted_and_ignored() {
    build("SecRxPreFilter On\nSecRule ARGS \"@rx a\" \"id:1,phase:2,pass\"\n").expect("compiles");
    build("SecRxPreFilter Off\n").expect("compiles");
}

// Operators lowered by M0.7.

fn first_matcher(program: &Program) -> &Matcher {
    &ops(program, 2)
        .first()
        .and_then(|op| op.links.first())
        .expect("a link")
        .matcher
}

#[test]
fn validate_byte_range_compiles_its_operand_to_a_table() {
    let program =
        build("SecRule ARGS \"@validateByteRange 38,44-46,48-58\" \"id:1,phase:2,pass\"\n")
            .expect("compiles");
    assert!(matches!(first_matcher(&program), Matcher::ByteRange(_)));
}

/// `coraza v3.9.0:internal/operators/validate_byte_range.go:45-47`: no operand is `@unconditionalMatch`.
#[test]
fn validate_byte_range_without_an_operand_always_matches() {
    let program =
        build("SecRule ARGS \"@validateByteRange\" \"id:1,phase:2,pass\"\n").expect("compiles");
    assert!(matches!(first_matcher(&program), Matcher::Always));
}

/// D146, D226: the encoding operators and `@ipMatch` lower to their own matchers.
#[test]
fn the_encoding_operators_lower_to_their_matchers() {
    let lowered = |rule: &str| {
        build(&format!("SecRule ARGS \"{rule}\" \"id:1,phase:2,pass\"\n")).expect("compiles")
    };
    let url = lowered("@validateUrlEncoding");
    assert!(matches!(first_matcher(&url), Matcher::ValidateUrlEncoding));
    let utf8 = lowered("@validateUtf8Encoding");
    assert!(matches!(
        first_matcher(&utf8),
        Matcher::ValidateUtf8Encoding
    ));
    let ip = lowered("@ipMatch 127.0.0.1");
    assert!(matches!(first_matcher(&ip), Matcher::IpMatch(_)));
}

#[test]
fn a_bad_byte_range_names_its_rule_place() {
    let (reason, line) =
        invalid("\nSecRule ARGS \"@validateByteRange 1-256\" \"id:1,phase:2,pass\"\n");
    assert!(reason.contains("validateByteRange"), "{reason}");
    assert!(reason.contains("256"), "{reason}");
    assert_eq!(line, 2);
}
