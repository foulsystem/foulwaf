// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Parser tests: the CRS corpus against its snapshot, what each unsupported or malformed input reports, and the shape
//! of what parses.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::action::{Action, SetVarOperation, Transformation};
use super::ctl::Ctl;
use super::directive::{Exclusion, Rule, Setting};
use super::operator::Operator;
use super::template::{Macro, Segment};
use super::value::{IdRange, RuleEngine, RuleId};
use super::variable::{Mode, Selector, Variable, VariableRef};
use super::{Directive, Node, parse};
use crate::program::{CompileError, Resolver, Source};

/// A resolver over an in-memory map; `expand` knows a trailing `*` and nothing else.
struct Files(BTreeMap<&'static str, &'static str>);

impl Resolver for Files {
    fn expand(&self, _from: &str, pattern: &str) -> Vec<String> {
        match pattern.strip_suffix('*') {
            Some(prefix) => self
                .0
                .keys()
                .filter(|name| name.starts_with(prefix))
                .map(|name| (*name).to_owned())
                .collect(),
            None => vec![pattern.to_owned()],
        }
    }

    fn resolve(&self, name: &str) -> Option<Vec<u8>> {
        self.0.get(name).map(|text| text.as_bytes().to_vec())
    }
}

fn load(text: &str) -> Result<Vec<Node>, CompileError> {
    load_with(text, &[])
}

fn load_with(
    text: &str,
    files: &[(&'static str, &'static str)],
) -> Result<Vec<Node>, CompileError> {
    let resolver = Files(files.iter().copied().collect());
    parse(
        &[Source {
            name: "test.conf",
            text: text.as_bytes(),
        }],
        &resolver,
    )
}

fn directives(text: &str) -> Vec<Directive> {
    load(text)
        .expect("the text parses")
        .into_iter()
        .map(|node| node.directive)
        .collect()
}

fn only_rule(text: &str) -> Rule {
    match directives(text).as_slice() {
        [Directive::Rule(rule)] => rule.clone(),
        other => panic!("expected one rule, got {other:?}"),
    }
}

fn unsupported(text: &str) -> (String, String, u32) {
    match load(text) {
        Err(CompileError::Unsupported {
            feature,
            file,
            line,
        }) => (feature, file, line),
        other => panic!("expected an unsupported feature, got {other:?}"),
    }
}

fn syntax(text: &str) -> (String, u32) {
    match load(text) {
        Err(CompileError::Syntax { reason, line, .. }) => (reason, line),
        other => panic!("expected a syntax error, got {other:?}"),
    }
}

fn repo(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn parse_file(path: &Path) -> Result<Vec<Node>, CompileError> {
    let bytes = fs::read(path).expect("a readable file");
    let name = path.file_name().expect("a file name").to_string_lossy();
    parse(
        &[Source {
            name: &name,
            text: &bytes,
        }],
        &Files(BTreeMap::new()),
    )
}

// The CRS corpus.

/// Every `*.conf` under `dir`, recursively, sorted.
fn conf_files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(dir).expect("a readable directory") {
        let path = entry.expect("a readable entry").path();
        if path.is_dir() {
            found.extend(conf_files(&path));
        } else if path.extension().is_some_and(|ext| ext == "conf") {
            found.push(path);
        }
    }
    found.sort();
    found
}

/// Counts as the snapshot's columns do: `SecRule`, `chain` actions, `SecAction`, `SecMarker`, the rest.
fn counts(nodes: &[Node]) -> [usize; 5] {
    let mut counts = [0; 5];
    for node in nodes {
        match &node.directive {
            Directive::Rule(rule) => {
                counts[0] += 1;
                counts[1] += rule
                    .actions
                    .iter()
                    .filter(|action| **action == Action::Chain)
                    .count();
            }
            Directive::Action(_) => counts[2] += 1,
            Directive::Marker(_) => counts[3] += 1,
            _ => counts[4] += 1,
        }
    }
    counts
}

#[test]
fn the_crs_files_parse_to_the_counts_of_the_snapshot() {
    let snapshot = include_str!("corpus.snapshot");
    let mut seen = Vec::new();
    for row in snapshot
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
    {
        let mut columns = row.split(' ');
        let file = columns.next().expect("a file name");
        let expected: Vec<usize> = columns
            .map(|column| column.parse().expect("a count"))
            .collect();
        let path = [
            repo("third_party/coreruleset/rules").join(file),
            repo("third_party/coreruleset").join(file),
            repo("third_party").join(file),
        ]
        .into_iter()
        .find(|path| path.is_file())
        .unwrap_or_else(|| panic!("{file} is neither a CRS rule file nor a config file"));
        let nodes = parse_file(&path).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(counts(&nodes).as_slice(), expected.as_slice(), "{file}");
        seen.push(file.to_owned());
    }
    let rules: Vec<String> = conf_files(&repo("third_party/coreruleset/rules"))
        .iter()
        .map(|path| {
            path.file_name()
                .expect("a file name")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    for rule_file in rules {
        assert!(
            seen.contains(&rule_file),
            "{rule_file} is missing from the snapshot"
        );
    }
}

#[test]
fn the_other_crs_conf_files_parse() {
    // Plugins, their regression configs and the exclusion examples: not in the snapshot, but real CRS input.
    let mut files = conf_files(&repo("third_party/coreruleset/plugins"));
    files.extend(conf_files(&repo(
        "third_party/coreruleset/tests/regression/plugins",
    )));
    files.extend(
        [
            "REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf.example",
            "RESPONSE-999-EXCLUSION-RULES-AFTER-CRS.conf.example",
        ]
        .map(|name| repo("third_party/coreruleset/rules").join(name)),
    );
    assert!(files.len() > 2, "the plugin and example files are found");
    for path in files {
        parse_file(&path).unwrap_or_else(|error| panic!("{error}"));
    }
}

// What an unsupported feature reports (D2).

#[test]
fn an_unsupported_directive_names_itself_its_file_and_its_line() {
    let found = unsupported("SecRuleEngine On\n\nSecGeoLookupDb /tmp/geo.db\n");
    assert_eq!(
        found,
        (
            "directive SecGeoLookupDb".to_owned(),
            "test.conf".to_owned(),
            3
        )
    );
}

#[test]
fn an_unsupported_operator_names_itself_its_file_and_its_line() {
    let found = unsupported(
        "# a comment\nSecRule REMOTE_ADDR \"@rbl sbl.spamhaus.org\" \"id:1,phase:1,pass\"\n",
    );
    assert_eq!(
        found,
        ("operator @rbl".to_owned(), "test.conf".to_owned(), 2)
    );
}

#[test]
fn an_unsupported_action_names_itself_its_file_and_its_line() {
    let found = unsupported("SecAction \"id:1,phase:1,pass,\\\n  exec:/bin/true\"\n");
    assert_eq!(found, ("action exec".to_owned(), "test.conf".to_owned(), 1));
}

#[test]
fn an_unknown_variable_names_itself_its_file_and_its_line() {
    let found = unsupported("\nSecRule NO_SUCH_VARIABLE \"@eq 1\" \"id:1,phase:1,pass\"\n");
    assert_eq!(
        found,
        (
            "variable NO_SUCH_VARIABLE".to_owned(),
            "test.conf".to_owned(),
            2
        )
    );
}

#[test]
fn an_unknown_variable_in_a_macro_is_reported() {
    let found = unsupported("SecAction \"id:1,phase:1,pass,msg:'%{no_such.key}'\"\n");
    assert_eq!(found.0, "variable no_such");
}

#[test]
fn what_the_profile_leaves_out_is_refused() {
    for (text, feature) in [
        (
            "SecRule ARGS \"@geoLookup\" \"id:1,phase:1,pass\"",
            "operator @geoLookup",
        ),
        (
            "SecRule ARGS \"@eq 1\" \"id:1,phase:1,pass,t:md5\"",
            "transformation md5",
        ),
        (
            "SecAction \"id:1,phase:1,pass,setvar:ip.x=1\"",
            "setvar collection ip",
        ),
        (
            "SecAction \"id:1,phase:1,pass,ctl:hashEngine=On\"",
            "ctl hashEngine",
        ),
        (
            // No CRS rule uses it (D64).
            "SecAction \"id:1,phase:1,pass,ctl:ruleRemoveByMsg=x\"",
            "ctl ruleRemoveByMsg",
        ),
        (
            "SecRule XML:/foo/bar \"@eq 1\" \"id:1,phase:1,pass\"",
            "XML selector /foo/bar",
        ),
        (
            "SecUnicodeMapFile unicode.mapping 20127",
            "directive SecUnicodeMapFile",
        ),
    ] {
        assert_eq!(unsupported(text).0, feature, "{text}");
    }
}

// What malformed text reports.

#[test]
fn malformed_text_is_a_syntax_error_with_its_line() {
    for (text, line) in [
        ("SecRule ARGS @eq 1 \"id:1\"", 1),
        ("\nSecRule ARGS \"@eq 1 \"id:1\"", 2),
        ("SecRule ARGS \"@eq 1\" id:1", 1),
        ("SecAction \"id:1,msg:'open\"", 1),
        ("SecAction \"id:abc\"", 1),
        ("SecAction \"id\"", 1),
        ("SecAction \"pass:1\"", 1),
        ("SecAction \"id:1,msg:'%{tx.x'\"", 1),
        ("SecRule REQUEST_METHOD:x \"@eq 1\"", 1),
        ("SecRuleEngine Maybe", 1),
        ("SecMarker", 1),
        ("SecRuleRemoveById 5-3", 1),
    ] {
        assert_eq!(syntax(text).1, line, "{text}");
    }
}

#[test]
fn text_that_is_not_utf8_is_reported_at_its_line() {
    let result = parse(
        &[Source {
            name: "bin.conf",
            text: b"SecRuleEngine On\n\xff\n",
        }],
        &Files(BTreeMap::new()),
    );
    assert!(
        matches!(&result, Err(CompileError::Syntax { file, line: 2, .. }) if file == "bin.conf"),
        "{result:?}"
    );
    let error = result.expect_err("not UTF-8");
    assert_eq!(error.to_string(), "bin.conf:2: not valid UTF-8");
}

#[test]
fn an_empty_entry_in_a_variable_list_is_a_syntax_error() {
    for text in [
        "SecRule ARGS||ARGS \"@eq 1\" \"id:1\"",
        "SecRule ARGS| \"@eq 1\" \"id:1\"",
        "SecRule |ARGS \"@eq 1\" \"id:1\"",
        "SecRule ! \"@eq 1\" \"id:1\"",
        "SecRule :x \"@eq 1\" \"id:1\"",
        "SecRuleUpdateTargetById 1 \"ARGS|\"",
    ] {
        let (reason, line) = syntax(text);
        assert_eq!(line, 1, "{text}");
        assert!(
            reason.contains("variable"),
            "{text}: {reason} does not say what is empty"
        );
    }
}

#[test]
fn the_error_reads_file_line_and_feature() {
    let error = load("SecGeoLookupDb x").expect_err("unsupported");
    assert_eq!(
        error.to_string(),
        "test.conf:1: unsupported feature directive SecGeoLookupDb"
    );
}

// Rules.

#[test]
fn a_rule_splits_into_variables_operator_and_actions() {
    let rule = only_rule(
        "SecRule REQUEST_HEADERS:User-Agent|!ARGS:/^x|y$/|&TX:score \"!@streq %{tx.expected}\" \\\n    \"id:'200000', phase:1,t:none,t:lowercase,pass\"\n",
    );
    let modes: Vec<_> = rule
        .variables
        .iter()
        .map(|v| (v.mode, v.variable, v.selector.clone()))
        .collect();
    assert_eq!(
        modes,
        [
            (
                Mode::Values,
                Variable::RequestHeaders,
                Some(Selector::Key("User-Agent".to_owned()))
            ),
            (
                Mode::Exclude,
                Variable::Args,
                Some(Selector::Regex("^x|y$".to_owned()))
            ),
            (
                Mode::Count,
                Variable::Tx,
                Some(Selector::Key("score".to_owned()))
            ),
        ]
    );
    assert!(rule.operator.negated);
    let Operator::Streq(operand) = &rule.operator.operator else {
        panic!("{:?}", rule.operator)
    };
    assert_eq!(
        operand.segments,
        [Segment::Macro(Macro {
            variable: Variable::Tx,
            key: Some("expected".to_owned())
        })]
    );
    assert_eq!(
        rule.actions,
        [
            Action::Id(RuleId(200_000)),
            Action::Phase(super::action::RulePhase::RequestHeaders),
            Action::Transform(Transformation::None),
            Action::Transform(Transformation::Lowercase),
            Action::Pass,
        ]
    );
}

#[test]
fn an_operator_with_no_at_is_a_regular_expression() {
    let rule = only_rule("SecRule ARGS \"^(?:application|text)/xml\" \"id:1\"");
    assert_eq!(
        rule.operator.operator,
        Operator::Rx("^(?:application|text)/xml".to_owned())
    );
    let rule = only_rule("SecRule ARGS \"!^foo\" \"id:1\"");
    assert!(rule.operator.negated);
    assert_eq!(rule.operator.operator, Operator::Rx("^foo".to_owned()));
}

#[test]
fn an_escaped_quote_in_the_operator_is_unescaped_and_other_backslashes_stay() {
    let rule = only_rule(r#"SecRule ARGS "@rx \"\d+\\" "id:1""#);
    assert_eq!(rule.operator.operator, Operator::Rx(r#""\d+\\"#.to_owned()));
}

#[test]
fn a_rule_without_actions_is_allowed() {
    assert_eq!(only_rule("SecRule ARGS \"@eq 1\"").actions.len(), 0);
}

#[test]
fn macros_become_segments_in_messages_and_setvar() {
    let rule = only_rule(
        "SecRule ARGS \"@rx x\" \"id:1,msg:'Found %{MATCHED_VAR_NAME}: %{matched_var}',setvar:'tx.%{tx.name}_score=+%{tx.critical_anomaly_score}'\"",
    );
    let [_, Action::Msg(msg), Action::SetVar(set_var)] = rule.actions.as_slice() else {
        panic!("{:?}", rule.actions)
    };
    assert_eq!(
        msg.segments,
        [
            Segment::Literal("Found ".to_owned()),
            Segment::Macro(Macro {
                variable: Variable::MatchedVarName,
                key: None
            }),
            Segment::Literal(": ".to_owned()),
            Segment::Macro(Macro {
                variable: Variable::MatchedVar,
                key: None
            }),
        ]
    );
    assert_eq!(set_var.key.segments.len(), 2);
    assert!(matches!(set_var.operation, SetVarOperation::Add(_)));
}

/// `coraza v3.9.0:internal/actions/setvar.go:132-143` (`isRelativeChange`): the text decides whether a `setvar` is
/// arithmetic: a sign followed by nothing, a macro, or an integer before any macro.
#[test]
fn a_setvar_is_arithmetic_when_its_text_says_so() {
    let rows = [
        ("+5", Some(false)),
        ("-5", Some(true)),
        ("+", Some(false)),
        ("+%{tx.a}", Some(false)),
        ("-5%{tx.a}", Some(true)),
        ("--5", Some(true)),
        ("+abc", None),
        ("-5x%{tx.a}", None),
        ("+ 5", None),
        ("+99999999999999999999", None),
        ("%{tx.a}", None),
    ];
    for (value, want) in rows {
        let rule = only_rule(&format!(
            "SecRule ARGS \"@rx x\" \"id:1,setvar:tx.a={value}\""
        ));
        let [_, Action::SetVar(set_var)] = rule.actions.as_slice() else {
            panic!("{:?}", rule.actions)
        };
        let got = match &set_var.operation {
            SetVarOperation::Add(_) => Some(false),
            SetVarOperation::Subtract(_) => Some(true),
            SetVarOperation::Set(_) => None,
            SetVarOperation::Delete => panic!("{value}"),
        };
        assert_eq!(got, want, "{value}");
    }
}

#[test]
fn a_continuation_may_end_inside_a_quoted_value() {
    let rule = only_rule("SecRule ARGS \"@eq 1\" \"id:1,logdata:'A=%{tx.a}, \\\n    B=%{tx.b}'\"");
    let Some(Action::LogData(data)) = rule.actions.get(1) else {
        panic!("{:?}", rule.actions)
    };
    assert_eq!(
        data.segments,
        [
            Segment::Literal("A=".to_owned()),
            Segment::Macro(Macro {
                variable: Variable::Tx,
                key: Some("a".to_owned())
            }),
            Segment::Literal(", B=".to_owned()),
            Segment::Macro(Macro {
                variable: Variable::Tx,
                key: Some("b".to_owned())
            }),
        ]
    );
}

#[test]
fn a_comma_inside_quotes_does_not_split_the_actions() {
    let rule = only_rule("SecRule ARGS \"@eq 1\" \"id:1,msg:'a,b',pass\"");
    let [Action::Id(_), Action::Msg(msg), Action::Pass] = rule.actions.as_slice() else {
        panic!("{:?}", rule.actions)
    };
    assert_eq!(msg.segments, [Segment::Literal("a,b".to_owned())]);
}

#[test]
fn an_escaped_quote_inside_a_value_does_not_close_it_and_is_resolved() {
    let rule = only_rule("SecRule ARGS \"@eq 1\" \"id:1,msg:'it\\'s, ok',pass\"");
    let [Action::Id(_), Action::Msg(msg), Action::Pass] = rule.actions.as_slice() else {
        panic!("{:?}", rule.actions)
    };
    assert_eq!(msg.segments, [Segment::Literal("it's, ok".to_owned())]);
}

#[test]
fn chain_skip_after_and_markers_are_kept_unresolved() {
    let found = directives(
        "SecRule ARGS \"@eq 1\" \"id:1,chain,skipAfter:END\"\nSecRule ARGS_NAMES \"@eq 1\" \"t:none\"\nSecMarker \"END\"\n",
    );
    let [
        Directive::Rule(head),
        Directive::Rule(link),
        Directive::Marker(marker),
    ] = found.as_slice()
    else {
        panic!("{found:?}")
    };
    assert!(head.actions.contains(&Action::Chain));
    assert!(head.actions.contains(&Action::SkipAfter("END".to_owned())));
    assert_eq!(link.actions, [Action::Transform(Transformation::None)]);
    assert_eq!(marker, "END");
}

#[test]
fn ctl_takes_the_exclusion_forms() {
    let found = directives(
        "SecAction \"id:1,ctl:ruleRemoveById=1000-1099,ctl:ruleRemoveByTag=attack-sqli,ctl:ruleEngine=DetectionOnly,ctl:requestBodyProcessor=JSON,ctl:ruleRemoveTargetById=942100;ARGS:/^json\\.\\d+$/,ctl:ruleRemoveTargetByTag=OWASP_CRS;ARGS:x\"",
    );
    let [Directive::Action(actions)] = found.as_slice() else {
        panic!("{found:?}")
    };
    assert_eq!(
        actions,
        &[
            Action::Id(RuleId(1)),
            Action::Ctl(Ctl::RuleRemoveById(IdRange {
                start: RuleId(1000),
                end: RuleId(1099)
            })),
            Action::Ctl(Ctl::RuleRemoveByTag("attack-sqli".to_owned())),
            Action::Ctl(Ctl::RuleEngine(RuleEngine::DetectionOnly)),
            Action::Ctl(Ctl::RequestBodyProcessor("JSON".to_owned())),
            Action::Ctl(Ctl::RuleRemoveTargetById {
                ids: IdRange {
                    start: RuleId(942_100),
                    end: RuleId(942_100)
                },
                target: VariableRef {
                    mode: Mode::Values,
                    variable: Variable::Args,
                    selector: Some(Selector::Regex("^json\\.\\d+$".to_owned())),
                }
            }),
            Action::Ctl(Ctl::RuleRemoveTargetByTag {
                tag: "OWASP_CRS".to_owned(),
                target: VariableRef {
                    mode: Mode::Values,
                    variable: Variable::Args,
                    selector: Some(Selector::Key("x".to_owned())),
                }
            }),
        ]
    );
}

#[test]
fn xml_takes_only_its_two_paths() {
    let rule = only_rule("SecRule XML:/*|XML://@* \"@eq 1\" \"id:1\"");
    let keys: Vec<_> = rule.variables.iter().map(|v| v.selector.clone()).collect();
    assert_eq!(
        keys,
        [
            Some(Selector::Key("/*".to_owned())),
            Some(Selector::Key("//@*".to_owned()))
        ]
    );
}

#[test]
fn an_xpath_ends_at_the_pipe_not_at_a_slash() {
    let rule = only_rule("SecRule XML:/*|ARGS:/^x/ \"@eq 1\" \"id:1\"");
    let found: Vec<_> = rule
        .variables
        .iter()
        .map(|v| (v.variable, v.selector.clone()))
        .collect();
    assert_eq!(
        found,
        [
            (Variable::Xml, Some(Selector::Key("/*".to_owned()))),
            (Variable::Args, Some(Selector::Regex("^x".to_owned()))),
        ]
    );
}

// Other directives.

#[test]
fn directive_keywords_ignore_case_and_the_exclusion_directives_parse() {
    let found = directives(
        "secruleremovebyid 1 5-9 \"11\"\nSecRuleRemoveByTag \"attack-sqli\"\nSecRuleUpdateTargetById 942100 \"!ARGS:foo|!REQUEST_COOKIES:/^c/\"\nSecRuleUpdateTargetByTag attack-xss \"!ARGS:bar\"\nSecRuleUpdateActionById 949110 \"t:none,pass\"\nSecDefaultAction \"phase:1,log,pass\"\n",
    );
    assert_eq!(found.len(), 6);
    let Directive::Exclusion(Exclusion::RemoveById(ids)) = &found[0] else {
        panic!("{:?}", found[0])
    };
    assert_eq!(ids.len(), 3);
    let Directive::Exclusion(Exclusion::UpdateTargetById { ids, targets }) = &found[2] else {
        panic!("{:?}", found[2])
    };
    assert_eq!((ids.len(), targets.len()), (1, 2));
    assert!(
        matches!(&found[3], Directive::Exclusion(Exclusion::UpdateTargetByTag { tag, .. }) if tag == "attack-xss")
    );
    assert!(
        matches!(&found[4], Directive::Exclusion(Exclusion::UpdateActionById { actions, .. }) if actions.len() == 2)
    );
    assert!(matches!(&found[5], Directive::DefaultAction(actions) if actions.len() == 3));
}

/// Coraza: an id is a number or `start-end`; `-5` is "invalid negative id" and `9-5` "invalid range"
/// (`directives.go:565-601`, `:1543-1623`, `:1732-1861`).
#[test]
fn exclusion_ids_are_numbers_or_ascending_ranges() {
    let found = directives("SecRuleRemoveById 7 100-200 5-5\n");
    let Directive::Exclusion(Exclusion::RemoveById(ids)) = &found[0] else {
        panic!("{:?}", found[0])
    };
    let spans: Vec<(u32, u32)> = ids.iter().map(|id| (id.start.0, id.end.0)).collect();
    assert_eq!(spans, [(7, 7), (100, 200), (5, 5)]);
    for text in [
        "SecRuleRemoveById -5",
        "SecRuleRemoveById 9-5",
        "SecRuleRemoveById abc",
        "SecRuleUpdateTargetById 9-5 \"ARGS:a\"",
        "SecRuleUpdateActionById -5 \"pass\"",
    ] {
        let result = load(&format!("{text}\n"));
        assert!(
            matches!(result, Err(CompileError::Syntax { line: 1, .. })),
            "{text}: {result:?}"
        );
    }
}

/// Coraza needs exactly a tag and targets for `SecRuleUpdateTargetByTag`, and ids and an argument for the `ById`
/// forms (`directives.go:1988-2013`, `:1543-1623`, `:1732-1861`).
#[test]
fn an_exclusion_with_a_missing_argument_is_a_syntax_error() {
    for text in [
        "SecRuleRemoveById",
        "SecRuleRemoveByTag",
        "SecRuleUpdateTargetById 100",
        "SecRuleUpdateActionById 100",
        "SecRuleUpdateTargetByTag attack-xss",
        "SecRuleUpdateTargetByTag attack-xss ARGS:a ARGS:b",
    ] {
        let result = load(&format!("{text}\n"));
        assert!(
            matches!(result, Err(CompileError::Syntax { line: 1, .. })),
            "{text}: {result:?}"
        );
    }
}

#[test]
fn the_engine_knobs_parse() {
    let found = directives(
        "SecRuleEngine DetectionOnly\nSecRequestBodyLimit 13107200\nSecResponseBodyMimeType text/plain text/html\nSecAuditLogRelevantStatus \"^(?:(5|4)(0|1)[0-9])$\"\nSecRxPreFilter Off\n",
    );
    assert_eq!(
        found[0],
        Directive::Setting(Setting::RuleEngine(RuleEngine::DetectionOnly))
    );
    assert_eq!(
        found[1],
        Directive::Setting(Setting::RequestBodyLimit(13_107_200))
    );
    for ignored in &found[2..] {
        assert_eq!(*ignored, Directive::Setting(Setting::Ignored));
    }
}

/// A setting the engine does not read still fails the load on a value the parser refuses (D5). A negative limit is
/// stricter than Coraza, which parses it with `strconv.ParseInt` and loads it (`coraza v3.9.0:internal/seclang/
/// directives.go:703`): refusing it fails closed (D2).
#[test]
fn an_ignored_setting_still_checks_its_value() {
    for text in [
        "SecAuditEngine maybe",
        "SecResponseBodyAccess maybe",
        "SecRxPreFilter maybe",
        "SecResponseBodyLimit -1",
        "SecRequestBodyInMemoryLimit abc",
        "SecResponseBodyLimitAction Maybe",
    ] {
        let result = load(&format!("{text}\n"));
        assert!(
            matches!(result, Err(CompileError::Syntax { line: 1, .. })),
            "{text}: {result:?}"
        );
    }
}

// Include.

#[test]
fn include_expands_through_the_resolver_in_place_and_names_the_included_file() {
    let nodes = load_with(
        "SecMarker before\nInclude \"plugins/*\"\nSecMarker after\n",
        &[
            ("plugins/a.conf", "SecMarker a\n"),
            ("plugins/b.conf", "\nSecMarker b\n"),
            ("other.conf", "SecMarker x\n"),
        ],
    )
    .expect("the includes resolve");
    let seen: Vec<_> = nodes
        .iter()
        .map(|node| {
            (
                &*node.source,
                node.line,
                matches!(&node.directive, Directive::Marker(name) if !name.is_empty()),
            )
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("test.conf", 1, true),
            ("plugins/a.conf", 1, true),
            ("plugins/b.conf", 2, true),
            ("test.conf", 3, true)
        ]
    );
}

/// A resolver whose `expand` answers in a fixed order that is not the lexical one.
struct Unsorted;

impl Resolver for Unsorted {
    fn expand(&self, _from: &str, _pattern: &str) -> Vec<String> {
        ["plugins/c.conf", "plugins/a.conf", "plugins/b.conf"]
            .map(str::to_owned)
            .to_vec()
    }

    fn resolve(&self, name: &str) -> Option<Vec<u8>> {
        let marker = name.strip_prefix("plugins/")?.strip_suffix(".conf")?;
        Some(format!("SecMarker {marker}\n").into_bytes())
    }
}

/// The resolver owns the order of a glob (`Resolver::expand`): the parser loads the files as `expand` lists them and
/// does not sort them.
#[test]
fn include_keeps_the_order_the_resolver_lists() {
    let nodes = parse(
        &[Source {
            name: "test.conf",
            text: b"Include plugins/*\n",
        }],
        &Unsorted,
    )
    .expect("the includes resolve");
    let seen: Vec<&str> = nodes.iter().map(|node| &*node.source).collect();
    assert_eq!(seen, ["plugins/c.conf", "plugins/a.conf", "plugins/b.conf"]);
}

#[test]
fn an_include_nobody_can_satisfy_is_reported() {
    let result = load("Include missing.conf\n");
    assert!(
        matches!(&result, Err(CompileError::Unresolved { path, line: 1, .. }) if path == "missing.conf"),
        "{result:?}"
    );
}

/// Coraza logs "empty glob result" and goes on (`parser.go:46-71`), so a deployment with no plugin loads.
#[test]
fn a_glob_that_matches_nothing_loads_nothing() {
    let nodes = load_with(
        "SecMarker a\nInclude none/*\nSecMarker b\n",
        &[("some.conf", "SecMarker x\n")],
    )
    .expect("an empty glob is not an error");
    assert_eq!(nodes.len(), 2);
}

#[test]
fn an_include_cycle_stops_at_the_limit() {
    let result = load_with(
        "Include loop.conf\n",
        &[("loop.conf", "Include loop.conf\n")],
    );
    assert!(
        matches!(result, Err(CompileError::Syntax { .. })),
        "{result:?}"
    );
}

#[test]
fn the_include_limit_counts_every_include_of_a_load() {
    let at = |count: usize| {
        let text = "Include a.conf\n".repeat(count);
        load_with(&text, &[("a.conf", "SecMarker m\n")])
    };
    assert_eq!(at(100).expect("the limit itself is allowed").len(), 100);
    let error = at(101).expect_err("one past the limit");
    assert!(
        matches!(&error, CompileError::Syntax { file, line: 101, .. } if file == "test.conf"),
        "{error:?}"
    );
    assert_eq!(error.to_string(), "test.conf:101: more than 100 includes");
}

#[test]
fn an_error_in_an_included_file_names_that_file() {
    let result = load_with(
        "Include bad.conf\n",
        &[("bad.conf", "\nSecGeoLookupDb x\n")],
    );
    assert!(
        matches!(&result, Err(CompileError::Unsupported { file, line: 2, .. }) if file == "bad.conf"),
        "{result:?}"
    );
}
