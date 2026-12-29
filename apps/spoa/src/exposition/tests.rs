// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

use foulwaf_engine::{Program, Resolver, Source};

use super::*;

struct NoIncludes;

impl Resolver for NoIncludes {
    fn resolve(&self, _: &str) -> Option<Vec<u8>> {
        None
    }
}

/// The costs of the rules of `directives`, none evaluated yet.
fn costs(directives: &str) -> Vec<RuleCost> {
    let source = Source {
        name: "rules.conf",
        text: directives.as_bytes(),
    };
    let program = Program::compile(&[source], &NoIncludes).expect("compiles");
    program.rule_profile().costs().collect()
}

fn rule_metrics() -> RuleMetrics {
    RuleMetrics::new(&[
        (
            Arc::from("main"),
            costs(
                "SecRule ARGS \"@streq a\" \"id:1,phase:2,pass\"\n\
                 SecRule ARGS \"@streq b\" \"id:2,phase:1,pass\"",
            ),
        ),
        (
            Arc::from("a\"b\\c\nd"),
            costs("SecRule ARGS \"@streq c\" \"id:7,phase:1,pass\""),
        ),
    ])
}

#[test]
fn the_text_has_each_rule_of_each_application_its_label_values_escaped() {
    assert_eq!(
        rule_metrics().text(),
        "# HELP foulwaf_rule_evaluation_seconds_total The time the evaluation of a rule took since the program \
         was loaded (D190).\n\
         # TYPE foulwaf_rule_evaluation_seconds_total counter\n\
         foulwaf_rule_evaluation_seconds_total{application=\"main\",rule_id=\"2\"} 0\n\
         foulwaf_rule_evaluation_seconds_total{application=\"main\",rule_id=\"1\"} 0\n\
         foulwaf_rule_evaluation_seconds_total{application=\"a\\\"b\\\\c\\nd\",rule_id=\"7\"} 0\n\
         # HELP foulwaf_rule_evaluations_total The evaluations of a rule since the program was loaded (D190).\n\
         # TYPE foulwaf_rule_evaluations_total counter\n\
         foulwaf_rule_evaluations_total{application=\"main\",rule_id=\"2\"} 0\n\
         foulwaf_rule_evaluations_total{application=\"main\",rule_id=\"1\"} 0\n\
         foulwaf_rule_evaluations_total{application=\"a\\\"b\\\\c\\nd\",rule_id=\"7\"} 0\n"
    );
}

#[test]
fn the_protobuf_is_the_same_families_as_delimited_messages() {
    let metrics = rule_metrics();
    let protobuf = metrics.protobuf();
    let mut bytes = protobuf.as_slice();
    let mut families = Vec::new();
    while !bytes.is_empty() {
        families.push(Family::decode_length_delimited(&mut bytes).expect("a MetricFamily"));
    }
    assert_eq!(families, metrics.0);

    let [seconds, evaluations] = metrics.0;
    for (family, name) in [
        (&seconds, "foulwaf_rule_evaluation_seconds_total"),
        (&evaluations, "foulwaf_rule_evaluations_total"),
    ] {
        assert_eq!(family.name.as_deref(), Some(name));
        assert!(
            family
                .help
                .as_deref()
                .is_some_and(|help| help.ends_with("(D190).")),
            "{family:?}"
        );
        assert_eq!(family.kind, Some(COUNTER));
        assert_eq!(family.metric.len(), 3);
        assert_eq!(
            family.metric[2].label,
            [label("application", "a\"b\\c\nd"), label("rule_id", "7")],
            "the protobuf exposition escapes nothing"
        );
        assert_eq!(family.metric[2].counter, Some(Counter { value: Some(0.0) }));
        assert_eq!(family.metric[2].histogram, None);
    }
}
