// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The Prometheus exposition of what the exporter does not record: the rule metrics (D190), in the text and the
//! protobuf expositions alike (D191).
//!
//! The messages are those of `io.prometheus.client`, by the numbers of `client_model`
//! `v0.6.3:io/prometheus/client/metrics.proto:22-156`, with the fields foulwaf writes and those its tests read of the
//! exporter's scrapes (D160).

use std::fmt::Write as _;
use std::sync::Arc;

use foulwaf_engine::RuleCost;
use prost::Message;

/// `MetricType.COUNTER` (`metrics.proto:29`).
pub const COUNTER: i32 = 0;
/// `MetricType.HISTOGRAM` (`metrics.proto:37`).
pub const HISTOGRAM: i32 = 4;

/// `MetricFamily` (`metrics.proto:150-156`).
#[derive(Clone, PartialEq, Message)]
pub struct Family {
    /// `name`.
    #[prost(string, optional, tag = "1")]
    pub name: Option<String>,
    /// `help`.
    #[prost(string, optional, tag = "2")]
    pub help: Option<String>,
    /// `type`, a `MetricType`.
    #[prost(int32, optional, tag = "3")]
    pub kind: Option<i32>,
    /// `metric`.
    #[prost(message, repeated, tag = "4")]
    pub metric: Vec<Metric>,
}

/// `Metric` (`metrics.proto:140-148`).
#[derive(Clone, PartialEq, Message)]
pub struct Metric {
    /// `label`.
    #[prost(message, repeated, tag = "1")]
    pub label: Vec<Label>,
    /// `counter`.
    #[prost(message, optional, tag = "3")]
    pub counter: Option<Counter>,
    /// `histogram`.
    #[prost(message, optional, tag = "7")]
    pub histogram: Option<Histogram>,
}

/// `LabelPair` (`metrics.proto:22-25`).
#[derive(Clone, PartialEq, Message)]
pub struct Label {
    /// `name`.
    #[prost(string, optional, tag = "1")]
    pub name: Option<String>,
    /// `value`.
    #[prost(string, optional, tag = "2")]
    pub value: Option<String>,
}

/// `Counter` (`metrics.proto:46-51`): the value.
#[derive(Clone, PartialEq, Message)]
pub struct Counter {
    /// `value`.
    #[prost(double, optional, tag = "1")]
    pub value: Option<f64>,
}

/// `Histogram` (`metrics.proto:70-114`): the count, the classic buckets and the native fields.
#[derive(Clone, PartialEq, Message)]
pub struct Histogram {
    /// `sample_count`.
    #[prost(uint64, optional, tag = "1")]
    pub sample_count: Option<u64>,
    /// `bucket`, the classic buckets.
    #[prost(message, repeated, tag = "3")]
    pub bucket: Vec<Bucket>,
    /// `schema`.
    #[prost(sint32, optional, tag = "5")]
    pub schema: Option<i32>,
    /// `zero_threshold`.
    #[prost(double, optional, tag = "6")]
    pub zero_threshold: Option<f64>,
    /// `positive_span`.
    #[prost(message, repeated, tag = "12")]
    pub positive_span: Vec<Span>,
    /// `positive_delta`.
    #[prost(sint64, repeated, tag = "13")]
    pub positive_delta: Vec<i64>,
}

/// `Bucket` (`metrics.proto:116-121`), a classic bucket.
#[derive(Clone, PartialEq, Message)]
pub struct Bucket {
    /// `cumulative_count`.
    #[prost(uint64, optional, tag = "1")]
    pub cumulative_count: Option<u64>,
}

/// `BucketSpan` (`metrics.proto:129-132`).
#[derive(Clone, PartialEq, Message)]
pub struct Span {
    /// `offset`.
    #[prost(sint32, optional, tag = "1")]
    pub offset: Option<i32>,
    /// `length`.
    #[prost(uint32, optional, tag = "2")]
    pub length: Option<u32>,
}

/// `foulwaf_rule_evaluation_seconds_total` and `foulwaf_rule_evaluations_total` (D190): two counter families, one
/// series each per rule, labelled `application` and `rule_id`. Both expositions render these families, so they carry
/// the same samples (D191).
#[derive(Clone, Debug, PartialEq)]
pub struct RuleMetrics([Family; 2]);

impl RuleMetrics {
    /// The families of `costs`, the cost of each rule of each application, in that order.
    #[must_use]
    pub fn new(costs: &[(Arc<str>, Vec<RuleCost>)]) -> Self {
        let family = |name: &str, help: &str, value: fn(&RuleCost) -> f64| Family {
            name: Some(name.to_owned()),
            help: Some(help.to_owned()),
            kind: Some(COUNTER),
            metric: costs
                .iter()
                .flat_map(|(application, costs)| {
                    costs.iter().map(move |cost| Metric {
                        label: vec![
                            label("application", application),
                            label("rule_id", &cost.rule_id.to_string()),
                        ],
                        counter: Some(Counter {
                            value: Some(value(cost)),
                        }),
                        histogram: None,
                    })
                })
                .collect(),
        };
        Self([
            family(
                "foulwaf_rule_evaluation_seconds_total",
                "The time the evaluation of a rule took since the program was loaded (D190).",
                |cost| cost.time.as_secs_f64(),
            ),
            family(
                "foulwaf_rule_evaluations_total",
                "The evaluations of a rule since the program was loaded (D190).",
                evaluations,
            ),
        ])
    }

    /// The families in Prometheus' text format 0.0.4: what a text scrape appends to the exporter's.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::new();
        for family in &self.0 {
            let name = family.name.as_deref().unwrap_or_default();
            let help = family.help.as_deref().unwrap_or_default();
            let _ = writeln!(text, "# HELP {name} {help}\n# TYPE {name} counter");
            for metric in &family.metric {
                let labels: Vec<String> = metric
                    .label
                    .iter()
                    .map(|label| {
                        format!(
                            "{}=\"{}\"",
                            label.name.as_deref().unwrap_or_default(),
                            escape(label.value.as_deref().unwrap_or_default())
                        )
                    })
                    .collect();
                let value = metric
                    .counter
                    .as_ref()
                    .and_then(|counter| counter.value)
                    .unwrap_or_default();
                let _ = writeln!(text, "{name}{{{}}} {value}", labels.join(","));
            }
        }
        text
    }

    /// The families as length-delimited `MetricFamily` messages: what a protobuf scrape appends to the exporter's,
    /// whose exposition is such messages end to end.
    #[must_use]
    pub fn protobuf(&self) -> Vec<u8> {
        self.0
            .iter()
            .flat_map(Message::encode_length_delimited_to_vec)
            .collect()
    }
}

/// The evaluations of `cost` as a counter's value, a double: exact up to 2^53.
#[expect(clippy::cast_precision_loss, reason = "a counter's value is a double")]
fn evaluations(cost: &RuleCost) -> f64 {
    cost.evaluations as f64
}

/// The label `name` set to `value`.
fn label(name: &str, value: &str) -> Label {
    Label {
        name: Some(name.to_owned()),
        value: Some(value.to_owned()),
    }
}

/// A label value in Prometheus' text format: `\`, `"` and line feeds escaped.
fn escape(value: &str) -> String {
    value
        .replace('\\', r"\\")
        .replace('"', r#"\""#)
        .replace('\n', r"\n")
}

#[cfg(test)]
mod tests;
