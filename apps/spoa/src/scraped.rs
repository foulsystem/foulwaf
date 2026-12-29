// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! A scrape in the Prometheus protobuf exposition, decoded for the tests (D160, D191) into the messages of
//! [`foulwaf_spoa::exposition`]. Test code, compiled into the binary's tests and `tests/e2e.rs` by path.

use foulwaf_spoa::exposition::{Family, Histogram, Metric};
use prost::Message;

/// Whether Prometheus reads `histogram` as a native histogram: what `isNativeHistogram` checks
/// (`prometheus v3.16.0:model/textparse/protobufparse.go:728-733`), less the zero count, and no classic bucket.
pub(crate) fn is_native(histogram: &Histogram) -> bool {
    histogram.bucket.is_empty()
        && (!histogram.positive_span.is_empty()
            || histogram.zero_threshold.is_some_and(|zero| zero > 0.0))
}

/// The observations in the positive buckets of `histogram`, the sum of the counts its deltas encode.
pub(crate) fn positive_count(histogram: &Histogram) -> i64 {
    histogram
        .positive_delta
        .iter()
        .scan(0, |count, delta| {
            *count += delta;
            Some(*count)
        })
        .sum()
}

/// The value of the label `name` of `metric`.
pub(crate) fn label<'metric>(metric: &'metric Metric, name: &str) -> Option<&'metric str> {
    metric
        .label
        .iter()
        .find(|label| label.name.as_deref() == Some(name))
        .and_then(|label| label.value.as_deref())
}

/// The families of a scrape: length-delimited `MetricFamily` messages, end to end.
///
/// # Panics
///
/// When `bytes` is not that.
pub(crate) fn decode(mut bytes: &[u8]) -> Vec<Family> {
    let mut families = Vec::new();
    while !bytes.is_empty() {
        families.push(Family::decode_length_delimited(&mut bytes).expect("a MetricFamily"));
    }
    families
}

/// The family named `name` in `families`.
pub(crate) fn family<'families>(
    families: &'families [Family],
    name: &str,
) -> Option<&'families Family> {
    families
        .iter()
        .find(|family| family.name.as_deref() == Some(name))
}

/// The samples of the counter families of `families` whose names start with `prefix`, as the text exposition writes
/// them: `name{label="value",…} value`, the label values unescaped.
pub(crate) fn counter_samples(families: &[Family], prefix: &str) -> Vec<String> {
    families
        .iter()
        .filter(|family| {
            family
                .name
                .as_deref()
                .is_some_and(|name| name.starts_with(prefix))
        })
        .flat_map(|family| {
            family.metric.iter().map(|metric| {
                let labels: Vec<String> = metric
                    .label
                    .iter()
                    .map(|label| {
                        format!(
                            "{}=\"{}\"",
                            label.name.as_deref().unwrap_or_default(),
                            label.value.as_deref().unwrap_or_default()
                        )
                    })
                    .collect();
                let value = metric.counter.as_ref().and_then(|counter| counter.value);
                format!(
                    "{}{{{}}} {}",
                    family.name.as_deref().unwrap_or_default(),
                    labels.join(","),
                    value.expect("a counter's value")
                )
            })
        })
        .collect()
}
