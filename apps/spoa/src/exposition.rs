//! The Prometheus protobuf exposition, decoded for the tests (D160): the fields of `io.prometheus.client` they read,
//! by the numbers of `client_model` `v0.6.3:io/prometheus/client/metrics.proto:22-155`. Test code, compiled into the
//! binary's tests and `tests/e2e.rs` by path.

use prost::Message;

/// `MetricType.HISTOGRAM` (`metrics.proto:37`).
pub(crate) const HISTOGRAM: i32 = 4;

/// `MetricFamily` (`metrics.proto:150-156`).
#[derive(Clone, PartialEq, Message)]
pub(crate) struct Family {
    #[prost(string, optional, tag = "1")]
    pub(crate) name: Option<String>,
    #[prost(int32, optional, tag = "3")]
    pub(crate) kind: Option<i32>,
    #[prost(message, repeated, tag = "4")]
    pub(crate) metric: Vec<Metric>,
}

/// `Metric` (`metrics.proto:140-148`).
#[derive(Clone, PartialEq, Message)]
pub(crate) struct Metric {
    #[prost(message, repeated, tag = "1")]
    pub(crate) label: Vec<Label>,
    #[prost(message, optional, tag = "7")]
    pub(crate) histogram: Option<Histogram>,
}

/// `LabelPair` (`metrics.proto:22-25`).
#[derive(Clone, PartialEq, Message)]
pub(crate) struct Label {
    #[prost(string, optional, tag = "1")]
    pub(crate) name: Option<String>,
    #[prost(string, optional, tag = "2")]
    pub(crate) value: Option<String>,
}

/// `Histogram` (`metrics.proto:70-114`): the count, the classic buckets and the native fields.
#[derive(Clone, PartialEq, Message)]
pub(crate) struct Histogram {
    #[prost(uint64, optional, tag = "1")]
    pub(crate) sample_count: Option<u64>,
    #[prost(message, repeated, tag = "3")]
    pub(crate) bucket: Vec<Bucket>,
    #[prost(sint32, optional, tag = "5")]
    pub(crate) schema: Option<i32>,
    #[prost(double, optional, tag = "6")]
    pub(crate) zero_threshold: Option<f64>,
    #[prost(message, repeated, tag = "12")]
    pub(crate) positive_span: Vec<Span>,
    #[prost(sint64, repeated, tag = "13")]
    pub(crate) positive_delta: Vec<i64>,
}

/// `Bucket` (`metrics.proto:116-121`), a classic bucket.
#[derive(Clone, PartialEq, Message)]
pub(crate) struct Bucket {
    #[prost(uint64, optional, tag = "1")]
    pub(crate) cumulative_count: Option<u64>,
}

/// `BucketSpan` (`metrics.proto:129-132`).
#[derive(Clone, PartialEq, Message)]
pub(crate) struct Span {
    #[prost(sint32, optional, tag = "1")]
    pub(crate) offset: Option<i32>,
    #[prost(uint32, optional, tag = "2")]
    pub(crate) length: Option<u32>,
}

impl Histogram {
    /// Whether Prometheus reads it as a native histogram: what `isNativeHistogram` checks
    /// (`prometheus v3.16.0:model/textparse/protobufparse.go:728-733`), less the zero count, and no classic bucket.
    pub(crate) fn is_native(&self) -> bool {
        self.bucket.is_empty()
            && (!self.positive_span.is_empty()
                || self.zero_threshold.is_some_and(|zero| zero > 0.0))
    }

    /// The observations in its positive buckets, the sum of the counts its deltas encode.
    pub(crate) fn positive_count(&self) -> i64 {
        self.positive_delta
            .iter()
            .scan(0, |count, delta| {
                *count += delta;
                Some(*count)
            })
            .sum()
    }
}

impl Metric {
    /// The value of its label `name`.
    pub(crate) fn label(&self, name: &str) -> Option<&str> {
        self.label
            .iter()
            .find(|label| label.name.as_deref() == Some(name))
            .and_then(|label| label.value.as_deref())
    }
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
pub(crate) fn family<'a>(families: &'a [Family], name: &str) -> Option<&'a Family> {
    families
        .iter()
        .find(|family| family.name.as_deref() == Some(name))
}
