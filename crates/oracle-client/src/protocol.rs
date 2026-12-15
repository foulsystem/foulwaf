//! The wire types of the oracle protocol, described in `oracle/README.md`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Value, json};

/// A serialised HTTP request for [`Oracle::score`](crate::Oracle::score).
///
/// Every field is raw bytes: the oracle takes them as base64, so a mutated request (overlong UTF-8 in the URI, a
/// byte above 0x7f in a header) reaches Coraza unchanged (D42).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScoreRequest {
    /// The HTTP method.
    pub method: Vec<u8>,
    /// The request target, query string included.
    pub uri: Vec<u8>,
    /// The headers as `(name, value)`, in wire order; duplicates are allowed.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The request body.
    pub body: Vec<u8>,
    /// Whether the body is cut (D35). The oracle leaves a cut JSON body out of the comparison.
    pub truncated: bool,
}

impl ScoreRequest {
    /// The request line the oracle reads.
    pub(crate) fn to_value(&self) -> Value {
        let headers: Vec<Value> = self
            .headers
            .iter()
            .map(|(name, value)| json!([b64(name), b64(value)]))
            .collect();
        let mut line = json!({
            "op": "score",
            "method": b64(&self.method),
            "uri": b64(&self.uri),
            "headers": headers,
            "body": b64(&self.body),
        });
        if self.truncated {
            line["truncated"] = Value::Bool(true);
        }
        line
    }
}

/// The disruptive action that stopped the transaction.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Interruption {
    /// The id of the rule that interrupted.
    pub rule_id: u32,
    /// Coraza's action name, such as `deny`.
    pub action: String,
    /// The HTTP status of the interruption.
    pub status: u16,
}

/// Coraza's verdict on a [`ScoreRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Score {
    /// CRS's `tx.blocking_inbound_anomaly_score` after phase 2; 0 when no rule scored.
    pub inbound_score: i64,
    /// The ids of the matched rules that log, in match order, duplicates kept.
    pub matched_rules: Vec<u32>,
    /// Set only when the transaction was interrupted.
    #[serde(default)]
    pub interruption: Option<Interruption>,
}

/// Why the oracle could not serve a request (the `kind` of an error reply).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// The line is not a valid request: a bug of this client.
    BadRequest,
    /// Coraza has no transformation of that name.
    UnknownTransformation,
    /// The request is left out of the comparison by design (D35); skip it.
    Excluded,
    /// Score mode has no CRS directory.
    NotConfigured,
    /// Coraza itself failed.
    Coraza,
    /// An oracle bug.
    Internal,
}

/// The reply to a transformation.
#[derive(Deserialize)]
pub(crate) struct TransformReply {
    /// Base64 of the transformed bytes.
    pub(crate) output: String,
}

/// The reply to a request the oracle could not serve.
#[derive(Deserialize)]
pub(crate) struct ErrorReply {
    pub(crate) error: String,
    pub(crate) kind: ErrorKind,
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub(crate) fn unb64(text: &str) -> Result<Vec<u8>, base64::DecodeError> {
    STANDARD.decode(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_fields_are_base64_of_raw_bytes() {
        let request = ScoreRequest {
            method: b"GET".to_vec(),
            uri: b"/\xc0\xaf".to_vec(),
            headers: vec![(b"X-\xff".to_vec(), b"v\x00".to_vec())],
            body: Vec::new(),
            truncated: false,
        };
        assert_eq!(
            request.to_value(),
            json!({
                "op": "score",
                "method": "R0VU",
                "uri": "L8Cv",
                "headers": [["WC3/", "dgA="]],
                "body": "",
            })
        );
    }

    #[test]
    fn truncated_is_sent_only_when_set() {
        let request = ScoreRequest {
            truncated: true,
            ..ScoreRequest::default()
        };
        assert_eq!(request.to_value()["truncated"], Value::Bool(true));
    }
}
