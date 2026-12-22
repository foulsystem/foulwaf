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

/// What the oracle does when the body goes past `SecRequestBodyLimit` (`SecRequestBodyLimitAction`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitAction {
    /// Refuse the body with 413.
    Reject,
    /// Process what fits.
    ProcessPartial,
}

/// A POST with a body for [`Oracle::body`](crate::Oracle::body): Coraza's body intake and processors, no CRS.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BodyRequest {
    /// The headers as `(name, value)`, in wire order; `Content-Type` picks the processor.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The request body.
    pub body: Vec<u8>,
    /// `SecRequestBodyLimit` in bytes; `None` keeps the 13107200 of `coraza.conf-recommended`.
    pub limit: Option<usize>,
    /// `SecRequestBodyLimitAction`; `None` keeps `Reject`.
    pub action: Option<LimitAction>,
    /// Writes the body in two chunks, the first of this many bytes; `None`, or a value outside the body, writes it in
    /// one.
    pub split: Option<usize>,
    /// `SecArgumentsLimit`; `None` keeps the 1000 of Coraza's default.
    pub arguments_limit: Option<usize>,
    /// `SecRequestBodyJsonDepthLimit`; `None` keeps the 1024 of Coraza's default.
    pub json_depth_limit: Option<usize>,
    /// `SecRuleEngine DetectionOnly`, which makes both limit actions `ProcessPartial`; `false` keeps `On`.
    pub detection_only: bool,
}

impl BodyRequest {
    /// The request line the oracle reads.
    pub(crate) fn to_value(&self) -> Value {
        let headers: Vec<Value> = self
            .headers
            .iter()
            .map(|(name, value)| json!([b64(name), b64(value)]))
            .collect();
        let mut line = json!({ "op": "body", "headers": headers, "body": b64(&self.body) });
        if let Some(limit) = self.limit {
            line["limit"] = json!(limit);
        }
        if let Some(action) = self.action {
            line["action"] = json!(match action {
                LimitAction::Reject => "Reject",
                LimitAction::ProcessPartial => "ProcessPartial",
            });
        }
        if let Some(split) = self.split {
            line["split"] = json!(split);
        }
        if let Some(limit) = self.arguments_limit {
            line["arguments_limit"] = json!(limit);
        }
        if let Some(limit) = self.json_depth_limit {
            line["json_depth_limit"] = json!(limit);
        }
        if self.detection_only {
            line["detection_only"] = json!(true);
        }
        line
    }
}

/// What Coraza made of a [`BodyRequest`] once `ProcessRequestBody` ran.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field per flag Coraza sets, as the wire has them"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BodyOutcome {
    /// `REQBODY_PROCESSOR`; empty when none was chosen.
    pub processor: Vec<u8>,
    /// `ARGS_POST` as `(name, value)`. Coraza groups the values by lower-cased name, the names in the order they were
    /// first added and the values of one name in the order added (`internal/collections/map.go:34-35`, `:192-215`,
    /// `:234-251`); the `json` processor adds them in Go's map order, which is random
    /// (`internal/bodyprocessors/json.go:45-49`). Compare after a stable sort on the lower-cased name, which keeps the
    /// order of the values of one name.
    pub args_post: Vec<(Vec<u8>, Vec<u8>)>,
    /// The values of `XML://@*`, in order.
    pub xml_attributes: Vec<Vec<u8>>,
    /// The values of `XML:/*`, in order.
    pub xml_content: Vec<Vec<u8>>,
    /// `FILES` as `(key, value)`: the key is empty, the value is a file name.
    pub files: Vec<(Vec<u8>, Vec<u8>)>,
    /// The values of `FILES_NAMES`: the form name of each file part.
    pub files_names: Vec<Vec<u8>>,
    /// `FILES_COMBINED_SIZE`, as text.
    pub files_combined_size: Vec<u8>,
    /// `MULTIPART_PART_HEADERS` as `(form name, "Key: value")`. A part's headers come in Go's map order, which is
    /// random: compare them as a multiset.
    pub multipart_part_headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// `MULTIPART_STRICT_ERROR` is `1`.
    pub multipart_strict_error: bool,
    /// `MULTIPART_DUPLICATE_PART_HEADER` is `1`.
    pub multipart_duplicate_part_header: bool,
    /// `MULTIPART_INVALID_QUOTING` is `1`.
    pub multipart_invalid_quoting: bool,
    /// `REQUEST_BODY`.
    pub request_body: Vec<u8>,
    /// `REQUEST_BODY_LENGTH`, as text.
    pub request_body_length: Vec<u8>,
    /// `REQBODY_ERROR` is `1`.
    pub reqbody_error: bool,
    /// `REQBODY_ERROR_MSG`.
    pub reqbody_error_msg: Vec<u8>,
    /// `REQBODY_PROCESSOR_ERROR` is `1`.
    pub reqbody_processor_error: bool,
    /// `REQBODY_PROCESSOR_ERROR_MSG`: the bare message, without the processor's name in front.
    pub reqbody_processor_error_msg: Vec<u8>,
    /// `URLENCODED_ERROR` is `1`.
    pub urlencoded_error: bool,
    /// `ARGUMENTS_LIMIT_REACHED` is `1`.
    pub arguments_limit_reached: bool,
    /// `INBOUND_DATA_ERROR` is `1`.
    pub inbound_data_error: bool,
    /// The ids of the logged rules that matched (rules 200002 and 200005 read the flags above).
    pub matched_rules: Vec<u32>,
    /// Set only when the transaction was interrupted.
    pub interruption: Option<Interruption>,
}

/// The wire form of [`BodyOutcome`]: bytes are base64.
#[expect(
    clippy::struct_excessive_bools,
    reason = "one field per flag Coraza sets, as the wire has them"
)]
#[derive(Deserialize)]
pub(crate) struct BodyReply {
    processor: String,
    args_post: Vec<(String, String)>,
    xml_attributes: Vec<String>,
    xml_content: Vec<String>,
    files: Vec<(String, String)>,
    files_names: Vec<String>,
    files_combined_size: String,
    multipart_part_headers: Vec<(String, String)>,
    multipart_strict_error: bool,
    multipart_duplicate_part_header: bool,
    multipart_invalid_quoting: bool,
    request_body: String,
    request_body_length: String,
    reqbody_error: bool,
    reqbody_error_msg: String,
    reqbody_processor_error: bool,
    reqbody_processor_error_msg: String,
    urlencoded_error: bool,
    arguments_limit_reached: bool,
    inbound_data_error: bool,
    matched_rules: Vec<u32>,
    #[serde(default)]
    interruption: Option<Interruption>,
}

impl BodyReply {
    pub(crate) fn decode(self) -> Result<BodyOutcome, base64::DecodeError> {
        let pairs = |pairs: &[(String, String)]| {
            pairs
                .iter()
                .map(|(name, value)| Ok((unb64(name)?, unb64(value)?)))
                .collect::<Result<Vec<_>, base64::DecodeError>>()
        };
        let unb64_all = |values: &[String]| {
            values
                .iter()
                .map(|value| unb64(value))
                .collect::<Result<Vec<_>, base64::DecodeError>>()
        };
        Ok(BodyOutcome {
            processor: unb64(&self.processor)?,
            args_post: pairs(&self.args_post)?,
            xml_attributes: unb64_all(&self.xml_attributes)?,
            xml_content: unb64_all(&self.xml_content)?,
            files: pairs(&self.files)?,
            files_names: unb64_all(&self.files_names)?,
            files_combined_size: unb64(&self.files_combined_size)?,
            multipart_part_headers: pairs(&self.multipart_part_headers)?,
            multipart_strict_error: self.multipart_strict_error,
            multipart_duplicate_part_header: self.multipart_duplicate_part_header,
            multipart_invalid_quoting: self.multipart_invalid_quoting,
            request_body: unb64(&self.request_body)?,
            request_body_length: unb64(&self.request_body_length)?,
            reqbody_error: self.reqbody_error,
            reqbody_error_msg: unb64(&self.reqbody_error_msg)?,
            reqbody_processor_error: self.reqbody_processor_error,
            reqbody_processor_error_msg: unb64(&self.reqbody_processor_error_msg)?,
            urlencoded_error: self.urlencoded_error,
            arguments_limit_reached: self.arguments_limit_reached,
            inbound_data_error: self.inbound_data_error,
            matched_rules: self.matched_rules,
            interruption: self.interruption,
        })
    }
}

/// What one implementation of libinjection says of one input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Injection {
    /// SQL injection.
    pub sqli: bool,
    /// The `SQLi` fingerprint; empty unless `sqli`.
    pub fingerprint: Vec<u8>,
    /// Cross-site scripting.
    pub xss: bool,
}

/// The answers to [`Oracle::injection`](crate::Oracle::injection), one per input, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectionAnswers {
    /// Coraza's `@detectSQLi` (with `capture`, for `TX:0`) and `@detectXSS`, on `corazawaf/libinjection-go`.
    pub coraza: Vec<Injection>,
    /// C libinjection v4.0.3.
    pub c: Vec<Injection>,
}

/// The wire form of [`Injection`]: the fingerprint is base64.
#[derive(Deserialize)]
struct InjectionWire {
    sqli: bool,
    fingerprint: String,
    xss: bool,
}

impl InjectionWire {
    fn decode(self) -> Result<Injection, base64::DecodeError> {
        Ok(Injection {
            sqli: self.sqli,
            fingerprint: unb64(&self.fingerprint)?,
            xss: self.xss,
        })
    }
}

/// The wire form of [`InjectionAnswers`].
#[derive(Deserialize)]
pub(crate) struct InjectionReply {
    coraza: Vec<InjectionWire>,
    c: Vec<InjectionWire>,
}

impl InjectionReply {
    pub(crate) fn decode(self) -> Result<InjectionAnswers, base64::DecodeError> {
        Ok(InjectionAnswers {
            coraza: self
                .coraza
                .into_iter()
                .map(InjectionWire::decode)
                .collect::<Result<_, _>>()?,
            c: self
                .c
                .into_iter()
                .map(InjectionWire::decode)
                .collect::<Result<_, _>>()?,
        })
    }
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
    fn a_body_request_sends_limit_and_action_only_when_set() {
        let plain = BodyRequest {
            headers: vec![(b"Content-Type".to_vec(), b"x".to_vec())],
            body: b"a=1".to_vec(),
            ..BodyRequest::default()
        };
        assert_eq!(
            plain.to_value(),
            json!({"op": "body", "headers": [["Q29udGVudC1UeXBl", "eA=="]], "body": "YT0x"})
        );
        let limited = BodyRequest {
            limit: Some(16),
            action: Some(LimitAction::ProcessPartial),
            ..plain
        };
        let value = limited.to_value();
        assert_eq!(value["limit"], json!(16));
        assert_eq!(value["action"], json!("ProcessPartial"));
        assert!(value.get("split").is_none());
        let split = BodyRequest {
            split: Some(2),
            ..limited
        };
        assert_eq!(split.to_value()["split"], json!(2));
        assert!(split.to_value().get("arguments_limit").is_none());
        let counted = BodyRequest {
            arguments_limit: Some(3),
            json_depth_limit: Some(2),
            ..split
        };
        assert_eq!(counted.to_value()["arguments_limit"], json!(3));
        assert_eq!(counted.to_value()["json_depth_limit"], json!(2));
        assert!(counted.to_value().get("detection_only").is_none());
        let detection_only = BodyRequest {
            detection_only: true,
            ..counted
        };
        assert_eq!(detection_only.to_value()["detection_only"], json!(true));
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
