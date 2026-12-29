// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the audit record shows of an argument `audit_redact_args` hides (D151, D219), over the CRS at paranoia level 4
//! and `audit: verbose`. Each case sends a `password` whose value holds a marker, and the test fails on each field
//! of the record the marker is still read in.
//!
//! Two shapes stay out, as D151 records: a value a rule read through another variable, which is hidden only as a
//! `name=value` pair (rule 942134 copies it to `TX`), and the values of an XML body, which has no argument names.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

#[expect(dead_code, reason = "the tests use part of what they share")]
mod common;

use std::io::{self, Write};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use common::{config_text, request};
use foulwaf_runtime::{ConfigFile, Request, Runtime};

#[derive(Clone, Debug, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The CRS at paranoia level 4, detecting only, so that every rule that matches is in the record.
const DIRECTIVES: &str = "Include @coraza.conf-recommended\n\
     Include @crs-setup.conf.example\n\
     SecRuleEngine DetectionOnly\n\
     SecAction \"id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=4,\
     setvar:tx.detection_paranoia_level=4\"\n\
     Include @owasp_crs/*.conf\n";

fn form(id: &str, content_type: &str, body: &[u8]) -> Request {
    let mut request = request(id, "/login");
    request.method = b"POST".to_vec();
    request.headers.extend([
        (b"Content-Type".to_vec(), content_type.as_bytes().to_vec()),
        (
            b"Content-Length".to_vec(),
            body.len().to_string().into_bytes(),
        ),
    ]);
    request.body = body.to_vec();
    request
}

/// The rule D151's cost leaves a hidden value in: it copies the argument to `TX:942131_lhs` and logs that.
const READS_THROUGH_TX: &str = "[942134]";

/// Every string of `value` that holds `marker`, with the path of its field.
fn held(value: &serde_json::Value, path: &str, marker: &str, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(text) if text.contains(marker) => {
            if !path.contains(READS_THROUGH_TX) {
                out.push(format!("{path} = {text}"));
            }
        }
        serde_json::Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let id = item
                    .get("id")
                    .or_else(|| item.get("variable"))
                    .map_or_else(|| index.to_string(), ToString::to_string);
                held(item, &format!("{path}[{id}]"), marker, out);
            }
        }
        serde_json::Value::Object(fields) => {
            for (name, field) in fields {
                held(field, &format!("{path}.{name}"), marker, out);
            }
        }
        _ => {}
    }
}

/// The fields of the records of `cases` under the CRS that still hold the case's marker: `(case, field = value)`.
fn leaks(cases: Vec<(Request, &'static str)>) -> Vec<String> {
    leaks_under(DIRECTIVES, cases)
}

/// As `leaks`, under `directives`.
fn leaks_under(directives: &str, cases: Vec<(Request, &'static str)>) -> Vec<String> {
    let sink = Sink::default();
    let text = config_text("audit: verbose\n", directives);
    let file = ConfigFile::from_bytes("/nonexistent/foulwaf.yaml".into(), text.into_bytes())
        .expect("the config is valid");
    let runtime =
        Runtime::start_with_audit_sink(file, Box::new(sink.clone())).expect("the CRS compiles");
    let mut markers = Vec::new();
    for (request, marker) in cases {
        markers.push((request.id.clone(), marker));
        runtime
            .submit(request)
            .reply
            .recv_timeout(Duration::from_secs(60))
            .expect("a reply comes")
            .expect("the request is evaluated");
    }
    drop(runtime);
    let bytes = sink.0.lock().unwrap_or_else(PoisonError::into_inner);
    let mut out = Vec::new();
    for line in String::from_utf8_lossy(&bytes).lines() {
        let record: serde_json::Value = serde_json::from_str(line).expect("one JSON object");
        let id = record["id"].as_str().unwrap_or_default().to_owned();
        let Some((_, marker)) = markers.iter().find(|(case, _)| *case == id) else {
            continue;
        };
        let mut fields = Vec::new();
        held(&record, "", marker, &mut fields);
        out.extend(fields.into_iter().map(|field| format!("{id}: {field}")));
    }
    out
}

const URLENCODED: &str = "application/x-www-form-urlencoded";

/// The query of the URI: a `;` or a `?` in the value, which the engine keeps in the argument, and a name with a
/// percent-encoded letter or a `+`, which the engine decodes.
#[test]
fn the_uri_hides_a_hidden_argument() {
    let found = leaks(vec![
        (
            request("uri-plain", "/login?password=PLAINMARK"),
            "PLAINMARK",
        ),
        (
            request("uri-semicolon", "/login?password=abc;SEMIMARK"),
            "SEMIMARK",
        ),
        (
            request("uri-question", "/login?password=abc?QUESMARK"),
            "QUESMARK",
        ),
        (
            request("uri-encoded-name", "/login?p%61ssword=ENCMARK"),
            "ENCMARK",
        ),
        (
            request("uri-upper-name", "/login?PASSWORD=UPPERMARK"),
            "UPPERMARK",
        ),
        (
            request("uri-nested-name", "/login?user%5Bpassword%5D=NESTMARK"),
            "NESTMARK",
        ),
        (
            request("uri-second-question", "/login?a=b?password=SECONDMARK"),
            "SECONDMARK",
        ),
        // An attack beside the argument: the rules that read the whole URI match, and the record shows what they
        // read, decoded.
        (
            request(
                "uri-space",
                "/login?password=correct%20horse%20SPACEMARK&x=../../../etc/passwd",
            ),
            "SPACEMARK",
        ),
        (
            request(
                "uri-plus",
                "/login?password=correct+horse+PLUSMARK&x=%3Cscript%3Ealert(1)%3C/script%3E",
            ),
            "PLUSMARK",
        ),
        (
            request(
                "uri-ampersand",
                "/login?password=correct%26AMPMARK&x=../../../etc/passwd",
            ),
            "AMPMARK",
        ),
        (
            request(
                "uri-attack",
                "/login?password=URIATTMARK%3Cscript%3Ealert(1)%3C/script%3E",
            ),
            "URIATTMARK",
        ),
    ]);
    for leak in &found {
        println!("LEAK {leak}");
    }
    assert!(
        found.is_empty(),
        "{} fields show a hidden value",
        found.len()
    );
}

/// A form body: what a rule captured of the value (`%{TX.0}` in `logdata`), the value a transformation changed, and
/// the value read through another variable.
#[test]
fn a_body_argument_a_rule_matched_is_hidden() {
    let found = leaks(vec![
        (
            form("form-plain", URLENCODED, b"password=FORMMARK%3Cscript%3Ealert(1)%3C%2Fscript%3E"),
            "FORMMARK",
        ),
        // Special characters: 942430 to 942432 capture the run between them.
        (
            form("form-special", URLENCODED, b"password=Zq%24SPECMARK%24%24w%21%21%7B%7D%7B%7D%7B%7D%28%29"),
            "SPECMARK",
        ),
        // `&lt;script&gt;`: a transformation changes the value the operator reads.
        (
            form("form-entity", URLENCODED, b"password=ENTMARK%26lt%3Bscript%26gt%3Balert(1)"),
            "ENTMARK",
        ),
        (
            form("form-upper", URLENCODED, b"password=UPMARK%20UNION%20SELECT%20a%20FROM%20b"),
            "UPMARK",
        ),
        (
            form("form-semicolon", URLENCODED, b"password=abc;BSEMIMARK%3Cscript%3E"),
            "BSEMIMARK",
        ),
        (
            form("json", "application/json", br#"{"password":"JSONMARK<script>alert(1)</script>"}"#),
            "JSONMARK",
        ),
        (
            form("json-nested", "application/json", br#"{"user":{"password":["JNESTMARK' OR '1'='1"]}}"#),
            "JNESTMARK",
        ),
        (
            form(
                "multipart",
                "multipart/form-data; boundary=B",
                b"--B\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nMULTIMARK<script>alert(1)</script>\r\n--B--\r\n",
            ),
            "MULTIMARK",
        ),
    ]);
    for leak in &found {
        println!("LEAK {leak}");
    }
    assert!(
        found.is_empty(),
        "{} fields show a hidden value",
        found.len()
    );
}

/// Two chained rules of our own, detecting only: the first link reads the arguments, the second the value the first
/// matched, through `MATCHED_VAR` and through a `TX` capture.
const CHAINS: &str = "SecRuleEngine DetectionOnly\n\
     SecRule ARGS \"@rx MARK\" \"id:2,phase:2,pass,log,msg:'m',chain\"\n\
     SecRule MATCHED_VAR \"@rx .\"\n\
     SecRule ARGS \"@rx (CAP\\w+)\" \"id:3,phase:2,pass,log,msg:'m',capture,chain\"\n\
     SecRule TX:1 \"@rx .\"\n";

/// D219: a rule that matched a hidden argument shows no value of its matches, but those of the arguments that are
/// not hidden: a later link reads the value through `MATCHED_VAR` or a `TX` capture, whose key is not an argument's.
#[test]
fn a_chain_link_does_not_show_the_value_the_first_link_matched() {
    let found = leaks_under(
        CHAINS,
        vec![
            (
                request("chain-matched-var", "/l?password=CHAINMARK2"),
                "CHAINMARK2",
            ),
            (request("chain-capture", "/l?password=CAPMARK3"), "CAPMARK3"),
        ],
    );
    for leak in &found {
        println!("LEAK {leak}");
    }
    assert!(
        found.is_empty(),
        "{} fields show a hidden value",
        found.len()
    );
}

/// Three rules of our own, detecting only, that log what they read of the request: the URI after `t:urlDecodeUni`,
/// the urlencoded body after it, and the request line. None reads an argument, so each shows its text, minus the
/// hidden arguments it holds.
const READS_TEXTS: &str = "SecRuleEngine DetectionOnly\n\
     SecRequestBodyAccess On\n\
     SecRule REQUEST_URI \"@rx .\" \"id:4,phase:2,pass,log,t:urlDecodeUni,msg:'m',logdata:'%{MATCHED_VAR}'\"\n\
     SecRule REQUEST_BODY \"@rx .\" \"id:5,phase:2,pass,log,t:urlDecodeUni,msg:'m',logdata:'%{MATCHED_VAR}'\"\n\
     SecRule REQUEST_LINE \"@rx .\" \"id:6,phase:2,pass,log,msg:'m',logdata:'%{MATCHED_VAR}'\"\n";

/// D151, D219: a name runs from the last `&` or `=` before its `=` (from the first `?` in the URI) and holds what
/// else the engine keeps in it: a `;`, a `?`, a space, a decoded space or `;`.
#[test]
fn a_name_holding_a_delimiter_hides_its_value() {
    let found = leaks_under(
        READS_TEXTS,
        vec![
            (
                request("name-semicolon", "/l?pass;x=SEMIMARK4"),
                "SEMIMARK4",
            ),
            (request("name-question", "/l?token?=QMARK6"), "QMARK6"),
            (request("name-space", "/l?pass x=SPACEMARK"), "SPACEMARK"),
            (
                request("name-encoded-space", "/l?password%20x=SPACEMARK5&q=URIHIT"),
                "SPACEMARK5",
            ),
            (
                request("name-encoded-semicolon", "/l?password%3Bx=ENCSEMIMARK"),
                "ENCSEMIMARK",
            ),
            (
                form("name-body", URLENCODED, b"password%20x=BODYWS16&x=BODYHIT"),
                "BODYWS16",
            ),
        ],
    );
    for leak in &found {
        println!("LEAK {leak}");
    }
    assert!(
        found.is_empty(),
        "{} fields show a hidden value",
        found.len()
    );
}
