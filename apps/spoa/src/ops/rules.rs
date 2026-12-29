// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `/debug/rules` (D190): the rules of an application that took the most time since its program was loaded, as the
//! runtime's rule profile counts them, as JSON. `GET /debug/rules?application=<name>&top=<count>`.

use hyper::StatusCode;

use super::{Answer, JSON};

/// The rules an answer lists when the query does not say.
pub const DEFAULT_TOP: usize = 20;

/// The most rules an answer lists: CRS has about 600.
pub const MAX_TOP: usize = 10_000;

/// What answers `/debug/rules`: the JSON document of the `top` costliest rules of the application named, or `None`
/// when no application has that name. [`RuleCosts::top_json`](foulwaf_runtime::RuleCosts::top_json) in the app.
pub type Rules = dyn Fn(&str, usize) -> Option<String> + Send + Sync;

/// The query of `/debug/rules`.
#[derive(Debug, PartialEq, Eq)]
pub struct Query {
    /// `application`, percent-decoded: required.
    pub application: String,
    /// `top`: from 1 to [`MAX_TOP`]; [`DEFAULT_TOP`] when absent.
    pub top: usize,
}

/// Why a query is refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum QueryError {
    /// No `application`.
    #[error("`application` is missing")]
    MissingApplication,
    /// A parameter given twice.
    #[error("`{0}` is given twice")]
    Repeated(&'static str),
    /// A `top` that is not a number in range.
    #[error("`top` is not a number from 1 to {MAX_TOP}")]
    Top,
    /// A parameter other than the two.
    #[error("the parameters are `application` and `top`")]
    Unknown,
    /// A `%` that two hexadecimal digits do not follow, or bytes that are not UTF-8 once decoded.
    #[error("`application` is not percent-encoded UTF-8")]
    Encoding,
}

impl Query {
    /// Reads `query`, the part of the request target after `?`: `&`-separated `key=value` pairs, the value of
    /// `application` percent-decoded (a `+` stays a `+`).
    ///
    /// # Errors
    ///
    /// A [`QueryError`] says what is wrong.
    pub fn parse(query: &str) -> Result<Self, QueryError> {
        let (mut application, mut top) = (None, None);
        for pair in query.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match key {
                "application" if application.is_some() => {
                    return Err(QueryError::Repeated("application"));
                }
                "application" => application = Some(decode(value)?),
                "top" if top.is_some() => return Err(QueryError::Repeated("top")),
                "top" => {
                    top = Some(
                        value
                            .parse()
                            .ok()
                            .filter(|top| (1..=MAX_TOP).contains(top))
                            .ok_or(QueryError::Top)?,
                    );
                }
                _ => return Err(QueryError::Unknown),
            }
        }
        Ok(Self {
            application: application.ok_or(QueryError::MissingApplication)?,
            top: top.unwrap_or(DEFAULT_TOP),
        })
    }
}

/// `value` with each `%XX` replaced by the byte it encodes.
fn decode(value: &str) -> Result<String, QueryError> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut rest = value.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        if byte == b'%' {
            let digit = |at: usize| after.get(at).copied().and_then(hex);
            let (Some(high), Some(low)) = (digit(0), digit(1)) else {
                return Err(QueryError::Encoding);
            };
            // Not `high << 4 | low`: its mutant `^` is the same value.
            bytes.push(high * 16 + low);
            rest = after.get(2..).unwrap_or_default();
        } else {
            bytes.push(byte);
            rest = after;
        }
    }
    String::from_utf8(bytes).map_err(|_| QueryError::Encoding)
}

/// The value of the hexadecimal digit `digit`, either case.
const fn hex(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

/// The answer of `/debug/rules?query`, from `rules`.
pub(super) fn answer(rules: &Rules, query: &str) -> Answer {
    match Query::parse(query) {
        Err(error) => Answer::text(StatusCode::BAD_REQUEST, &format!("{error}\n")),
        Ok(query) => match rules(&query.application, query.top) {
            Some(document) => Answer {
                status: StatusCode::OK,
                content_type: JSON,
                body: document.into_bytes(),
            },
            None => Answer::text(StatusCode::NOT_FOUND, "no such application\n"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(application: &str, top: usize) -> Query {
        Query {
            application: application.to_owned(),
            top,
        }
    }

    #[test]
    fn a_query_names_the_application_and_may_say_how_many_rules() {
        assert_eq!(
            Query::parse("application=main"),
            Ok(parsed("main", DEFAULT_TOP))
        );
        assert_eq!(
            Query::parse("top=5&application=main"),
            Ok(parsed("main", 5))
        );
        assert_eq!(
            Query::parse("&application=main&&top=1&"),
            Ok(parsed("main", 1))
        );
        assert_eq!(
            Query::parse(&format!("application=a&top={MAX_TOP}")),
            Ok(parsed("a", MAX_TOP))
        );
        assert_eq!(Query::parse("application="), Ok(parsed("", DEFAULT_TOP)));
        assert_eq!(Query::parse("application"), Ok(parsed("", DEFAULT_TOP)));
    }

    #[test]
    fn the_application_is_percent_decoded_and_nothing_else_is() {
        assert_eq!(
            Query::parse("application=a%20b%2fc%C3%A9"),
            Ok(parsed("a b/cé", DEFAULT_TOP))
        );
        assert_eq!(
            Query::parse("application=a+b"),
            Ok(parsed("a+b", DEFAULT_TOP))
        );
        assert_eq!(
            Query::parse("application=a%3db"),
            Ok(parsed("a=b", DEFAULT_TOP))
        );
        assert_eq!(
            Query::parse("application=a=b"),
            Ok(parsed("a=b", DEFAULT_TOP))
        );
        for bad in ["%", "%2", "%zz", "%2g", "%ff", "a%C3"] {
            assert_eq!(
                Query::parse(&format!("application={bad}")),
                Err(QueryError::Encoding),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_bad_query_says_what_is_wrong() {
        assert_eq!(Query::parse(""), Err(QueryError::MissingApplication));
        assert_eq!(Query::parse("top=3"), Err(QueryError::MissingApplication));
        assert_eq!(
            Query::parse("application=a&application=b"),
            Err(QueryError::Repeated("application"))
        );
        assert_eq!(
            Query::parse("application=a&top=1&top=2"),
            Err(QueryError::Repeated("top"))
        );
        let too_many = format!("top={}", MAX_TOP + 1);
        for top in ["top=0", "top=-1", "top=x", "top=", too_many.as_str()] {
            assert_eq!(
                Query::parse(&format!("application=a&{top}")),
                Err(QueryError::Top),
                "{top}"
            );
        }
        assert_eq!(
            Query::parse("application=a&bogus=1"),
            Err(QueryError::Unknown)
        );
        assert_eq!(Query::parse("Application=a"), Err(QueryError::Unknown));
    }

    #[test]
    fn the_answer_is_the_document_a_400_or_a_404() {
        let rules = |application: &str, top: usize| {
            (application == "main").then(|| format!("{{\"top\":{top}}}"))
        };
        let ok = answer(&rules, "application=main&top=3");
        assert_eq!(
            (ok.status, ok.content_type, ok.body.as_slice()),
            (StatusCode::OK, JSON, &b"{\"top\":3}"[..])
        );
        let unknown = answer(&rules, "application=other");
        assert_eq!(
            (unknown.status, unknown.body.as_slice()),
            (StatusCode::NOT_FOUND, &b"no such application\n"[..])
        );
        let bad = answer(&rules, "top=3");
        assert_eq!(
            (bad.status, bad.body.as_slice()),
            (StatusCode::BAD_REQUEST, &b"`application` is missing\n"[..])
        );
    }
}
