//! Rule operators: `@rx ^foo`, `!@eq 0`, a bare pattern.
//!
//! The split into name and operand follows `coraza 4e7f9751:internal/seclang/rule_parser.go:167-191` (`ParseOperator`;
//! behaviour only, D24): text with no `@` is `@rx`'s pattern and `!` negates (`:170-177`), the name ends at the
//! first space (`:181-183`) and loses its `@` or `!@` (`:185-191`). The operand is kept as text: patterns are compiled, lists split and
//! files read by the compiler.

use super::Fault;
use super::template::Template;

/// An operator and whether `!` negates it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OperatorCall {
    pub(crate) negated: bool,
    pub(crate) operator: Operator,
}

/// The 19 operators of the CRS profile (D2, D3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Operator {
    Rx(String),
    Pm(String),
    PmFromFile(String),
    IpMatch(String),
    ValidateByteRange(String),
    // The operators below take an operand that may hold macros.
    Eq(Template),
    Ge(Template),
    Gt(Template),
    Lt(Template),
    Within(Template),
    Streq(Template),
    BeginsWith(Template),
    EndsWith(Template),
    Contains(Template),
    UnconditionalMatch,
    DetectXss,
    DetectSqli,
    ValidateUtf8Encoding,
    ValidateUrlEncoding,
}

/// Parses the operator text of a rule, its quotes already removed.
///
/// Text with no `@` is a pattern for `@rx`, as in `ModSecurity`.
pub(super) fn parse(text: &str) -> Result<OperatorCall, Fault> {
    let (negated, body) = match text.strip_prefix('!') {
        Some(body) => (true, body),
        None => (false, text),
    };
    let operator = match body.strip_prefix('@') {
        None => Operator::Rx(body.trim().to_owned()),
        Some(spec) => {
            let (name, operand) = spec.split_once(char::is_whitespace).unwrap_or((spec, ""));
            named(name, operand.trim())?
        }
    };
    Ok(OperatorCall { negated, operator })
}

fn named(name: &str, operand: &str) -> Result<Operator, Fault> {
    let text = || operand.to_owned();
    let template = || Template::parse(operand);
    Ok(match name.to_ascii_lowercase().as_str() {
        "rx" => Operator::Rx(text()),
        "pm" => Operator::Pm(text()),
        "pmfromfile" => Operator::PmFromFile(text()),
        "ipmatch" => Operator::IpMatch(text()),
        "validatebyterange" => Operator::ValidateByteRange(text()),
        "eq" => Operator::Eq(template()?),
        "ge" => Operator::Ge(template()?),
        "gt" => Operator::Gt(template()?),
        "lt" => Operator::Lt(template()?),
        "within" => Operator::Within(template()?),
        "streq" => Operator::Streq(template()?),
        "beginswith" => Operator::BeginsWith(template()?),
        "endswith" => Operator::EndsWith(template()?),
        "contains" => Operator::Contains(template()?),
        "unconditionalmatch" => Operator::UnconditionalMatch,
        "detectxss" => Operator::DetectXss,
        "detectsqli" => Operator::DetectSqli,
        "validateutf8encoding" => Operator::ValidateUtf8Encoding,
        "validateurlencoding" => Operator::ValidateUrlEncoding,
        _ => return Err(Fault::unsupported("operator", &format!("@{name}"))),
    })
}
