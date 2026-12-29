// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Rule operators: `@rx ^foo`, `!@eq 0`, a bare pattern.
//!
//! The split into name and operand follows `coraza v3.9.0:internal/seclang/rule_parser.go:216-243` (`ParseOperator`;
//! behaviour only, D24): `!` negates and the blanks after it are dropped, text with no `@` is `@rx`'s pattern
//! (`:217-228`), the name ends at the first space and loses its `@` or `!@` (`:232-243`). The operand loses its
//! leading blanks, and its trailing ones unless the operator compares it as text (`:234-237`, `keepsTrailingBlank`,
//! `:204-212`). The operand is kept as text: patterns are compiled, lists split and files read by the compiler.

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
    let body = body.trim_start();
    let operator = match body.strip_prefix('@') {
        None => Operator::Rx(body.to_owned()),
        Some(spec) => {
            let (name, operand) = spec.split_once(char::is_whitespace).unwrap_or((spec, ""));
            named(name, operand.trim_start())?
        }
    };
    Ok(OperatorCall { negated, operator })
}

fn named(name: &str, operand: &str) -> Result<Operator, Fault> {
    // The operators that compare their operand as text keep its trailing blanks; the others lose them.
    let trimmed = operand.trim_end();
    let text = || trimmed.to_owned();
    let template = || Template::parse(trimmed);
    let as_text = || Template::parse(operand);
    Ok(match name.to_ascii_lowercase().as_str() {
        "rx" => Operator::Rx(operand.to_owned()),
        "pm" => Operator::Pm(text()),
        "pmfromfile" => Operator::PmFromFile(text()),
        "ipmatch" => Operator::IpMatch(text()),
        "validatebyterange" => Operator::ValidateByteRange(text()),
        "eq" => Operator::Eq(template()?),
        "ge" => Operator::Ge(template()?),
        "gt" => Operator::Gt(template()?),
        "lt" => Operator::Lt(template()?),
        "within" => Operator::Within(as_text()?),
        "streq" => Operator::Streq(as_text()?),
        "beginswith" => Operator::BeginsWith(as_text()?),
        "endswith" => Operator::EndsWith(as_text()?),
        "contains" => Operator::Contains(as_text()?),
        "unconditionalmatch" => Operator::UnconditionalMatch,
        "detectxss" => Operator::DetectXss,
        "detectsqli" => Operator::DetectSqli,
        "validateutf8encoding" => Operator::ValidateUtf8Encoding,
        "validateurlencoding" => Operator::ValidateUrlEncoding,
        _ => return Err(Fault::unsupported("operator", &format!("@{name}"))),
    })
}
