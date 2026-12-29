// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Small typed values the directives, actions and `ctl:` share.

use super::Fault;

/// A rule id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct RuleId(pub(crate) u32);

impl RuleId {
    pub(super) fn parse(text: &str) -> Result<Self, Fault> {
        text.trim()
            .parse()
            .map(Self)
            .map_err(|_| Fault::syntax(format!("invalid rule id `{text}`")))
    }
}

/// A rule id or an inclusive range of them: `942100` or `942100-942199`.
///
/// A start past the end is an error, as in `coraza v3.9.0:internal/seclang/directives.go:592-594` and
/// `internal/actions/ctl.go:505-522` (`parseRange`; behaviour only, D24).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct IdRange {
    pub(crate) start: RuleId,
    pub(crate) end: RuleId,
}

impl IdRange {
    pub(super) fn parse(text: &str) -> Result<Self, Fault> {
        let (start, end) = if let Some((start, end)) = text.split_once('-') {
            (RuleId::parse(start)?, RuleId::parse(end)?)
        } else {
            let id = RuleId::parse(text)?;
            (id, id)
        };
        if start > end {
            return Err(Fault::syntax(format!(
                "range `{text}` ends before it starts"
            )));
        }
        Ok(Self { start, end })
    }
}

/// `SecRuleEngine` and `ctl:ruleEngine`. Public because a [`Verdict`](crate::Verdict) carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleEngine {
    /// `On`: the rules run and their interruptions are enforced.
    On,
    /// `Off`: no rule runs.
    Off,
    /// `DetectionOnly`: the rules run and nothing is enforced.
    DetectionOnly,
}

impl RuleEngine {
    pub(super) fn parse(text: &str) -> Result<Self, Fault> {
        choice(
            text,
            "rule engine mode",
            &[
                ("on", Self::On),
                ("off", Self::Off),
                ("detectiononly", Self::DetectionOnly),
            ],
        )
    }
}

/// `SecAuditEngine` and `ctl:auditEngine`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuditEngine {
    On,
    Off,
    RelevantOnly,
}

impl AuditEngine {
    pub(super) fn parse(text: &str) -> Result<Self, Fault> {
        choice(
            text,
            "audit engine mode",
            &[
                ("on", Self::On),
                ("off", Self::Off),
                ("relevantonly", Self::RelevantOnly),
            ],
        )
    }
}

/// `SecRequestBodyLimitAction` and `SecResponseBodyLimitAction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LimitAction {
    Reject,
    ProcessPartial,
}

impl LimitAction {
    pub(super) fn parse(text: &str) -> Result<Self, Fault> {
        choice(
            text,
            "limit action",
            &[
                ("reject", Self::Reject),
                ("processpartial", Self::ProcessPartial),
            ],
        )
    }
}

/// Parses `On` or `Off`, whatever the case, as `coraza v3.9.0:internal/seclang/directives.go:2199-2209`
/// (`parseBoolean`) does.
pub(super) fn on_off(text: &str) -> Result<bool, Fault> {
    choice(text, "toggle", &[("on", true), ("off", false)])
}

/// Parses a decimal number.
pub(super) fn number<T: std::str::FromStr>(text: &str) -> Result<T, Fault> {
    text.trim()
        .parse()
        .map_err(|_| Fault::syntax(format!("invalid number `{text}`")))
}

/// Finds `text` among the lowercase `choices`, ignoring case.
fn choice<T: Copy>(text: &str, what: &str, choices: &[(&str, T)]) -> Result<T, Fault> {
    let wanted = text.trim();
    choices
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(wanted))
        .map(|(_, value)| *value)
        .ok_or_else(|| Fault::syntax(format!("invalid {what} `{text}`")))
}

/// Strips one pair of surrounding `"` or `'`, as `coraza v3.9.0:internal/strings/strings.go:64` (`MaybeRemoveQuotes`)
/// does.
pub(super) fn unquote(text: &str) -> &str {
    let text = text.trim();
    for quote in ['"', '\''] {
        if let Some(inner) = text
            .strip_prefix(quote)
            .and_then(|rest| rest.strip_suffix(quote))
        {
            return inner;
        }
    }
    text
}

/// An action's value as `coraza v3.9.0:internal/seclang/rule_parser.go:881-888` reads it: one pair of quotes removed,
/// then `\'` resolved inside single quotes and `\"` everywhere.
pub(super) fn action_value(text: &str) -> String {
    let text = text.trim();
    let value = match text
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
    {
        Some(inner) => inner.replace(r"\'", "'"),
        None => unquote(text).to_owned(),
    };
    unescape_double_quotes(&value)
}

/// Resolves each `\"` to `"`, as `coraza v3.9.0:internal/strings/strings.go:90-106` (`UnescapeQuotedString`) does.
pub(super) fn unescape_double_quotes(text: &str) -> String {
    text.replace(r#"\""#, "\"")
}
