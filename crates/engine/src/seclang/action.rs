// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Action lists: `id:942100,phase:2,t:none,setvar:'tx.score=+5',chain`.
//!
//! The list is split as `coraza v3.9.0:internal/seclang/rule_parser.go:736-825` does in `splitActions` (behaviour
//! only, D24): a `'` opens quotes and the next unescaped one closes them (`:757-787`), a backslash escapes the next
//! character (`:749-755`, `:776-779`), a `:` outside quotes ends the key (`:794-799`), a `,` outside them ends the
//! action (`:800-813`). Four differences, none of which a CRS rule meets (D53, D132): a `'` inside a value opens
//! quotes here, where v3.9.0 takes it as text (`:784-787`, `tag:O'Reilly`); an unclosed quote is an error here and a
//! warning there (`:689-694`); an action that follows a closing quote with no comma is not split off (`:762-772`);
//! and `\,` outside quotes does not end the action here, where it does there (`:776`). The parser keeps every action in
//! order and merges nothing: the last disruptive action wins, `SecDefaultAction` merges and `chain` folds in the
//! compiler (D9).

use std::num::NonZeroU16;

use super::Fault;
use super::ctl::Ctl;
use super::template::Template;
use super::value::{RuleId, action_value, number};

/// One action of a rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Id(RuleId),
    Phase(RulePhase),
    Msg(Template),
    LogData(Template),
    Severity(Severity),
    Tag(String),
    Ver(String),
    /// `t:none` is [`Transformation::None`]: it clears the list the compiler has built so far.
    Transform(Transformation),
    SetVar(SetVar),
    InitCol(InitCol),
    Ctl(Ctl),
    Status(NonZeroU16),
    /// The marker `skipAfter` jumps past; the compiler resolves it.
    SkipAfter(String),
    Chain,
    Capture,
    MultiMatch,
    Block,
    Pass,
    Deny,
    Log,
    NoLog,
    AuditLog,
    NoAuditLog,
}

/// The five `ModSecurity` phases (the public `Phase` names only those that run, D4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RulePhase {
    RequestHeaders,
    RequestBody,
    ResponseHeaders,
    ResponseBody,
    Logging,
}

/// `severity`, from `emergency` (0) to `debug` (7), the order it compares in. Public because a
/// [`MatchedRule`](crate::MatchedRule) carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// `emergency`, 0.
    Emergency,
    /// `alert`, 1.
    Alert,
    /// `critical`, 2.
    Critical,
    /// `error`, 3.
    Error,
    /// `warning`, 4.
    Warning,
    /// `notice`, 5.
    Notice,
    /// `info`, 6.
    Info,
    /// `debug`, 7.
    Debug,
}

/// The 20 transformations of the CRS profile, plus `none`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Transformation {
    None,
    Base64Decode,
    CmdLine,
    CompressWhitespace,
    CssDecode,
    EscapeSeqDecode,
    HexEncode,
    HtmlEntityDecode,
    JsDecode,
    Length,
    Lowercase,
    NormalizePath,
    NormalizePathWin,
    RemoveCommentsChar,
    RemoveNulls,
    RemoveWhitespace,
    ReplaceComments,
    Sha1,
    UrlDecodeUni,
    Utf8ToUnicode,
}

const TRANSFORMATIONS: &[(&str, Transformation)] = &[
    ("none", Transformation::None),
    ("base64decode", Transformation::Base64Decode),
    ("cmdline", Transformation::CmdLine),
    ("compresswhitespace", Transformation::CompressWhitespace),
    ("cssdecode", Transformation::CssDecode),
    ("escapeseqdecode", Transformation::EscapeSeqDecode),
    ("hexencode", Transformation::HexEncode),
    ("htmlentitydecode", Transformation::HtmlEntityDecode),
    ("jsdecode", Transformation::JsDecode),
    ("length", Transformation::Length),
    ("lowercase", Transformation::Lowercase),
    ("normalizepath", Transformation::NormalizePath),
    ("normalizepathwin", Transformation::NormalizePathWin),
    ("removecommentschar", Transformation::RemoveCommentsChar),
    ("removenulls", Transformation::RemoveNulls),
    ("removewhitespace", Transformation::RemoveWhitespace),
    ("replacecomments", Transformation::ReplaceComments),
    ("sha1", Transformation::Sha1),
    ("urldecodeuni", Transformation::UrlDecodeUni),
    ("utf8tounicode", Transformation::Utf8ToUnicode),
];

/// `setvar:'tx.name=value'`: D2 limits it to the `TX` collection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SetVar {
    pub(crate) key: Template,
    pub(crate) operation: SetVarOperation,
}

/// What `setvar` does to the variable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SetVarOperation {
    /// `tx.name=value`
    Set(Template),
    /// `tx.name=+value`
    Add(Template),
    /// `tx.name=-value`
    Subtract(Template),
    /// `!tx.name`
    Delete,
}

/// `initcol:ip=%{remote_addr}`: parsed, and an error when a transaction reaches it (D2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct InitCol {
    pub(crate) collection: String,
    pub(crate) key: Template,
}

/// Parses an action list, its quotes already removed. An empty text is an empty list.
pub(super) fn parse_list(text: &str) -> Result<Vec<Action>, Fault> {
    split(text)?
        .into_iter()
        .map(|(name, value)| action(name, value.as_deref()))
        .collect()
}

/// Cuts the list at the commas outside single quotes, and each action at its first colon.
fn split(text: &str) -> Result<Vec<(&str, Option<String>)>, Fault> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (at, c) in text.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '\'' {
            quoted = !quoted;
        } else if c == ',' && !quoted {
            items.extend(item(text.get(start..at)));
            start = at.saturating_add(1);
        }
    }
    if quoted {
        return Err(Fault::syntax(format!("unclosed quote in actions `{text}`")));
    }
    items.extend(item(text.get(start..)));
    Ok(items)
}

/// One action's name and value; `None` for the empty item a trailing comma leaves.
fn item(text: Option<&str>) -> Option<(&str, Option<String>)> {
    let text = text?.trim();
    if text.is_empty() {
        return None;
    }
    Some(match text.split_once(':') {
        Some((name, value)) => (name.trim(), Some(action_value(value))),
        None => (text, None),
    })
}

fn action(name: &str, value: Option<&str>) -> Result<Action, Fault> {
    let required = || value.ok_or_else(|| Fault::syntax(format!("action {name} needs a value")));
    let flag = |action| match value {
        None => Ok(action),
        Some(_) => Err(Fault::syntax(format!("action {name} takes no value"))),
    };
    match name.to_ascii_lowercase().as_str() {
        "id" => Ok(Action::Id(RuleId::parse(required()?)?)),
        "phase" => Ok(Action::Phase(phase(required()?)?)),
        "msg" => Ok(Action::Msg(Template::parse(required()?)?)),
        "logdata" => Ok(Action::LogData(Template::parse(required()?)?)),
        "severity" => Ok(Action::Severity(severity(required()?)?)),
        "tag" => Ok(Action::Tag(required()?.to_owned())),
        "ver" => Ok(Action::Ver(required()?.to_owned())),
        "t" => Ok(Action::Transform(transformation(required()?)?)),
        "setvar" => Ok(Action::SetVar(set_var(required()?)?)),
        "initcol" => Ok(Action::InitCol(init_col(required()?)?)),
        "ctl" => Ok(Action::Ctl(Ctl::parse(required()?)?)),
        "status" => Ok(Action::Status(number(required()?)?)),
        "skipafter" => Ok(Action::SkipAfter(required()?.to_owned())),
        "chain" => flag(Action::Chain),
        "capture" => flag(Action::Capture),
        "multimatch" => flag(Action::MultiMatch),
        "block" => flag(Action::Block),
        "pass" => flag(Action::Pass),
        "deny" => flag(Action::Deny),
        "log" => flag(Action::Log),
        "nolog" => flag(Action::NoLog),
        "auditlog" => flag(Action::AuditLog),
        "noauditlog" => flag(Action::NoAuditLog),
        _ => Err(Fault::unsupported("action", name)),
    }
}

fn phase(value: &str) -> Result<RulePhase, Fault> {
    match value.to_ascii_lowercase().as_str() {
        "1" => Ok(RulePhase::RequestHeaders),
        "2" | "request" => Ok(RulePhase::RequestBody),
        "3" => Ok(RulePhase::ResponseHeaders),
        "4" | "response" => Ok(RulePhase::ResponseBody),
        "5" | "logging" => Ok(RulePhase::Logging),
        _ => Err(Fault::syntax(format!("invalid phase `{value}`"))),
    }
}

fn severity(value: &str) -> Result<Severity, Fault> {
    match value.to_ascii_lowercase().as_str() {
        "0" | "emergency" => Ok(Severity::Emergency),
        "1" | "alert" => Ok(Severity::Alert),
        "2" | "critical" => Ok(Severity::Critical),
        "3" | "error" => Ok(Severity::Error),
        "4" | "warning" => Ok(Severity::Warning),
        "5" | "notice" => Ok(Severity::Notice),
        "6" | "info" => Ok(Severity::Info),
        "7" | "debug" => Ok(Severity::Debug),
        _ => Err(Fault::syntax(format!("invalid severity `{value}`"))),
    }
}

fn transformation(value: &str) -> Result<Transformation, Fault> {
    TRANSFORMATIONS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(value))
        .map(|(_, transformation)| *transformation)
        .ok_or_else(|| Fault::unsupported("transformation", value))
}

fn set_var(value: &str) -> Result<SetVar, Fault> {
    let (deleting, body) = match value.strip_prefix('!') {
        Some(body) => (true, body),
        None => (false, value),
    };
    let (target, assignment) = match body.split_once('=') {
        Some((target, assignment)) => (target, Some(assignment)),
        None => (body, None),
    };
    let Some((collection, key)) = target.split_once('.') else {
        return Err(Fault::syntax(format!(
            "setvar `{value}` has no collection and key"
        )));
    };
    if !collection.trim().eq_ignore_ascii_case("tx") {
        return Err(Fault::unsupported("setvar collection", collection.trim()));
    }
    let key = Template::parse(key.trim())?;
    let operation = match (deleting, assignment) {
        (true, None) => SetVarOperation::Delete,
        (false, Some(assignment)) => assign(assignment)?,
        _ => {
            return Err(Fault::syntax(format!(
                "setvar `{value}` needs `!` or `=`, not both or neither"
            )));
        }
    };
    Ok(SetVar { key, operation })
}

/// `isRelativeChange` (`coraza v3.9.0:internal/actions/setvar.go:132-143`): the text decides, not its expansion. A
/// sign followed by nothing, a macro, or an integer before any macro is arithmetic; any other value, `+abc` included,
/// is set as written.
fn assign(assignment: &str) -> Result<SetVarOperation, Fault> {
    let relative = |operand: &str| {
        let head = operand.split_once("%{").map_or(operand, |(head, _)| head);
        head.is_empty() || head.parse::<i64>().is_ok()
    };
    Ok(
        match (assignment.strip_prefix('+'), assignment.strip_prefix('-')) {
            (Some(add), _) if relative(add) => SetVarOperation::Add(Template::parse(add)?),
            (_, Some(subtract)) if relative(subtract) => {
                SetVarOperation::Subtract(Template::parse(subtract)?)
            }
            _ => SetVarOperation::Set(Template::parse(assignment)?),
        },
    )
}

fn init_col(value: &str) -> Result<InitCol, Fault> {
    let Some((collection, key)) = value.split_once('=') else {
        return Err(Fault::syntax(format!(
            "initcol `{value}` needs a collection and a key"
        )));
    };
    Ok(InitCol {
        collection: collection.trim().to_owned(),
        key: Template::parse(key)?,
    })
}
