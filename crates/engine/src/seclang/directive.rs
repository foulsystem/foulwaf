//! Directives: `SecRule`, `SecAction`, `SecMarker`, the exclusion directives and the engine knobs of D5.
//!
//! The rule line is cut as `coraza v3.9.0:internal/seclang/rule_parser.go:586-624` does (`parseActionOperator`:
//! variables up to the first space or tab, `:589`; a double-quoted operator, `:597-606`; optional double-quoted
//! actions, `:614-622`) with `cutQuotedString` (`:627-655`: a quote ends the operator unless an odd run of
//! backslashes precedes it). One difference no CRS rule meets: v3.9.0 refuses text after the first unescaped quote
//! that closes the actions (`:618-621`), where the actions here run to the last quote.
//!
//! The directive arguments follow `coraza v3.9.0:internal/seclang/directives.go` (behaviour only, D24):
//! `SecRuleRemoveById` `:565-601`, `SecRuleUpdateTargetById` `:1543-1661`, `SecRuleUpdateActionById` `:1732-1861`,
//! `SecRuleUpdateTargetByTag` `:1988-2013`, `SecDefaultAction` `:999-1007`, `SecMarker` `:113`, and `On`/`Off` as
//! `parseBoolean` reads it, `:2199-2209`.

use super::Fault;
use super::action::{self, Action};
use super::operator::{self, OperatorCall};
use super::value::{
    AuditEngine, IdRange, LimitAction, RuleEngine, number, on_off, unescape_double_quotes, unquote,
};
use super::variable::{self, VariableRef};

/// One directive, as written. `Include` is not here: the loader resolves it (see [`super::parse`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Directive {
    Rule(Rule),
    /// `SecAction`: a rule with no variable and no operator.
    Action(Vec<Action>),
    /// `SecMarker`: the name a `skipAfter` jumps to.
    Marker(String),
    /// `SecDefaultAction`: the compiler merges it into the rules of its phase.
    DefaultAction(Vec<Action>),
    ComponentSignature(String),
    /// `SecRuleRemove*` and `SecRuleUpdate*`: applied to the rules loaded before them.
    Exclusion(Exclusion),
    Setting(Setting),
}

/// An exclusion directive (D36, D54).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Exclusion {
    RemoveById(Vec<IdRange>),
    RemoveByTag(String),
    UpdateTargetById {
        ids: Vec<IdRange>,
        targets: Vec<VariableRef>,
    },
    UpdateTargetByTag {
        tag: String,
        targets: Vec<VariableRef>,
    },
    UpdateActionById {
        ids: Vec<IdRange>,
        actions: Vec<Action>,
    },
}

/// `SecRule VARIABLES "OPERATOR" "ACTIONS"`. A rule with `chain` is followed by its links; the compiler folds them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    pub(crate) variables: Vec<VariableRef>,
    pub(crate) operator: OperatorCall,
    pub(crate) actions: Vec<Action>,
}

/// The engine knobs of D5.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Setting {
    ArgumentsLimit(u32),
    AuditEngine(AuditEngine),
    AuditLogFormat(String),
    AuditLogParts(String),
    AuditLogRelevantStatus(String),
    AuditLogType(String),
    DataDir(String),
    RequestBodyAccess(bool),
    RequestBodyInMemoryLimit(u64),
    RequestBodyJsonDepthLimit(u32),
    RequestBodyLimit(u64),
    RequestBodyLimitAction(LimitAction),
    ResponseBodyAccess(bool),
    ResponseBodyJsonDepthLimit(u32),
    ResponseBodyLimit(u64),
    ResponseBodyLimitAction(LimitAction),
    ResponseBodyMimeType(Vec<String>),
    RuleEngine(RuleEngine),
    /// Parsed; D46 ignores the value.
    RxPreFilter(bool),
    UploadFileLimit(u32),
}

/// Cuts a logical line into the directive's keyword and its arguments.
pub(super) fn split(line: &str) -> (&str, &str) {
    match line.split_once(char::is_whitespace) {
        Some((keyword, args)) => (keyword, args.trim()),
        None => (line, ""),
    }
}

/// Parses a directive other than `Include`. The keyword's case does not matter.
pub(super) fn parse(keyword: &str, args: &str) -> Result<Directive, Fault> {
    let required = || {
        if args.is_empty() {
            Err(Fault::syntax(format!(
                "directive {keyword} needs an argument"
            )))
        } else {
            Ok(args)
        }
    };
    Ok(match keyword.to_ascii_lowercase().as_str() {
        "secrule" => Directive::Rule(rule(required()?)?),
        "secaction" => Directive::Action(action::parse_list(unquote(required()?))?),
        // `coraza v3.9.0:internal/seclang/directives.go:120-121`: `skipAfter` resolves `\"`, so the name does too.
        "secmarker" => Directive::Marker(unescape_double_quotes(unquote(required()?))),
        "secdefaultaction" => Directive::DefaultAction(action::parse_list(unquote(required()?))?),
        "seccomponentsignature" => Directive::ComponentSignature(unquote(required()?).to_owned()),
        "secruleremovebyid" => {
            Directive::Exclusion(Exclusion::RemoveById(id_ranges(&fields(required()?)?)?))
        }
        "secruleremovebytag" => {
            Directive::Exclusion(Exclusion::RemoveByTag(unquote(required()?).to_owned()))
        }
        "secruleupdatetargetbyid" => {
            let (ids, targets) = ids_and_last(required()?)?;
            Directive::Exclusion(Exclusion::UpdateTargetById {
                ids,
                targets: variable::parse_list(&targets)?,
            })
        }
        "secruleupdatetargetbytag" => match fields(required()?)?.as_slice() {
            [tag, targets] => Directive::Exclusion(Exclusion::UpdateTargetByTag {
                tag: tag.clone(),
                targets: variable::parse_list(targets)?,
            }),
            _ => {
                return Err(Fault::syntax(format!(
                    "directive {keyword} needs a tag and targets"
                )));
            }
        },
        "secruleupdateactionbyid" => {
            let (ids, actions) = ids_and_last(required()?)?;
            Directive::Exclusion(Exclusion::UpdateActionById {
                ids,
                actions: action::parse_list(&actions)?,
            })
        }
        lower => Directive::Setting(setting(keyword, lower, unquote(args))?),
    })
}

fn setting(keyword: &str, lower: &str, arg: &str) -> Result<Setting, Fault> {
    Ok(match lower {
        "secargumentslimit" => Setting::ArgumentsLimit(number(arg)?),
        "secauditengine" => Setting::AuditEngine(AuditEngine::parse(arg)?),
        "secauditlogformat" => Setting::AuditLogFormat(arg.to_owned()),
        "secauditlogparts" => Setting::AuditLogParts(arg.to_owned()),
        "secauditlogrelevantstatus" => Setting::AuditLogRelevantStatus(arg.to_owned()),
        "secauditlogtype" => Setting::AuditLogType(arg.to_owned()),
        "secdatadir" => Setting::DataDir(arg.to_owned()),
        "secrequestbodyaccess" => Setting::RequestBodyAccess(on_off(arg)?),
        "secrequestbodyinmemorylimit" => Setting::RequestBodyInMemoryLimit(number(arg)?),
        "secrequestbodyjsondepthlimit" => Setting::RequestBodyJsonDepthLimit(number(arg)?),
        "secrequestbodylimit" => Setting::RequestBodyLimit(number(arg)?),
        "secrequestbodylimitaction" => Setting::RequestBodyLimitAction(LimitAction::parse(arg)?),
        "secresponsebodyaccess" => Setting::ResponseBodyAccess(on_off(arg)?),
        "secresponsebodyjsondepthlimit" => Setting::ResponseBodyJsonDepthLimit(number(arg)?),
        "secresponsebodylimit" => Setting::ResponseBodyLimit(number(arg)?),
        "secresponsebodylimitaction" => Setting::ResponseBodyLimitAction(LimitAction::parse(arg)?),
        "secresponsebodymimetype" => {
            Setting::ResponseBodyMimeType(arg.split_whitespace().map(str::to_owned).collect())
        }
        "secruleengine" => Setting::RuleEngine(RuleEngine::parse(arg)?),
        "secrxprefilter" => Setting::RxPreFilter(on_off(arg)?),
        "secuploadfilelimit" => Setting::UploadFileLimit(number(arg)?),
        _ => return Err(Fault::unsupported("directive", keyword)),
    })
}

/// Parses `VARIABLES "OPERATOR" "ACTIONS"`.
fn rule(args: &str) -> Result<Rule, Fault> {
    let (variables, rest) = variable::split_list(args);
    let rest = rest.trim_start();
    let Some(body) = rest.strip_prefix('"') else {
        return Err(Fault::syntax(
            "a rule needs a double-quoted operator after its variables".to_owned(),
        ));
    };
    let Some((operator_text, tail)) = cut_quoted(body) else {
        return Err(Fault::syntax("unclosed quote in the operator".to_owned()));
    };
    let tail = tail.trim();
    let actions = if tail.is_empty() {
        Vec::new()
    } else if tail.len() >= 2 && tail.starts_with('"') && tail.ends_with('"') {
        action::parse_list(unquote(tail))?
    } else {
        return Err(Fault::syntax(
            "a rule's actions need double quotes".to_owned(),
        ));
    };
    Ok(Rule {
        variables: variable::parse_list(variables)?,
        operator: operator::parse(&operator_text)?,
        actions,
    })
}

/// Cuts at the first `"` that an even number of backslashes precedes; returns the text before it, with `\"`
/// turned into `"`, and the text after it. Other backslashes stay: they belong to the regular expression.
fn cut_quoted(text: &str) -> Option<(String, &str)> {
    let mut out = String::new();
    let mut backslashes = 0_usize;
    for (at, c) in text.char_indices() {
        if c == '"' {
            if backslashes.is_multiple_of(2) {
                return Some((out, text.get(at.saturating_add(1)..)?));
            }
            out.pop();
        }
        backslashes = if c == '\\' {
            backslashes.saturating_add(1)
        } else {
            0
        };
        out.push(c);
    }
    None
}

/// Splits on whitespace, keeping a `"quoted"` field whole and removing its quotes.
fn fields(text: &str) -> Result<Vec<String>, Fault> {
    let mut fields = Vec::new();
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        if let Some(body) = rest.strip_prefix('"') {
            let Some((field, tail)) = cut_quoted(body) else {
                return Err(Fault::syntax(format!("unclosed quote in `{text}`")));
            };
            fields.push(field);
            rest = tail.trim_start();
        } else {
            let (field, tail) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            fields.push(field.to_owned());
            rest = tail.trim_start();
        }
    }
    Ok(fields)
}

/// Parses each field as an id or a range.
fn id_ranges(fields: &[String]) -> Result<Vec<IdRange>, Fault> {
    fields.iter().map(|id| IdRange::parse(id)).collect()
}

/// Splits `ID [ID...] LAST` into the ids and the last field.
fn ids_and_last(text: &str) -> Result<(Vec<IdRange>, String), Fault> {
    let mut all = fields(text)?;
    let last = all.pop().filter(|_| !all.is_empty());
    let Some(last) = last else {
        return Err(Fault::syntax(format!("`{text}` needs ids and an argument")));
    };
    Ok((id_ranges(&all)?, last))
}
