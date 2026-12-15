//! `ctl:` actions: only the exclusion surface of D2.
//!
//! The `name=value[;COLLECTION:key]` syntax follows `coraza 4e7f9751:internal/actions/ctl.go:406-423` (`parseCtl`;
//! behaviour only, D24): the cut at `=` is `:407`, the cut at `;` is `:411`, the collection key is `:414`, and a key
//! between slashes is a regular expression (`:419`, `internal/strings/strings.go:122`).

use super::Fault;
use super::value::{AuditEngine, IdRange, RuleEngine, on_off};
use super::variable::{VariableRef, parse_target};

/// What a `ctl:` action changes for the rest of the transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Ctl {
    AuditEngine(AuditEngine),
    ForceRequestBodyVariable(bool),
    /// The processor name, as written.
    RequestBodyProcessor(String),
    RuleEngine(RuleEngine),
    RuleRemoveById(IdRange),
    RuleRemoveByMsg(String),
    RuleRemoveByTag(String),
    RuleRemoveTargetById {
        ids: IdRange,
        target: VariableRef,
    },
    RuleRemoveTargetByTag {
        tag: String,
        target: VariableRef,
    },
}

impl Ctl {
    /// Parses the text after `ctl:`.
    pub(super) fn parse(text: &str) -> Result<Self, Fault> {
        let Some((name, value)) = text.split_once('=') else {
            return Err(Fault::syntax(format!("ctl `{text}` needs `name=value`")));
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "auditengine" => Ok(Self::AuditEngine(AuditEngine::parse(value)?)),
            "forcerequestbodyvariable" => Ok(Self::ForceRequestBodyVariable(on_off(value)?)),
            "requestbodyprocessor" => Ok(Self::RequestBodyProcessor(value.to_owned())),
            "ruleengine" => Ok(Self::RuleEngine(RuleEngine::parse(value)?)),
            "ruleremovebyid" => Ok(Self::RuleRemoveById(IdRange::parse(value)?)),
            "ruleremovebymsg" => Ok(Self::RuleRemoveByMsg(value.to_owned())),
            "ruleremovebytag" => Ok(Self::RuleRemoveByTag(value.to_owned())),
            "ruleremovetargetbyid" => {
                let (ids, target) = with_target(value)?;
                Ok(Self::RuleRemoveTargetById {
                    ids: IdRange::parse(ids)?,
                    target,
                })
            }
            "ruleremovetargetbytag" => {
                let (tag, target) = with_target(value)?;
                Ok(Self::RuleRemoveTargetByTag {
                    tag: tag.to_owned(),
                    target,
                })
            }
            _ => Err(Fault::unsupported("ctl", name.trim())),
        }
    }
}

/// Splits `981260;ARGS:user` into the rule selector and the target.
fn with_target(value: &str) -> Result<(&str, VariableRef), Fault> {
    let Some((selector, target)) = value.split_once(';') else {
        return Err(Fault::syntax(format!(
            "ctl value `{value}` needs `;COLLECTION:key`"
        )));
    };
    Ok((selector.trim(), parse_target(target.trim())?))
}
