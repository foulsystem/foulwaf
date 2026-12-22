//! The first compiler pass: directives in, rules out. It folds each chain into one draft, hands every rule the
//! `SecDefaultAction` of its phase, and applies each exclusion directive to the rules before it, as it reads it (D9,
//! D54).
//!
//! A draft is still AST: exclusions and the setup pre-evaluation edit it, and only then does [`super::lower`] turn it
//! into an [`Op`](super::ir::Op). Chains fold as Coraza attaches them
//! (`coraza v3.9.0:internal/seclang/rule_parser.go:547-571`): a rule whose actions include `chain` owns the next
//! `SecRule`, and a link that carries a disruptive action is an error (`:549-554`).

use std::num::NonZeroU16;

use super::Settings;
use super::exclusions;
use super::ir::{Disposition, PHASES, Site, phase_index};
use crate::program::CompileError;
use crate::seclang::{
    Action, Directive, IdRange, Node, Operator, OperatorCall, RuleId, RulePhase, VariableRef,
};

/// A directive of the rule list, in source order.
#[derive(Debug)]
pub(super) enum Item {
    Rule(Draft),
    /// `SecMarker`: stays in the list until `skipAfter` is resolved, then disappears.
    Marker {
        name: String,
    },
}

/// A rule, chain folded, still as parsed.
#[derive(Debug)]
pub(super) struct Draft {
    pub(super) id: RuleId,
    /// The place the rule was written: its starter's.
    pub(super) site: Site,
    pub(super) phase: RulePhase,
    /// The `SecDefaultAction` in force for the phase where the rule was written, or the built-in one.
    pub(super) defaults: Defaults,
    /// At least one: the starter, which carries the rule's metadata and disruptive action.
    pub(super) links: Vec<LinkDraft>,
}

impl Draft {
    /// Whether the starter carries `tag`.
    pub(super) fn has_tag(&self, tag: &str) -> bool {
        self.links.first().is_some_and(|starter| {
            starter
                .actions
                .iter()
                .any(|a| matches!(a, Action::Tag(t) if t == tag))
        })
    }
}

/// One `SecRule` (or `SecAction`) of a chain.
#[derive(Debug)]
pub(super) struct LinkDraft {
    pub(super) site: Site,
    pub(super) variables: Vec<VariableRef>,
    pub(super) operator: OperatorCall,
    pub(super) actions: Vec<Action>,
}

/// What a `SecDefaultAction` gives the rules of its phase, merged as
/// `coraza v3.9.0:internal/seclang/rule_parser.go:931-962` does (`mergeActions`): its non-disruptive actions come
/// first so the rule's own override them, and its disruptive action stands in when the rule has none or says `block`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Defaults {
    pub(super) disposition: Disposition,
    pub(super) status: Option<NonZeroU16>,
    pub(super) log: bool,
    pub(super) audit_log: bool,
}

/// The default of a phase no `SecDefaultAction` names: `log,auditlog,pass`, in every phase
/// (`coraza v3.9.0:internal/seclang/rule_parser.go:498-506`; phase 2 only before `2d68021a`).
const BUILT_IN_DEFAULT: Defaults = Defaults {
    disposition: Disposition::Pass,
    status: None,
    log: true,
    audit_log: true,
};

/// An exclusion directive, applied to the rules loaded before it (see [`super::exclusions`]).
#[derive(Debug)]
pub(super) enum Exclusion {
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

/// Folds directives into rules and markers, applying the exclusions on the way, and reads the [`Settings`] the
/// engine needs at run time.
///
/// # Errors
///
/// [`CompileError::Invalid`] for a rule without an id, an id used twice among the rules still loaded, a `chain` with
/// no rule after it, a chain link that carries what only a chain starter may, a malformed or repeated
/// `SecDefaultAction`, and what [`exclusions::apply`] refuses.
pub(super) fn group(nodes: Vec<Node>) -> Result<(Vec<Item>, Settings), CompileError> {
    let mut items = Vec::new();
    let mut settings = Settings::default();
    let mut defaults: [Option<Defaults>; PHASES] = [None; PHASES];
    // The rule whose last link says `chain`, waiting for the next link.
    let mut open: Option<Draft> = None;
    for node in nodes {
        let site = Site {
            file: node.source,
            line: node.line,
        };
        let link = match node.directive {
            Directive::Rule(rule) => LinkDraft {
                site,
                variables: rule.variables,
                operator: rule.operator,
                actions: rule.actions,
            },
            Directive::Action(actions) => LinkDraft {
                site,
                variables: Vec::new(),
                operator: OperatorCall {
                    negated: false,
                    operator: Operator::UnconditionalMatch,
                },
                actions,
            },
            directive => {
                if let Some(draft) = open.take() {
                    return Err(invalid(
                        "a chain is followed by something other than a rule",
                        &draft.site,
                    ));
                }
                match directive {
                    Directive::Marker(name) => items.push(Item::Marker { name }),
                    Directive::DefaultAction(actions) => {
                        let (phase, merged) = default_action(&actions, &site)?;
                        if let Some(slot) = defaults.get_mut(phase_index(phase))
                            && slot.replace(merged).is_some()
                        {
                            return Err(invalid(
                                "SecDefaultAction is already defined for this phase",
                                &site,
                            ));
                        }
                    }
                    Directive::RuleRemoveById(ids) => {
                        exclusions::apply(&mut items, Exclusion::RemoveById(ids), &site)?;
                    }
                    Directive::RuleRemoveByTag(tag) => {
                        exclusions::apply(&mut items, Exclusion::RemoveByTag(tag), &site)?;
                    }
                    Directive::RuleUpdateTargetById { ids, targets } => {
                        let update = Exclusion::UpdateTargetById { ids, targets };
                        exclusions::apply(&mut items, update, &site)?;
                    }
                    Directive::RuleUpdateTargetByTag { tag, targets } => {
                        let update = Exclusion::UpdateTargetByTag { tag, targets };
                        exclusions::apply(&mut items, update, &site)?;
                    }
                    Directive::RuleUpdateActionById { ids, actions } => {
                        let update = Exclusion::UpdateActionById { ids, actions };
                        exclusions::apply(&mut items, update, &site)?;
                    }
                    Directive::Setting(setting) => settings
                        .apply(&setting)
                        .map_err(|reason| invalid(reason, &site))?,
                    // Parsed and checked by the parser; the program takes no other setting from them (D46 ignores
                    // `SecRxPreFilter`). `Rule` and `Action` were taken by the arms above this `match`.
                    Directive::ComponentSignature(_)
                    | Directive::Rule(_)
                    | Directive::Action(_) => {}
                }
                continue;
            }
        };
        let chains = link.actions.contains(&Action::Chain);
        let draft = match open.take() {
            Some(mut draft) => {
                check_link(&link)?;
                draft.links.push(link);
                draft
            }
            None => start(link, &defaults, &items)?,
        };
        if chains {
            open = Some(draft);
        } else {
            items.push(Item::Rule(draft));
        }
    }
    if let Some(draft) = open {
        return Err(invalid("a chain has no rule after it", &draft.site));
    }
    Ok((items, settings))
}

/// Starts a rule from its first link: the id and the phase. The id must be free among the rules still loaded, as in
/// Coraza, where a removed rule's id can be used again: its landing point is a marker, which the duplicate check skips
/// (`coraza v3.9.0:internal/corazawaf/rulegroup.go:27-48`, `:74-81`, `:136-170`).
fn start(
    link: LinkDraft,
    defaults: &[Option<Defaults>; PHASES],
    items: &[Item],
) -> Result<Draft, CompileError> {
    let id = link
        .actions
        .iter()
        .rev()
        .find_map(|a| {
            if let Action::Id(id) = a {
                Some(*id)
            } else {
                None
            }
        })
        .ok_or_else(|| CompileError::Syntax {
            reason: "a rule needs an id".to_owned(),
            file: link.site.file.to_string(),
            line: link.site.line,
        })?;
    let first = items.iter().find_map(|item| match item {
        Item::Rule(draft) if draft.id == id => Some(&draft.site),
        Item::Rule(_) | Item::Marker { .. } => None,
    });
    if let Some(first) = first {
        return Err(invalid(
            &format!(
                "rule id {} is already defined at {}:{}",
                id.0, first.file, first.line
            ),
            &link.site,
        ));
    }
    // ModSecurity's default phase is 2; Coraza's `NewRule` too (`coraza v3.9.0:internal/corazawaf/rule.go:949`).
    let phase = link
        .actions
        .iter()
        .rev()
        .find_map(|a| {
            if let Action::Phase(p) = a {
                Some(*p)
            } else {
                None
            }
        })
        .unwrap_or(RulePhase::RequestBody);
    let defaults = defaults
        .get(phase_index(phase))
        .copied()
        .flatten()
        .unwrap_or(BUILT_IN_DEFAULT);
    Ok(Draft {
        id,
        site: link.site.clone(),
        phase,
        defaults,
        links: vec![link],
    })
}

/// A chain link carries no id, phase, disruptive action, status, jump or metadata: those are the starter's
/// (`coraza v3.9.0:internal/seclang/rule_parser.go:549-554` for the disruptive ones).
fn check_link(link: &LinkDraft) -> Result<(), CompileError> {
    let starter_only = link.actions.iter().find_map(|action| match action {
        Action::Id(_) => Some("id"),
        Action::Phase(_) => Some("phase"),
        Action::Block => Some("block"),
        Action::Pass => Some("pass"),
        Action::Deny => Some("deny"),
        Action::Status(_) => Some("status"),
        Action::SkipAfter(_) => Some("skipAfter"),
        _ => None,
    });
    match starter_only {
        Some(name) => Err(invalid(
            &format!("a chain link cannot carry {name}: only the chain starter may"),
            &link.site,
        )),
        None => Ok(()),
    }
}

/// Reads a `SecDefaultAction`: a phase and a disruptive action are required
/// (`coraza v3.9.0:internal/seclang/rule_parser.go:280-331`), and `block`, transformations and metadata are refused as
/// there. `status` and the log flags ride along.
fn default_action(actions: &[Action], site: &Site) -> Result<(RulePhase, Defaults), CompileError> {
    let mut phase = None;
    let mut disposition = None;
    let mut merged = Defaults {
        disposition: Disposition::Pass,
        status: None,
        log: false,
        audit_log: false,
    };
    for action in actions {
        match action {
            Action::Phase(p) => phase = Some(*p),
            Action::Pass => disposition = Some(Disposition::Pass),
            Action::Deny => disposition = Some(Disposition::Deny),
            Action::Status(status) => merged.status = Some(*status),
            Action::Log => merged.log = true,
            Action::NoLog => merged.log = false,
            Action::AuditLog => merged.audit_log = true,
            Action::NoAuditLog => merged.audit_log = false,
            _ => {
                return Err(invalid(
                    "SecDefaultAction takes only phase, pass, deny, status, log, nolog, auditlog and noauditlog",
                    site,
                ));
            }
        }
    }
    let phase = phase.ok_or_else(|| invalid("SecDefaultAction needs a phase", site))?;
    merged.disposition =
        disposition.ok_or_else(|| invalid("SecDefaultAction needs a disruptive action", site))?;
    Ok((phase, merged))
}

pub(super) fn invalid(reason: &str, site: &Site) -> CompileError {
    CompileError::Invalid {
        reason: reason.to_owned(),
        file: site.file.to_string(),
        line: site.line,
    }
}
