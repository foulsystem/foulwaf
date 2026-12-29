// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The compile-time exclusions: `SecRuleRemoveById`, `SecRuleRemoveByTag`, `SecRuleUpdateTargetById`,
//! `SecRuleUpdateTargetByTag` and `SecRuleUpdateActionById`, each applied to the rules loaded before it, in source
//! order, as Coraza does (D36, D54).
//!
//! A removal written before its targets has no effect (`coraza v3.9.0:internal/seclang/directives.go:502-503,
//! 531-532,556-558`: "Placing it before ... has no effect because those rules do not yet exist"), and a rule removed
//! earlier is gone for the updates after it. A directive naming one rule id that no rule loaded so far has is an
//! error, a removed rule included, where Coraza v3.9.0 skips it with a warning (`coraza
//! v3.9.0:internal/seclang/directives.go:1681-1690,1934-1941`; `docs/TODECIDE.md`); a range or a tag that matches
//! nothing is not (`:1589-1619,1988-2009`), and neither is a removal. A removed rule's id is free again for a later rule
//! (`internal/corazawaf/rulegroup.go:27-48`). `ModSecurity` reads the whole configuration first; CRS is unaffected,
//! because its exclusion files stand where Coraza reads them.
//!
//! The effect is on the draft, before lowering, so it is observable in the compiled program: a removed rule has no
//! op, an updated one has the new targets and actions.

use std::mem::discriminant;

use super::draft::{Draft, Item, invalid};
use super::ir::Site;
use crate::program::CompileError;
use crate::seclang::{Action, Exclusion, IdRange, RuleId, VariableRef};

/// Applies `exclusion`, written at `site`, to the rules in `items`, which are the ones loaded before it.
///
/// # Errors
///
/// [`CompileError::Invalid`] when an update names a single rule id no rule in `items` has, or gives a rule an `id`,
/// a `phase` or a `chain`.
pub(super) fn apply(
    items: &mut Vec<Item>,
    exclusion: Exclusion,
    site: &Site,
) -> Result<(), CompileError> {
    match exclusion {
        Exclusion::UpdateTargetById { ids, targets } => {
            require_ids(items, &ids, site)?;
            for draft in drafts(items).filter(|draft| in_ranges(draft.id, &ids)) {
                add_targets(draft, &targets);
            }
        }
        Exclusion::UpdateTargetByTag { tag, targets } => {
            for draft in drafts(items).filter(|draft| draft.has_tag(&tag)) {
                add_targets(draft, &targets);
            }
        }
        Exclusion::UpdateActionById { ids, actions } => {
            require_ids(items, &ids, site)?;
            if let Some(action) = actions
                .iter()
                .find(|a| matches!(a, Action::Id(_) | Action::Phase(_) | Action::Chain))
            {
                return Err(invalid(
                    &format!("SecRuleUpdateActionById cannot change {}", name(action)),
                    site,
                ));
            }
            for draft in drafts(items).filter(|draft| in_ranges(draft.id, &ids)) {
                update_actions(draft, &actions);
            }
        }
        Exclusion::RemoveById(ids) => items.retain(|item| match item {
            Item::Rule(draft) => !in_ranges(draft.id, &ids),
            Item::Marker { .. } => true,
        }),
        Exclusion::RemoveByTag(tag) => items.retain(|item| match item {
            Item::Rule(draft) => !draft.has_tag(&tag),
            Item::Marker { .. } => true,
        }),
    }
    Ok(())
}

fn drafts(items: &mut [Item]) -> impl Iterator<Item = &mut Draft> {
    items.iter_mut().filter_map(|item| match item {
        Item::Rule(draft) => Some(draft),
        Item::Marker { .. } => None,
    })
}

fn in_ranges(id: RuleId, ranges: &[IdRange]) -> bool {
    ranges
        .iter()
        .any(|range| range.start <= id && id <= range.end)
}

/// Every range that names one rule must find it.
fn require_ids(items: &[Item], ids: &[IdRange], site: &Site) -> Result<(), CompileError> {
    for range in ids.iter().filter(|range| range.start == range.end) {
        let found = items
            .iter()
            .any(|item| matches!(item, Item::Rule(draft) if draft.id == range.start));
        if !found {
            return Err(invalid(&format!("no rule has id {}", range.start.0), site));
        }
    }
    Ok(())
}

/// Appends `targets` to the rule's starter: `ModSecurity` and Coraza change the starter's variables only
/// (`coraza v3.9.0:internal/seclang/directives.go:1683-1702,1988-2009`). A `!VAR:key` entry becomes an exception
/// when the link is lowered, whatever its position.
fn add_targets(draft: &mut Draft, targets: &[VariableRef]) {
    if let Some(starter) = draft.links.first_mut() {
        starter.variables.extend(targets.iter().cloned());
    }
}

/// Applies `actions` to the starter's: a new disruptive action replaces the old one (`ClearDisruptiveActions`,
/// `coraza v3.9.0:internal/corazawaf/rule.go:651-666`, called at `directives.go:1955-1957`), and so does a new
/// `msg`, `severity`, `status`... or the opposite of a log flag; `tag`, `t:`, `setvar`, `ctl`... are added.
fn update_actions(draft: &mut Draft, actions: &[Action]) {
    let Some(starter) = draft.links.first_mut() else {
        return;
    };
    for new in actions {
        starter.actions.retain(|old| !replaces(new, old));
        starter.actions.push(new.clone());
    }
}

/// Whether `new` takes the place of `old`.
fn replaces(new: &Action, old: &Action) -> bool {
    let disruptive = |a: &Action| matches!(a, Action::Block | Action::Pass | Action::Deny);
    let log = |a: &Action| matches!(a, Action::Log | Action::NoLog);
    let audit = |a: &Action| matches!(a, Action::AuditLog | Action::NoAuditLog);
    if disruptive(new) {
        return disruptive(old);
    }
    if log(new) {
        return log(old);
    }
    if audit(new) {
        return audit(old);
    }
    matches!(
        new,
        Action::Msg(_)
            | Action::LogData(_)
            | Action::Severity(_)
            | Action::Ver(_)
            | Action::Status(_)
            | Action::SkipAfter(_)
    ) && discriminant(new) == discriminant(old)
}

fn name(action: &Action) -> &'static str {
    match action {
        Action::Id(_) => "id",
        Action::Phase(_) => "phase",
        _ => "chain",
    }
}
