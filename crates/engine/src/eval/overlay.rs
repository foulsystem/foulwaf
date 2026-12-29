// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What a transaction's `ctl:ruleRemove*` actions took out of the program, kept beside it (D64).
//!
//! The [`Program`](crate::Program) is shared and never written to (D54), so a removal cannot edit it: it is recorded
//! here, in the transaction, and the evaluator asks before it runs an op and before it reads a target. Coraza does
//! the same, with the sets on its `Transaction` (`coraza v3.9.0:internal/corazawaf/transaction.go:103-120`). A
//! transaction that fires no such `ctl` holds two empty vectors, which allocate nothing, and each question is a
//! length check on one of them (D7, D51).
//!
//! `ctl` names its rules by id range or by tag. Coraza resolves them against every loaded rule when the action runs
//! (`internal/actions/ctl.go:162-182,281-318`); the program does not change, so the selector is kept as written and
//! resolved against each op when asked, with the same result.

use crate::compile::ir::{Op, RuleSelector, Selector, Target};
use crate::seclang::Variable;

/// The removals of one transaction. Only a `ctl` that fires adds to it.
#[derive(Debug, Default)]
pub(super) struct Overlay {
    rules: Vec<RuleSelector>,
    targets: Vec<RemovedTarget>,
}

/// One `ctl:ruleRemoveTarget*`: the exception list of Coraza's `ruleRemoveTargetByID` (`transaction.go:108-112`).
#[derive(Debug, PartialEq, Eq)]
struct RemovedTarget {
    rules: RuleSelector,
    variable: Variable,
    /// `None` removes the whole variable.
    selector: Option<Selector>,
}

/// What a target reads once the overlay has been applied to it.
#[derive(Debug)]
pub(super) enum View<'target> {
    /// The target as the program has it.
    Unchanged(&'target Target),
    /// The program's target with the transaction's exceptions added.
    Narrowed(Target),
    /// A `ctl` removed the whole variable: nothing is selected.
    Removed,
}

impl Overlay {
    /// Records the removal of `rules`. A `ctl` fires once per matched value, so a repeat adds nothing.
    pub(super) fn remove_rules(&mut self, rules: &RuleSelector) {
        if !self.rules.contains(rules) {
            self.rules.push(rules.clone());
        }
    }

    /// Records the removal of `variable`, or of its `selector` part, from `rules`.
    pub(super) fn remove_target(
        &mut self,
        rules: &RuleSelector,
        variable: Variable,
        selector: Option<&Selector>,
    ) {
        let removed = RemovedTarget {
            rules: rules.clone(),
            variable,
            selector: selector.cloned(),
        };
        if !self.targets.contains(&removed) {
            self.targets.push(removed);
        }
    }

    /// Whether a `ctl` removed `op`: the check Coraza makes for every rule of a phase before it runs it
    /// (`internal/corazawaf/rulegroup.go:206-218`).
    pub(super) fn removes(&self, op: &Op) -> bool {
        self.rules.iter().any(|rules| rules.selects(op))
    }

    /// What `target`, a target of a link of `op`, reads. Coraza adds to the rule's variable the exceptions whose
    /// variable is the very same one (`rule.go:230-248`, the lookup at `:237`), for every link of the chain, under the starter's id.
    pub(super) fn view<'target>(&self, op: &Op, target: &'target Target) -> View<'target> {
        let mut added = Vec::new();
        for removed in &self.targets {
            if removed.variable != target.variable || !removed.rules.selects(op) {
                continue;
            }
            match &removed.selector {
                // An exception with no key matches every key (`transaction.go:690`).
                None => return View::Removed,
                Some(selector) => added.push(selector.clone()),
            }
        }
        if added.is_empty() {
            return View::Unchanged(target);
        }
        added.extend(target.exceptions.iter().cloned());
        View::Narrowed(Target {
            variable: target.variable,
            count: target.count,
            selector: target.selector.clone(),
            exceptions: added.into_boxed_slice(),
        })
    }
}
