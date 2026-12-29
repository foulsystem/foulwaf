// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The evaluator: runs one phase of a [`Compiled`] program against a transaction's [`State`] (D58).
//!
//! It is the one place that knows both a rule and the state; everything it calls is a seam built earlier: targets are
//! resolved by `Collections::select` (D57), values transformed through the [`TransformCache`](crate::transform)
//! (D55), operators run by [`Bound::matches`](crate::operator::Bound::matches) (D56), and macros read through
//! [`MacroSource`](crate::operator::MacroSource).
//!
//! # One op
//!
//! An op is a rule with its chain folded. Its links run in order, and every one must match
//! (`coraza v3.9.0:internal/corazawaf/rule.go:406-431`). A link visits its targets in order, and for each target:
//!
//! 1. **select** the values (a shared borrow of the collections);
//! 2. **transform** each through the cache, then **match** it, still on borrowed bytes; a value that matches is
//!    copied into a [`Hit`], the only allocation of the request path for a rule that matches (D51);
//! 3. the borrow ends, and each hit is **replayed** in value order: captures, `MATCHED_VAR*`, then the link's
//!    effects (`setvar`, `ctl`), then, for a one-link rule, the message.
//!
//! So actions run once per matched value (`rule.go:332-355`, `matchVariable` runs the actions of every match), where
//! parapet runs them once per rule; `tests::each_matched_value_runs_the_actions` is the regression. They run even when
//! a later link of the chain fails, as Coraza's do. What runs only once, and only when the whole chain matched, is
//! the disruptive part: `deny`, `skipAfter` and the matched-rule record (`rule.go:444-466`, "disruptive actions and
//! flow only by parent rules").
//!
//! # One phase
//!
//! Ops run in order (`rulegroup.go:213-354`). A skip is a count of ops to advance, never zero, so a jump cannot go
//! back (`skipAfter` is compiled to one, D54). Before each op the loop stops if the request is interrupted, except
//! in the logging phase (`:217`); `MATCHED_VARS` is emptied (`:323-325`); after it, the loop stops if
//! `ctl:ruleEngine=Off` ran (`:347-353`).
//!
//! # Removals
//!
//! `ctl:ruleRemoveById` and `ByTag` act on the ops not run yet: the rest of the phase and the later phases, as the
//! check at `rulegroup.go:303-318` is made for each rule when its turn comes. `ctl:ruleRemoveTargetById` and
//! `ByTag` act on the links not evaluated yet, the later links of the same chain included (`rule.go:272`). Both are
//! recorded in the transaction's [`Overlay`](overlay::Overlay), never in the program (D64).
//!
//! # Not here
//!
//! No scoring: `TX:blocking_inbound_anomaly_score` is written by CRS's `setvar` and read by 949110's `@ge` (D9).
//! The response phases are a later milestone (D58).

#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

mod link;
mod overlay;
mod setvar;

use std::num::NonZeroUsize;
use std::sync::Arc;

use self::overlay::Overlay;
use crate::compile::Compiled;
use crate::compile::ir::{Disposition, Op};
use crate::deadline::Deadline;
use crate::operator::{MacroSource, Scratch};
use crate::profile::Meter;
use crate::seclang::{RuleEngine, Template};
use crate::state::State;
use crate::state::select::Selected;
use crate::transaction::{DEFAULT_DENY_STATUS, Error, Interruption, MatchedRule, Outcome, Phase};

#[cfg(test)]
mod tests;

/// The phases that run (D4): the position of each in [`Compiled::phases`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PhaseSlot {
    RequestHeaders,
    RequestBody,
    Logging,
}

impl PhaseSlot {
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::RequestHeaders => 0,
            Self::RequestBody => 1,
            Self::Logging => 4,
        }
    }

    pub(crate) const fn phase(self) -> Phase {
        match self {
            Self::RequestHeaders => Phase::RequestHeaders,
            Self::RequestBody => Phase::RequestBody,
            Self::Logging => Phase::Logging,
        }
    }
}

/// What the rules decide while a transaction runs, besides what they write to the collections.
#[derive(Debug)]
pub(crate) struct Flow {
    /// `SecRuleEngine`, then whatever `ctl:ruleEngine` made of it.
    rule_engine: RuleEngine,
    /// The phase being run: the `ctl` forms that act on the body only work in phase 1 (D59).
    phase: PhaseSlot,
    interruption: Option<Interruption>,
    would_interrupt: Option<Interruption>,
    /// What this transaction's `ctl:ruleRemove*` took out of the program (D64).
    overlay: Overlay,
    /// Kept from one rule to the next so that expanding and matching stop allocating (D51).
    buffers: Buffers,
    /// Fixed when the transaction is built (D85).
    deadline: Deadline,
}

/// Why the evaluation of a phase ends before its last operation.
#[derive(Debug)]
enum Stop {
    /// The deadline passed (D85): an outcome of the phase, not a failure.
    DeadlineExceeded,
    /// The transaction cannot go on.
    Failed(Error),
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}

/// Where macros are expanded to, and the scratch a link works in.
#[derive(Debug, Default)]
struct Buffers {
    /// The operand of the operator, and the folded copies of the values `@rx` reads as characters (D203).
    scratch: Scratch,
    /// The key of a `setvar`.
    key: Vec<u8>,
    /// The value of a `setvar`, and a message.
    value: Vec<u8>,
    /// Always empty: the allocation of the values a link selects, lent to each link in turn ([`link`]).
    selected: Vec<Selected<'static, 'static>>,
    /// The values a link's operator matched, emptied after each target.
    hits: Vec<link::Hit<'static>>,
}

impl Flow {
    pub(crate) fn new(rule_engine: RuleEngine, deadline: Deadline) -> Self {
        Self {
            rule_engine,
            phase: PhaseSlot::RequestHeaders,
            interruption: None,
            would_interrupt: None,
            overlay: Overlay::default(),
            buffers: Buffers::default(),
            deadline,
        }
    }

    pub(crate) const fn deadline(&mut self) -> &mut Deadline {
        &mut self.deadline
    }

    pub(crate) const fn rule_engine(&self) -> RuleEngine {
        self.rule_engine
    }

    pub(crate) const fn interruption(&self) -> Option<Interruption> {
        self.interruption
    }

    /// How a phase that ran to its end ended.
    pub(crate) const fn outcome(&self) -> Outcome {
        match self.interruption {
            Some(interruption) => Outcome::Interrupted(interruption),
            None => Outcome::Continue,
        }
    }

    pub(crate) const fn would_interrupt(&self) -> Option<Interruption> {
        self.would_interrupt
    }

    /// The body reached `SecRequestBodyLimit` and the limit action is `Reject`: status 413, no rule
    /// (`coraza v3.9.0:internal/corazawaf/transaction.go:1163-1170`, `:1241-1245`), interrupted as a rule's `deny` is.
    /// With the engine `On` nothing else runs in phase 2 (D59). Under `DetectionOnly`, which reaches here only in a
    /// transaction `ctl:ruleEngine` moved to it (D135), it is only recorded, as `deny` is: Coraza's
    /// `setAndReturnBodyLimitInterruption` checks no mode, and this engine does, so that `DetectionOnly` never blocks
    /// (D92).
    pub(crate) fn reject_body(&mut self) {
        self.interrupt(Interruption {
            rule_id: 0,
            status: 413,
            phase: Phase::RequestBody,
        });
    }

    /// `Transaction.Interrupt` (`coraza v3.9.0:internal/corazawaf/transaction.go:375-388`): with the engine `On` the
    /// interruption stands, and a later one replaces it; under `DetectionOnly` the first is kept and nothing stops;
    /// `Off` keeps none.
    fn interrupt(&mut self, interruption: Interruption) {
        match self.rule_engine {
            RuleEngine::On => self.interruption = Some(interruption),
            RuleEngine::DetectionOnly => {
                self.would_interrupt.get_or_insert(interruption);
            }
            RuleEngine::Off => {}
        }
    }
}

/// Runs the ops of `phase`: the [`Outcome::DeadlineExceeded`] when the deadline passed before or inside an
/// operation (D85), the interruption or [`Outcome::Continue`] otherwise. `meter` is told of each op and of each read
/// of the clock (D190).
///
/// # Errors
///
/// An [`Error`] when a rule reaches `initcol` or the program names a table entry it lacks.
pub(crate) fn run_phase<'request>(
    compiled: &'request Compiled,
    phase: PhaseSlot,
    state: &mut State<'request>,
    flow: &mut Flow,
    meter: &mut impl Meter,
) -> Result<Outcome, Error> {
    let ran = run_ops(compiled, phase, state, flow, meter);
    // The op the loop ended in, by its end, an interruption, the deadline or an error, ends here.
    meter.lap(None);
    match ran {
        Ok(()) => Ok(flow.outcome()),
        Err(Stop::DeadlineExceeded) => Ok(Outcome::DeadlineExceeded),
        Err(Stop::Failed(error)) => Err(error),
    }
}

fn run_ops<'request>(
    compiled: &'request Compiled,
    phase: PhaseSlot,
    state: &mut State<'request>,
    flow: &mut Flow,
    meter: &mut impl Meter,
) -> Result<(), Stop> {
    let ops = compiled
        .phases
        .get(phase.index())
        .ok_or(Error::Inconsistent("a phase has no list of ops"))?;
    flow.phase = phase;
    let mut next = 0_usize;
    while let Some(op) = ops.get(next) {
        if flow.interruption.is_some() && phase != PhaseSlot::Logging {
            break;
        }
        meter.lap(flow.deadline.read());
        if flow.deadline.passed() {
            return Err(Stop::DeadlineExceeded);
        }
        // `rulegroup.go:303-318`: a removed rule is skipped before anything of it runs, so it does not empty
        // `MATCHED_VARS` and its `skipAfter` does not jump.
        if flow.overlay.removes(op) {
            next = next.saturating_add(1);
            continue;
        }
        meter.begin(next);
        state.collections.reset_matched_vars();
        let skip = eval_op(compiled, phase, op, state, flow)?;
        if flow.rule_engine == RuleEngine::Off {
            break;
        }
        next = next.saturating_add(skip.map_or(1, NonZeroUsize::get));
    }
    Ok(())
}

/// The message a rule matched with, picked among its matches (`transaction.go:709-716`: the first match whose
/// message is not empty gives both).
#[derive(Debug, Default)]
struct Picked {
    msg: Vec<u8>,
    /// The template that gave `msg` holds no macro. False until a message is picked.
    msg_is_literal: bool,
    log_data: Vec<u8>,
}

/// Evaluates one op. Returns how many ops to advance when the whole chain matched and the rule says `skipAfter`.
///
/// Inlined into each [`Meter`]'s [`run_ops`] as it was into the only one before rule profiles: called from two, it
/// was not, and an unprofiled evaluation of `evaluate.clean_pl1` cost 1.3 % more instructions (D112, D190).
#[expect(
    clippy::inline_always,
    reason = "the unprofiled evaluation costs what it did before profiles"
)]
#[inline(always)]
fn eval_op<'request>(
    compiled: &'request Compiled,
    phase: PhaseSlot,
    op: &'request Op,
    state: &mut State<'request>,
    flow: &mut Flow,
) -> Result<Option<NonZeroUsize>, Stop> {
    let single = op.links.len() == 1;
    let mut picked = Picked::default();
    for (position, link) in op.links.iter().enumerate() {
        // `rule.go:409-415`: a link before this one turned the engine off, so the chain does not go on. A link that
        // turns it off as the last one still matched.
        if position > 0 && flow.rule_engine == RuleEngine::Off {
            return Ok(None);
        }
        let matched = link::eval(compiled, op, link, single, state, flow, &mut picked)?;
        if !matched {
            return Ok(None);
        }
    }
    if op.log {
        // `rule.go:433-442`: a chain's message is expanded once, after its last link, from what that link matched. A
        // single link picked its message as it matched (`link::replay`), from the state it is still in.
        pick_message(compiled, op, state, flow, &mut picked)?;
    }
    if op.disposition == Disposition::Deny {
        flow.interrupt(Interruption {
            rule_id: op.id.0,
            status: op
                .status
                .map_or(DEFAULT_DENY_STATUS, std::num::NonZeroU16::get),
            phase: phase.phase(),
        });
    }
    if op.log {
        let matches = state.collections.matched_values();
        state.push_matched_rule(MatchedRule {
            id: op.id.0,
            severity: op.severity,
            tags: Arc::clone(&op.tags),
            msg: picked.msg,
            msg_is_literal: picked.msg_is_literal,
            log_data: picked.log_data,
            matches,
        });
    }
    Ok(op.skip)
}

/// Expands the op's `msg` and, with it, its `logdata`, unless a match gave a message already.
fn pick_message(
    compiled: &Compiled,
    op: &Op,
    state: &State<'_>,
    flow: &mut Flow,
    picked: &mut Picked,
) -> Result<(), Error> {
    let Some(msg) = op.msg else {
        return Ok(());
    };
    if !picked.msg.is_empty() {
        return Ok(());
    }
    let literal = !template(compiled, msg)?.has_macro();
    let text = expand(compiled, msg, &state.collections, &mut flow.buffers.value)?;
    if text.is_empty() {
        return Ok(());
    }
    picked.msg = text.to_vec();
    picked.msg_is_literal = literal;
    if let Some(log_data) = op.log_data {
        let data = expand(
            compiled,
            log_data,
            &state.collections,
            &mut flow.buffers.value,
        )?;
        picked.log_data = data.to_vec();
    }
    Ok(())
}

/// The template `id` of the program.
fn template(compiled: &Compiled, id: crate::compile::ir::TemplateId) -> Result<&Template, Error> {
    compiled
        .tables
        .templates
        .get(id.0)
        .ok_or(Error::Inconsistent(
            "an op names a template the program lacks",
        ))
}

/// Expands the template `id` into `scratch`; a template with no macro is not copied.
fn expand<'text>(
    compiled: &'text Compiled,
    id: crate::compile::ir::TemplateId,
    macros: &dyn MacroSource,
    scratch: &'text mut Vec<u8>,
) -> Result<&'text [u8], Error> {
    Ok(crate::operator::expand(
        template(compiled, id)?,
        macros,
        scratch,
    ))
}
