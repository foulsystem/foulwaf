// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The cost of each rule (D190): a [`RuleProfile`] the caller owns and lends to the transactions it opens, which add
//! to it the time and the evaluations of every op they run.
//!
//! The clock is the deadline's (D85): the evaluator reads it before each op, and the time from one read to the next
//! is charged to the op that ran between them; the last op of a phase, or the one an interruption, the deadline or an
//! error ended, runs to a read made when the phase ends. Without a deadline the evaluator reads the clock itself, and
//! only for a transaction lent a profile. A transaction lent none measures nothing: the loop is generic over its
//! [`Meter`], and `()` measures nothing.
//!
//! What an op is charged is what it cost in that transaction, not what it would cost alone: a transformation the
//! cache already holds (D55) is charged to the first op that needed it, and is nearly free to the ops after it. The
//! body processor, which runs before the first op of phase 2, is charged to none.

use std::time::{Duration, Instant};

use crate::compile::Compiled;
use crate::eval::PhaseSlot;
use crate::transaction::Phase;

/// The phases a profile measures, in the order of [`RuleProfile::phases`].
const SLOTS: [PhaseSlot; 3] = [
    PhaseSlot::RequestHeaders,
    PhaseSlot::RequestBody,
    PhaseSlot::Logging,
];

/// The time and the evaluations of each rule of one program, phase by phase, added up over the transactions it is
/// lent to ([`Program::profiled_transaction`](crate::Program::profiled_transaction)).
///
/// Build it once per program, with [`Program::rule_profile`](crate::Program::rule_profile): it allocates there, and
/// never on the request path. A rule is an op: a chain is counted under the id of its first rule.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleProfile {
    /// Phases 1, 2 and 5, as [`SLOTS`] orders them: the ops of the phase, in program order.
    phases: [Vec<Cost>; 3],
}

/// What one op cost so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cost {
    rule_id: u32,
    evaluations: u64,
    nanos: u64,
}

/// What one rule cost, over the transactions its profile was lent to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RuleCost {
    /// The id of the rule, or of the first rule of the chain.
    pub rule_id: u32,
    /// The phase it runs in.
    pub phase: Phase,
    /// How many times it was evaluated: a rule removed by a `ctl`, skipped by a `skipAfter` or not reached is not.
    pub evaluations: u64,
    /// The time its evaluations took, in all.
    pub time: Duration,
}

impl RuleProfile {
    /// An empty profile with the shape of `compiled`.
    pub(crate) fn of(compiled: &Compiled) -> Self {
        Self {
            phases: SLOTS.map(|slot| {
                compiled
                    .phases
                    .get(slot.index())
                    .map_or_else(Vec::new, |ops| {
                        ops.iter()
                            .map(|op| Cost {
                                rule_id: op.id.0,
                                evaluations: 0,
                                nanos: 0,
                            })
                            .collect()
                    })
            }),
        }
    }

    /// Whether the profile was built for a program with the ops of `compiled`, in the same order.
    pub(crate) fn fits(&self, compiled: &Compiled) -> bool {
        SLOTS.into_iter().zip(&self.phases).all(|(slot, costs)| {
            compiled.phases.get(slot.index()).is_some_and(|ops| {
                ops.len() == costs.len()
                    && ops
                        .iter()
                        .zip(costs)
                        .all(|(op, cost)| op.id.0 == cost.rule_id)
            })
        })
    }

    /// What each rule cost so far, phase by phase in the order they run, and in program order within a phase.
    pub fn costs(&self) -> impl Iterator<Item = RuleCost> + '_ {
        SLOTS
            .into_iter()
            .zip(&self.phases)
            .flat_map(|(slot, costs)| {
                costs.iter().map(move |cost| RuleCost {
                    rule_id: cost.rule_id,
                    phase: slot.phase(),
                    evaluations: cost.evaluations,
                    time: Duration::from_nanos(cost.nanos),
                })
            })
    }

    /// Adds the counts of `other` to these, when both have the same rules in the same order, as the profiles of one
    /// program do; says whether it did. For a caller that keeps a profile per thread and sums them to read them.
    #[must_use]
    pub fn add(&mut self, other: &Self) -> bool {
        let same = self.phases.iter().zip(&other.phases).all(|(ours, theirs)| {
            ours.len() == theirs.len()
                && ours
                    .iter()
                    .zip(theirs)
                    .all(|(our, their)| our.rule_id == their.rule_id)
        });
        if same {
            for (our, their) in self
                .phases
                .iter_mut()
                .flatten()
                .zip(other.phases.iter().flatten())
            {
                our.evaluations = our.evaluations.saturating_add(their.evaluations);
                our.nanos = our.nanos.saturating_add(their.nanos);
            }
        }
        same
    }

    /// Sets every count back to zero, and keeps the allocation.
    pub fn reset(&mut self) {
        for cost in self.phases.iter_mut().flatten() {
            cost.evaluations = 0;
            cost.nanos = 0;
        }
    }

    /// What measures the ops of `slot`.
    pub(crate) fn stopwatch(&mut self, slot: PhaseSlot) -> Stopwatch<'_> {
        let index = SLOTS.iter().position(|known| *known == slot);
        let costs = index
            .and_then(|index| self.phases.get_mut(index))
            .map_or(&mut [][..], |costs| &mut costs[..]);
        Stopwatch {
            costs,
            running: None,
            last: None,
        }
    }
}

/// What the evaluator tells of the clock as it runs the ops of one phase.
pub(crate) trait Meter {
    /// The evaluator is about to run or skip an op, or to end the phase, and has just read the clock, or not
    /// (`None`). What ran since the last lap ends here.
    fn lap(&mut self, now: Option<Instant>);

    /// Op `index` of the phase runs, from the last lap.
    fn begin(&mut self, index: usize);
}

/// No profile: nothing is measured, and the clock is read only for the deadline.
impl Meter for () {
    fn lap(&mut self, _: Option<Instant>) {}

    fn begin(&mut self, _: usize) {}
}

/// The [`Meter`] of a profiled transaction: it charges one phase's ops.
#[derive(Debug)]
pub(crate) struct Stopwatch<'profile> {
    costs: &'profile mut [Cost],
    /// The op that runs since the last lap.
    running: Option<usize>,
    /// The time of the last lap.
    last: Option<Instant>,
}

impl Meter for Stopwatch<'_> {
    fn lap(&mut self, now: Option<Instant>) {
        let now = now.unwrap_or_else(Instant::now);
        if let (Some(index), Some(last)) = (self.running.take(), self.last)
            && let Some(cost) = self.costs.get_mut(index)
        {
            let spent =
                u64::try_from(now.saturating_duration_since(last).as_nanos()).unwrap_or(u64::MAX);
            cost.nanos = cost.nanos.saturating_add(spent);
        }
        self.last = Some(now);
    }

    fn begin(&mut self, index: usize) {
        if let Some(cost) = self.costs.get_mut(index) {
            cost.evaluations = cost.evaluations.saturating_add(1);
            self.running = Some(index);
        }
    }
}
