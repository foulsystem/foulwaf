// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The rule profiles of the evaluation threads (D190): each thread adds the cost of every rule it evaluates to a
//! [`RuleProfile`] of its own, one per application and program, and [`RuleCosts`] sums them when it is read.
//!
//! A thread holds the lock of its own profiles for the whole of an evaluation, and a reader takes the threads' locks
//! one after the other: a reader waits for at most one evaluation per thread, an evaluation for at most one reader's
//! sum. Only the active programs are read: a reload starts the counts of each application again, and the profile of
//! a program the reload replaced goes once no request holds that program.

use std::cmp::Reverse;
use std::sync::{Arc, PoisonError, Weak};

use foulwaf_engine::{Phase, Program, RuleCost, RuleProfile};
use serde::Serialize;

use crate::runtime::State;
use crate::sync::Mutex;

/// The profiles of one evaluation thread.
#[derive(Debug, Default)]
pub(crate) struct Profiles(Mutex<Vec<Kept>>);

/// The profile of one program, as one application.
#[derive(Debug)]
struct Kept {
    application: Arc<str>,
    program: Weak<Program>,
    profile: RuleProfile,
}

impl Kept {
    fn is(&self, application: &str, program: &Arc<Program>) -> bool {
        *self.application == *application && Weak::ptr_eq(&self.program, &Arc::downgrade(program))
    }
}

impl Profiles {
    /// Runs `evaluate` with the profile of `program` as `application`, which it builds the first time.
    pub(crate) fn with<R>(
        &self,
        application: &Arc<str>,
        program: &Arc<Program>,
        evaluate: impl FnOnce(Option<&mut RuleProfile>) -> R,
    ) -> R {
        let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        kept.retain(|kept| kept.program.strong_count() > 0);
        if !kept.iter().any(|kept| kept.is(application, program)) {
            kept.push(Kept {
                application: Arc::clone(application),
                program: Arc::downgrade(program),
                profile: program.rule_profile(),
            });
        }
        evaluate(
            kept.iter_mut()
                .find(|kept| kept.is(application, program))
                .map(|kept| &mut kept.profile),
        )
    }

    /// Adds this thread's counts of `program` as `application` to `sum`.
    fn add_to(&self, sum: &mut RuleProfile, application: &str, program: &Arc<Program>) {
        let kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        for kept in kept.iter().filter(|kept| kept.is(application, program)) {
            // Both profiles are of `program`: they add up.
            let _ = sum.add(&kept.profile);
        }
    }
}

/// The cost of each rule of the active programs, summed over the evaluation threads (D190): what
/// [`Runtime::rule_costs`](crate::Runtime::rule_costs) hands out when the config turns the rule profile on.
#[derive(Clone, Debug)]
pub struct RuleCosts {
    pub(crate) state: Arc<State>,
    pub(crate) threads: Arc<[Arc<Profiles>]>,
}

/// The `/debug/rules` document (D190).
#[derive(Serialize)]
struct Top<'config> {
    application: &'config str,
    sha256: &'config str,
    rules: Vec<TopRule>,
}

#[derive(Serialize)]
struct TopRule {
    rule_id: u32,
    phase: u8,
    evaluations: u64,
    seconds: f64,
    mean_micros: f64,
}

impl RuleCosts {
    /// The profile of `program` as `application`, over every thread.
    fn sum(&self, application: &str, program: &Arc<Program>) -> RuleProfile {
        let mut sum = program.rule_profile();
        for thread in self.threads.iter() {
            thread.add_to(&mut sum, application, program);
        }
        sum
    }

    /// The `count` rules of `application`'s active program that took the most time, costliest first, among those
    /// evaluated at least once; `None` when no application has that name.
    #[must_use]
    pub fn top(&self, application: &str, count: usize) -> Option<Vec<RuleCost>> {
        let (_, programs) = self.state.programs();
        let (_, program) = programs.iter().find(|(name, _)| **name == *application)?;
        Some(top(&self.sum(application, program), count))
    }

    /// [`top`](Self::top) as the JSON document of `/debug/rules`: the application, the content hash of its program,
    /// and each rule's id, phase, evaluations, total seconds and mean microseconds.
    #[must_use]
    pub fn top_json(&self, application: &str, count: usize) -> Option<String> {
        let (sha256, programs) = self.state.programs();
        let (_, program) = programs.iter().find(|(name, _)| **name == *application)?;
        let rules = top(&self.sum(application, program), count)
            .into_iter()
            .map(|cost| TopRule {
                rule_id: cost.rule_id,
                phase: phase_number(cost.phase),
                evaluations: cost.evaluations,
                seconds: cost.time.as_secs_f64(),
                #[expect(clippy::cast_precision_loss, reason = "a mean to show, not to sum")]
                mean_micros: cost.time.as_secs_f64() * 1e6 / cost.evaluations as f64,
            })
            .collect();
        serde_json::to_string(&Top {
            application,
            sha256: &sha256,
            rules,
        })
        .ok()
    }

    /// What every rule of every active program cost, those never evaluated included: application by application, in
    /// the config's order, each in the order of [`RuleProfile::costs`]. What the app renders into `/metrics`.
    #[must_use]
    pub fn all(&self) -> Vec<(Arc<str>, Vec<RuleCost>)> {
        let (_, programs) = self.state.programs();
        programs
            .iter()
            .map(|(application, program)| {
                let costs = self.sum(application, program).costs().collect();
                (Arc::clone(application), costs)
            })
            .collect()
    }
}

/// The `count` costliest rules of `profile` that ran, costliest first; equal times in program order.
fn top(profile: &RuleProfile, count: usize) -> Vec<RuleCost> {
    let mut costs: Vec<RuleCost> = profile
        .costs()
        .filter(|cost| cost.evaluations > 0)
        .collect();
    costs.sort_by_key(|cost| Reverse(cost.time));
    costs.truncate(count);
    costs
}

/// The number SecLang gives `phase`.
const fn phase_number(phase: Phase) -> u8 {
    match phase {
        Phase::RequestHeaders => 1,
        Phase::RequestBody => 2,
        _ => 5,
    }
}

#[cfg(test)]
mod tests {
    use foulwaf_engine::{Resolver, Source};

    use super::*;

    struct NoIncludes;

    impl Resolver for NoIncludes {
        fn resolve(&self, _: &str) -> Option<Vec<u8>> {
            None
        }
    }

    fn program() -> Arc<Program> {
        let source = Source {
            name: "empty.conf",
            text: b"",
        };
        Arc::new(Program::compile(&[source], &NoIncludes).expect("an empty program compiles"))
    }

    fn kept(profiles: &Profiles) -> usize {
        profiles
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    #[test]
    fn a_thread_keeps_one_profile_per_application_and_live_program() {
        let profiles = Profiles::default();
        let (main, other): (Arc<str>, Arc<str>) = (Arc::from("main"), Arc::from("other"));
        let old = program();
        assert!(profiles.with(&main, &old, |profile| profile.is_some()));
        profiles.with(&other, &old, |_| ());
        profiles.with(&main, &old, |_| ());
        assert_eq!(kept(&profiles), 2);

        // The next evaluation drops the profiles of a program no request holds.
        let new = program();
        drop(old);
        profiles.with(&main, &new, |_| ());
        assert_eq!(kept(&profiles), 1);
    }
}
