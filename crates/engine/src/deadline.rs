// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The evaluation deadline (D85): the clock is read before each operation and every [`STEPS`] steps of a body walk or
//! of an operation over its values, and once the deadline has passed it stays passed.

use std::time::Instant;

/// How many steps go between two reads of the clock (D85).
pub(crate) const STEPS: usize = 1024;

/// When a transaction must stop, and whether it has.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Deadline {
    /// No deadline: nothing stops the transaction.
    None,
    /// The deadline is ahead, as far as the last read of the clock knows.
    Pending {
        at: Instant,
        /// The steps since the clock was last read.
        steps: usize,
    },
    /// The clock was found at or past the deadline.
    Passed,
}

impl Deadline {
    /// A deadline at `at`; `None` is no deadline.
    pub(crate) const fn new(at: Option<Instant>) -> Self {
        match at {
            Some(at) => Self::Pending { at, steps: 0 },
            None => Self::None,
        }
    }

    /// Whether the deadline has passed. Reads the clock, unless there is no deadline or it already passed.
    pub(crate) fn check(&mut self) -> bool {
        let _ = self.read();
        self.passed()
    }

    /// Reads the clock, unless there is no deadline or it already passed, and returns the reading: a rule profile
    /// charges the time between two to an op (D190). The deadline passes when the reading is at or past it.
    pub(crate) fn read(&mut self) -> Option<Instant> {
        let Self::Pending { at, .. } = *self else {
            return None;
        };
        let now = Instant::now();
        if now >= at {
            *self = Self::Passed;
        }
        Some(now)
    }

    /// Counts `steps` steps and reads the clock once [`STEPS`] have gone by since the last read. Whether the walk or
    /// the operation must stop.
    pub(crate) fn step(&mut self, steps: usize) -> bool {
        if let Self::Pending { steps: seen, .. } = self {
            *seen = seen.saturating_add(steps);
            if *seen >= STEPS {
                *seen = 0;
                return self.check();
            }
        }
        self.passed()
    }

    /// Whether the deadline was found passed, without reading the clock.
    pub(crate) const fn passed(&self) -> bool {
        matches!(self, Self::Passed)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn no_deadline_never_passes() {
        let mut deadline = Deadline::new(None);
        assert!(!deadline.check());
        assert!(!deadline.step(usize::MAX));
    }

    #[test]
    fn a_passed_deadline_is_seen_by_a_check_and_stays_passed() {
        let mut deadline = Deadline::new(Some(Instant::now()));
        assert!(!deadline.passed());
        assert!(deadline.check());
        assert!(deadline.passed());
        assert!(deadline.step(1));
    }

    #[test]
    fn the_clock_is_read_once_per_batch_of_steps() {
        let mut deadline = Deadline::new(Some(Instant::now()));
        for _ in 1..STEPS {
            assert!(!deadline.step(1));
        }
        assert!(deadline.step(1));
    }

    #[test]
    fn a_future_deadline_does_not_pass() {
        let mut deadline = Deadline::new(Some(Instant::now() + Duration::from_secs(3600)));
        assert!(!deadline.check());
        assert!(!deadline.step(STEPS));
    }

    /// A pending deadline gives the reading it made; with none, or once passed, the clock is not read (D190).
    #[test]
    fn only_a_pending_deadline_reads_the_clock() {
        let before = Instant::now();
        let mut pending = Deadline::new(Some(before + Duration::from_secs(3600)));
        let reading = pending.read().expect("a pending deadline reads the clock");
        assert!(reading >= before);
        assert!(!pending.passed());
        assert_eq!(Deadline::new(None).read(), None);
        let mut passed = Deadline::new(Some(before));
        assert!(passed.read().is_some());
        assert!(passed.passed());
        assert_eq!(passed.read(), None);
    }
}
