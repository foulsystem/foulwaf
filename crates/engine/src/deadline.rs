//! The evaluation deadline (D85): the clock is read before each operation and every [`STEPS`] steps of a body walk or
//! of an operation over its values, and once the deadline has passed it stays passed.

use std::time::Instant;

/// How many steps go between two reads of the clock (D85).
const STEPS: usize = 1024;

/// When a transaction must stop, and whether it has.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Deadline {
    /// No deadline: nothing stops the transaction.
    #[default]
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
        if let Self::Pending { at, .. } = *self
            && Instant::now() >= at
        {
            *self = Self::Passed;
        }
        self.passed()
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
    fn a_walk_reads_the_clock_every_1024_steps() {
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
}
