//! The evaluation deadline (D85): the clock is read before each operation and every [`STEPS`] steps of a body
//! walk, and once the deadline has passed it stays passed.

use std::time::Instant;

/// How many steps of a body walk go between two reads of the clock (D85).
const STEPS: usize = 1024;

/// When a transaction must stop, and whether it has.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Deadline {
    at: Option<Instant>,
    passed: bool,
    /// The steps since the clock was last read.
    steps: usize,
}

impl Deadline {
    pub(crate) const fn new(at: Instant) -> Self {
        Self {
            at: Some(at),
            passed: false,
            steps: 0,
        }
    }

    /// Whether the deadline has passed. Reads the clock, unless there is no deadline or it already passed.
    pub(crate) fn check(&mut self) -> bool {
        if !self.passed
            && let Some(at) = self.at
        {
            self.passed = Instant::now() >= at;
        }
        self.passed
    }

    /// Counts `steps` steps of a body walk and reads the clock once [`STEPS`] have gone by since the last read.
    /// Whether the walk must stop.
    pub(crate) fn step(&mut self, steps: usize) -> bool {
        self.steps = self.steps.saturating_add(steps);
        if self.steps < STEPS {
            return self.passed;
        }
        self.steps = 0;
        self.check()
    }

    /// Whether the deadline was found passed, without reading the clock.
    pub(crate) const fn passed(&self) -> bool {
        self.passed
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn no_deadline_never_passes() {
        let mut deadline = Deadline::default();
        assert!(!deadline.check());
        assert!(!deadline.step(usize::MAX));
    }

    #[test]
    fn a_passed_deadline_is_seen_by_a_check_and_stays_passed() {
        let mut deadline = Deadline::new(Instant::now());
        assert!(!deadline.passed());
        assert!(deadline.check());
        assert!(deadline.passed());
        assert!(deadline.step(1));
    }

    #[test]
    fn a_walk_reads_the_clock_every_1024_steps() {
        let mut deadline = Deadline::new(Instant::now());
        for _ in 1..STEPS {
            assert!(!deadline.step(1));
        }
        assert!(deadline.step(1));
    }

    #[test]
    fn a_future_deadline_does_not_pass() {
        let mut deadline = Deadline::new(Instant::now() + Duration::from_secs(3600));
        assert!(!deadline.check());
        assert!(!deadline.step(STEPS));
    }
}
