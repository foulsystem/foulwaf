//! The lengths of a step of a scanning loop. None is zero, so a loop that adds one to its position always moves
//! forward, and no mutant of the function that returns it can stall the loop (D39).

use std::num::NonZeroUsize;

pub(crate) const ONE: NonZeroUsize = NonZeroUsize::MIN;
pub(crate) const TWO: NonZeroUsize = ONE.saturating_add(1);
pub(crate) const THREE: NonZeroUsize = ONE.saturating_add(2);
pub(crate) const FOUR: NonZeroUsize = ONE.saturating_add(3);
pub(crate) const SIX: NonZeroUsize = ONE.saturating_add(5);
