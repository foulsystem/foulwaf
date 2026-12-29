// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The bans of a LAPI, by the id of their decision.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use foulwaf_address::{Addresses, Cidr, Entries};

use crate::MAX_DECISIONS;
use crate::stream::{Answer, Ban};

#[cfg(test)]
pub(crate) mod tests;

/// The active bans. An address is banned while one of them holds it, so the end of one leaves the others of its address.
///
/// Every `now` is from the caller's one clock. A ban ends its time left after the `now` its answer came with, which is
/// at the earliest when the body was read whole, so it can outlive the LAPI's own by the time of the pull. A `now` before
/// an earlier one ends nothing early: a ban that has ended stays ended, and the others stay.
#[derive(Debug, Default)]
pub struct Store {
    held: BTreeMap<u64, Held>,
    /// How many bans of `held` each origin has; none has 0.
    origins: HashMap<Arc<str>, usize>,
    /// No ban ends before; `None` only when none is held.
    next_expiry: Option<Instant>,
}

#[derive(Debug)]
struct Held {
    range: Cidr,
    until: Instant,
    origin: Arc<str>,
}

/// How many bans came and went. The addresses of the store are what they were when all are 0, and only then may be
/// taken to be: a ban that ends beside another of its address counts, and changes none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Changes {
    /// The bans that came. One that is held and comes again for another range is one that came and one that was deleted;
    /// one whose time left alone is new is none.
    pub new: usize,
    /// The bans an answer ended, those among them whose time had also run out: call [`Store::expire`] first to have these
    /// in `expired`.
    pub deleted: usize,
    /// The bans whose time ran out here.
    pub expired: usize,
}

/// The store would hold more bans than this: it is as it was, and an answer to a startup pull puts it right.
#[derive(Debug, thiserror::Error)]
#[error("the answer would make the store hold more than {0} decisions")]
pub struct Full(usize);

impl Store {
    /// Applies the answer to a pull of what changed, and ends the bans whose time has run out at `now`.
    ///
    /// # Errors
    ///
    /// Returns [`Full`], with nothing changed, when the bans held and the new ones are too many together.
    pub fn apply(&mut self, answer: Answer, now: Instant) -> Result<Changes, Full> {
        self.apply_within(answer, now, MAX_DECISIONS)
    }

    fn apply_within(
        &mut self,
        answer: Answer,
        now: Instant,
        limit: usize,
    ) -> Result<Changes, Full> {
        let is_new = |ban: &&Ban| !self.held.contains_key(&ban.id);
        let new = answer.bans.iter().filter(is_new).count();
        if self.held.len().saturating_add(new) > limit {
            return Err(Full(limit));
        }
        Ok(self.update(answer, now))
    }

    /// Replaces every ban by those of the answer to a `startup=true` pull, whatever it has, less those whose time has run
    /// out at `now`.
    pub fn replace(&mut self, mut answer: Answer, now: Instant) -> Changes {
        let kept: HashSet<u64> = answer.bans.iter().map(|ban| ban.id).collect();
        let gone = self.held.keys().filter(|id| !kept.contains(id));
        answer.ended.extend(gone);
        self.update(answer, now)
    }

    fn update(&mut self, answer: Answer, now: Instant) -> Changes {
        let mut changes = Changes::default();
        for ban in answer.bans {
            self.hold(ban, now, &mut changes);
        }
        // After the bans: an id of both lists is over (D253).
        for id in answer.ended {
            if let Some(ended) = self.held.remove(&id) {
                self.release(&ended.origin);
                changes.deleted = changes.deleted.saturating_add(1);
            }
        }
        changes.expired = self.expire(now).expired;
        changes
    }

    fn hold(&mut self, ban: Ban, now: Instant, changes: &mut Changes) {
        #[cfg(test)]
        tests::may_panic();
        // No clock reaches the end of `Instant`, as a duration of Go is of 292 years at most.
        let until = now.checked_add(ban.left).unwrap_or(now);
        self.next_expiry = Some(self.next_expiry.map_or(until, |next| next.min(until)));
        let origin = match self.origins.get_key_value(&ban.origin) {
            Some((origin, _)) => Arc::clone(origin),
            None => ban.origin,
        };
        let count = self.origins.entry(Arc::clone(&origin)).or_default();
        *count = count.saturating_add(1);
        let held = Held {
            range: ban.range,
            until,
            origin,
        };
        let before = self.held.insert(ban.id, held);
        if before
            .as_ref()
            .is_none_or(|before| before.range != ban.range)
        {
            changes.new = changes.new.saturating_add(1);
        }
        if let Some(before) = before {
            self.release(&before.origin);
            if before.range != ban.range {
                changes.deleted = changes.deleted.saturating_add(1);
            }
        }
    }

    /// Counts one ban less for `origin`.
    fn release(&mut self, origin: &str) {
        #[cfg(test)]
        tests::may_panic();
        if let Some(count) = self.origins.get_mut(origin) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.origins.remove(origin);
            }
        }
    }

    /// Ends the bans whose time has run out at `now`. It reads the bans only when [`Store::next_expiry`] has come.
    pub fn expire(&mut self, now: Instant) -> Changes {
        let mut changes = Changes::default();
        if self.next_expiry.is_none_or(|next| now < next) {
            return changes;
        }
        let expired: Vec<(u64, Held)> = self
            .held
            .extract_if(.., |_, held| held.until <= now)
            .collect();
        for (_, ban) in &expired {
            self.release(&ban.origin);
        }
        changes.expired = expired.len();
        self.next_expiry = self.held.values().map(|held| held.until).min();
        changes
    }

    /// When to call [`Store::expire`] next: no ban ends before, and one may not end then, if the LAPI ended or renewed the
    /// one that would have. `None` only when no ban is held.
    #[must_use]
    pub fn next_expiry(&self) -> Option<Instant> {
        self.next_expiry
    }

    /// The addresses of the bans.
    #[must_use]
    pub fn addresses(&self) -> Addresses {
        let mut entries = Entries::default();
        for held in self.held.values() {
            entries.push(held.range);
        }
        entries.merged()
    }

    /// How many bans each origin has, for those that have some. An origin is as sent, cut to 64 bytes, and empty when it is
    /// absent.
    pub fn origins(&self) -> impl Iterator<Item = (&str, usize)> {
        self.origins
            .iter()
            .map(|(origin, &count)| (&**origin, count))
    }
}
