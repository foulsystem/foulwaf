// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The thread that keeps the bans of a LAPI up to date, and when it pulls (D232, D254).

use std::hash::{BuildHasher, RandomState};
use std::io;
use std::mem;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use crate::client::Pulled;
use crate::{Answer, Changes, Client, Failure, Ignored, Kind, Store};

#[cfg(test)]
mod tests;

/// How long a LAPI that never answered is tried every [`STARTUP_RETRY`] (D232).
const STARTUP: Duration = Duration::from_mins(1);
const STARTUP_RETRY: Duration = Duration::from_secs(10);

/// The longest time from a pull that failed to the next (D269).
const RETRY: Duration = Duration::from_mins(1);
/// How much sooner than [`RETRY`] a thread may try, so that agents do not all pull a LAPI that is back at once.
const RETRY_SPREAD_MS: u64 = 15_000;

/// The least time from one look at the bans that are over to the next, as each reads every ban (D254).
const EXPIRY: Duration = Duration::from_secs(1);

/// How often the thread pulls. The caller must refuse a zero, with which it pulls without a pause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pace {
    /// From the end of a pull that succeeded to the next.
    pub interval: Duration,
    /// From the end of a startup pull that succeeded to the next, whatever `interval` is (D254, D261).
    pub full_interval: Duration,
}

/// What the thread tells its caller.
#[derive(Debug)]
pub enum Event<'puller> {
    /// A pull begins. Its [`Event::Pulled`] or [`Event::Failed`] follows, unless the [`Puller`] is dropped or follows
    /// another client before the LAPI has answered.
    Pulling,
    /// The bans are not what the caller was last told, by a pull or because the time of some ran out. It comes before the
    /// [`Event::Pulled`] of its pull, and never for a pull that changed nothing, but for the first of a client that
    /// succeeds, if none came since the client is followed.
    Changed {
        /// What came and went.
        changes: Changes,
        /// All that is banned now.
        bans: &'puller Store,
    },
    /// A pull succeeded.
    Pulled {
        /// The pull.
        pull: Pull,
        /// The decisions it skipped.
        ignored: &'puller Ignored,
        /// All that is banned now.
        bans: &'puller Store,
        /// The failures in a row before it.
        failures: u32,
    },
    /// A pull failed, or the end of bans between two pulls panicked: the caller keeps the bans it was last told, and the
    /// next pull is a startup one.
    Failed {
        /// The pull; `None` between two.
        pull: Option<Pull>,
        /// Why.
        failure: Failure,
        /// The failures in a row, this one included.
        failures: u32,
        /// The time to the next pull.
        retry_in: Duration,
    },
}

/// A pull that ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pull {
    /// What it asked for.
    pub kind: Kind,
    /// The bytes of the body that were read.
    pub bytes: u64,
    /// The time it took, the reading of its answer and its bans included.
    pub took: Duration,
}

/// The thread, which ends when this is dropped: at once while it waits, and when its pull ends, within five minutes,
/// while it pulls. The drop does not wait for it, and the end of such a pull is not told.
#[derive(Debug)]
#[must_use = "the thread ends when this is dropped"]
pub struct Puller {
    orders: Sender<Order>,
}

/// What the thread is to do from now on.
struct Order {
    pull: Box<dyn FnMut(Kind) -> Pulled + Send>,
    pace: Pace,
    tell: Box<dyn FnMut(Event<'_>) + Send>,
}

/// Starts the thread, which does nothing before [`Puller::follow`].
///
/// # Errors
///
/// Returns the error of the system when it gives no thread.
pub fn start() -> io::Result<Puller> {
    let (orders, given) = mpsc::channel();
    thread::Builder::new()
        .name("foulwaf-lapi".to_owned())
        .spawn(move || run(&given))?;
    Ok(Puller { orders })
}

impl Puller {
    /// Pulls with `client` at once, then at `pace`, and calls `tell` with each [`Event`]. A panic of `tell` is caught, and
    /// the bans it was not told are told again.
    ///
    /// A thread that followed another client keeps its bans, each until its time, and the first answer of `client`
    /// replaces them. A pull that runs ends first, within five minutes, and what it gives is dropped untold.
    pub fn follow(&self, client: Client, pace: Pace, tell: impl FnMut(Event<'_>) + Send + 'static) {
        self.order(Order {
            pull: Box::new(move |kind| client.pull(kind)),
            pace,
            tell: Box::new(tell),
        });
    }

    fn order(&self, order: Order) {
        // It cannot fail: the thread ends with `self` alone.
        let _ = self.orders.send(order);
    }
}

fn run(orders: &Receiver<Order>) {
    let Ok(first) = orders.recv() else { return };
    let retry = retry();
    let begin = |store, Order { pull, pace, tell }| {
        let schedule = Schedule::new(pace, retry, Instant::now());
        State::new(store, pull, schedule, tell)
    };
    let mut state = begin(Store::default(), first);
    loop {
        let now = Instant::now();
        let next = state.next(now).saturating_duration_since(now);
        let message = match orders.recv_timeout(next) {
            Ok(order) => Ok(order),
            Err(RecvTimeoutError::Disconnected) => Err(TryRecvError::Disconnected),
            Err(RecvTimeoutError::Timeout) => state.step(&Instant::now, orders),
        };
        match message {
            Ok(order) => state = begin(state.store, order),
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => return,
        }
    }
}

/// The time from a failed pull to the next, of one thread: [`RETRY`], less a part of the spread drawn at random.
fn retry() -> Duration {
    // Its keys are random, and differ from one to the next.
    let drawn = RandomState::new().hash_one(());
    RETRY.saturating_sub(Duration::from_millis(drawn % RETRY_SPREAD_MS))
}

/// `delay` after `now`; no clock reaches the end of `Instant`.
fn after(now: Instant, delay: Duration) -> Instant {
    now.checked_add(delay).unwrap_or(now)
}

/// When the next pull is, and what it asks for.
#[derive(Debug)]
struct Schedule {
    pace: Pace,
    /// From the end of a pull that failed to the next, but for the first ones.
    retry: Duration,
    stage: Stage,
    due: Instant,
    /// The failures in a row.
    failures: u32,
}

#[derive(Clone, Copy, Debug)]
enum Stage {
    /// No pull has succeeded since this, the start, and the first minute was not over at the last one.
    Starting(Instant),
    /// The last pull succeeded; a startup pull is due at this time.
    Following(Instant),
    /// The last pull failed, and it was not one of the first minute.
    Failing,
}

impl Schedule {
    fn new(pace: Pace, retry: Duration, now: Instant) -> Self {
        Self {
            pace,
            retry,
            stage: Stage::Starting(now),
            due: now,
            failures: 0,
        }
    }

    fn kind(&self, now: Instant) -> Kind {
        match self.stage {
            Stage::Following(full) if now < full => Kind::Delta,
            _ => Kind::Startup,
        }
    }

    /// Plans the pull after one of `kind` that succeeded, and gives the failures in a row before it.
    fn succeeded(&mut self, kind: Kind, now: Instant) -> u32 {
        let full = match (kind, self.stage) {
            (Kind::Delta, Stage::Following(full)) => full,
            _ => after(now, self.pace.full_interval),
        };
        self.stage = Stage::Following(full);
        self.due = now
            .checked_add(self.pace.interval)
            .map_or(full, |due| due.min(full));
        mem::take(&mut self.failures)
    }

    /// Plans the pull after one that failed, and gives the delay to it (D232, D269).
    fn failed(&mut self, now: Instant) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let delay = match self.stage {
            Stage::Starting(since) if now.duration_since(since) < STARTUP => STARTUP_RETRY,
            Stage::Failing => self.retry,
            Stage::Starting(_) | Stage::Following(_) => {
                self.stage = Stage::Failing;
                self.pace.interval.min(self.retry)
            }
        };
        self.due = after(now, delay);
        delay
    }
}

/// What the thread owns.
struct State<Fetch, Tell> {
    pull: Fetch,
    tell: Tell,
    store: Store,
    schedule: Schedule,
    /// Whether the caller was told of all that `store` holds.
    told: bool,
}

impl<Fetch: FnMut(Kind) -> Pulled, Tell: FnMut(Event<'_>)> State<Fetch, Tell> {
    /// Begins with the bans of `store`, which another client may have given.
    fn new(store: Store, pull: Fetch, schedule: Schedule, tell: Tell) -> Self {
        Self {
            pull,
            tell,
            store,
            schedule,
            told: false,
        }
    }

    /// When to call [`State::step`] next, after a step that ended at `now`.
    fn next(&self, now: Instant) -> Instant {
        let due = self.schedule.due;
        self.store
            .next_expiry()
            .map_or(due, |expiry| due.min(expiry.max(after(now, EXPIRY))))
    }

    /// Pulls when a pull is due, or else ends the bans whose time has run out. Gives what `orders` had once the pull had
    /// ended: unless it was empty, the answer is dropped.
    fn step(
        &mut self,
        clock: &dyn Fn() -> Instant,
        orders: &Receiver<Order>,
    ) -> Result<Order, TryRecvError> {
        let started = clock();
        let due = self.schedule.due;
        // The bans whose time ran out before the pull was due end first, as it can last minutes: with a reload, it comes
        // right after another. None of them is left then, so the next step pulls.
        let overdue = self.store.next_expiry().is_some_and(|expiry| expiry <= due);
        let kind = (started >= due && !overdue).then(|| self.schedule.kind(started));
        let Pulled { bytes, answer } = match kind {
            Some(kind) => {
                tell(&mut self.tell, Event::Pulling);
                catch_unwind(AssertUnwindSafe(|| (self.pull)(kind))).unwrap_or(Pulled {
                    bytes: 0,
                    answer: Err(Failure::Panic),
                })
            }
            None => Pulled {
                bytes: 0,
                answer: Ok(Answer::default()),
            },
        };
        // Before the store takes the answer: the caller is not told of it, and would keep bans that the store no longer
        // has to end.
        let message = orders.try_recv();
        if !matches!(message, Err(TryRecvError::Empty)) {
            return message;
        }
        let done = answer.and_then(|answer| {
            catch_unwind(AssertUnwindSafe(|| self.apply(kind, answer, clock))).unwrap_or_else(
                |_| {
                    self.told = false;
                    Err(Failure::Panic)
                },
            )
        });
        let now = clock();
        let pull = kind.map(|kind| Pull {
            kind,
            bytes,
            took: now.duration_since(started),
        });
        match done {
            Ok((ignored, changes)) => {
                self.tell_changes(changes);
                if let Some(pull) = pull {
                    let failures = self.schedule.succeeded(pull.kind, now);
                    tell(
                        &mut self.tell,
                        Event::Pulled {
                            pull,
                            ignored: &ignored,
                            bans: &self.store,
                            failures,
                        },
                    );
                }
            }
            Err(failure) => {
                let retry_in = self.schedule.failed(now);
                let failures = self.schedule.failures;
                tell(
                    &mut self.tell,
                    Event::Failed {
                        pull,
                        failure,
                        failures,
                        retry_in,
                    },
                );
            }
        }
        message
    }

    /// Applies the answer to the pull of `kind`, or ends bans when there is none.
    fn apply(
        &mut self,
        kind: Option<Kind>,
        mut answer: Answer,
        clock: &dyn Fn() -> Instant,
    ) -> Result<(Ignored, Changes), Failure> {
        let ignored = mem::take(&mut answer.ignored);
        // A panic of the store drops it, half changed as it is. An empty one is left, which has nothing to end or to tell
        // before the next startup pull fills it.
        let mut store = mem::take(&mut self.store);
        let changes = match kind {
            Some(Kind::Startup) => Ok(store.replace(answer, clock())),
            Some(Kind::Delta) => store.apply(answer, clock()),
            None => Ok(store.expire(clock())),
        };
        self.store = store;
        Ok((ignored, changes?))
    }

    fn tell_changes(&mut self, changes: Changes) {
        if changes != Changes::default() || !self.told {
            let bans = &self.store;
            self.told = tell(&mut self.tell, Event::Changed { changes, bans });
        }
    }
}

/// Whether `event` was told without a panic, which must not end the thread (D40).
fn tell(to: &mut impl FnMut(Event<'_>), event: Event<'_>) -> bool {
    catch_unwind(AssertUnwindSafe(|| to(event))).is_ok()
}
