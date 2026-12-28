//! The thread that keeps the bans of a LAPI up to date, and when it pulls (D232, D254).

use std::convert::Infallible;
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

/// From a startup pull that succeeded to the next (D254).
const FULL: Duration = Duration::from_hours(1);

/// The least time from one look at the bans that are over to the next, as each reads every ban (D254).
const EXPIRY: Duration = Duration::from_secs(1);

/// What the thread tells its caller.
#[derive(Debug)]
pub enum Event<'puller> {
    /// A pull begins. Its [`Event::Pulled`] or [`Event::Failed`] follows, unless the [`Puller`] is dropped.
    Pulling,
    /// The bans are not what the caller was last told, by a pull or because the time of some ran out. It comes before the
    /// [`Event::Pulled`] of its pull, and never for a pull that changed nothing, but for the first that succeeds: the
    /// caller may hold the bans of another puller, which an empty answer ends too.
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
    /// Its drop is what the thread waits for.
    _alive: Sender<Infallible>,
}

/// Starts the thread: it pulls at once, then every `interval`, and calls `tell` with each [`Event`]. A panic of `tell` is
/// caught, and the bans it was not told are told again.
///
/// The caller must refuse an `interval` of zero, with which the thread pulls without a pause.
///
/// # Errors
///
/// Returns the error of the system when it gives no thread.
pub fn start(
    client: Client,
    interval: Duration,
    tell: impl FnMut(Event<'_>) + Send + 'static,
) -> io::Result<Puller> {
    spawn(move |kind| client.pull(kind), interval, tell)
}

fn spawn(
    pull: impl FnMut(Kind) -> Pulled + Send + 'static,
    interval: Duration,
    tell: impl FnMut(Event<'_>) + Send + 'static,
) -> io::Result<Puller> {
    let (alive, dropped) = mpsc::channel();
    thread::Builder::new()
        .name("foulwaf-lapi".to_owned())
        .spawn(move || {
            let mut state = State::new(pull, interval, tell, Instant::now());
            loop {
                let now = Instant::now();
                match dropped.recv_timeout(state.next(now).saturating_duration_since(now)) {
                    Ok(never) => match never {},
                    Err(RecvTimeoutError::Disconnected) => return,
                    Err(RecvTimeoutError::Timeout) => state.step(&Instant::now, &dropped),
                }
            }
        })?;
    Ok(Puller { _alive: alive })
}

/// `delay` after `now`; no clock reaches the end of `Instant`.
fn after(now: Instant, delay: Duration) -> Instant {
    now.checked_add(delay).unwrap_or(now)
}

/// When the next pull is, and what it asks for.
#[derive(Debug)]
struct Schedule {
    interval: Duration,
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
    /// So many pulls failed in a row, less those of the first minute.
    Failing(u32),
}

impl Schedule {
    fn new(interval: Duration, now: Instant) -> Self {
        Self {
            interval,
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
            _ => after(now, FULL),
        };
        self.stage = Stage::Following(full);
        self.due = now
            .checked_add(self.interval)
            .map_or(full, |due| due.min(full));
        mem::take(&mut self.failures)
    }

    /// Plans the pull after one that failed, and gives the delay to it (D232).
    fn failed(&mut self, now: Instant) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let delay = match self.stage {
            Stage::Starting(since) if now.duration_since(since) < STARTUP => STARTUP_RETRY,
            stage => {
                let before = match stage {
                    Stage::Failing(before) => before,
                    Stage::Starting(_) | Stage::Following(_) => 0,
                };
                self.stage = Stage::Failing(before.saturating_add(1));
                Duration::from_mins(match before {
                    0 => 5,
                    1 => 10,
                    _ => 15,
                })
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
    fn new(pull: Fetch, interval: Duration, tell: Tell, now: Instant) -> Self {
        Self {
            pull,
            tell,
            store: Store::default(),
            schedule: Schedule::new(interval, now),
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

    /// Pulls when a pull is due, or else ends the bans whose time has run out.
    fn step(&mut self, clock: &dyn Fn() -> Instant, dropped: &Receiver<Infallible>) {
        let started = clock();
        let kind = (started >= self.schedule.due).then(|| self.schedule.kind(started));
        if kind.is_some() {
            tell(&mut self.tell, Event::Pulling);
        }
        let mut bytes = 0;
        let done = catch_unwind(AssertUnwindSafe(|| self.work(kind, &mut bytes, clock)))
            .unwrap_or_else(|_| {
                self.told = false;
                Err(Failure::Panic)
            });
        if matches!(dropped.try_recv(), Err(TryRecvError::Disconnected)) {
            return;
        }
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
    }

    /// The part of a step that may panic: makes the pull of `kind` and applies its answer, or ends bans when there is none.
    fn work(
        &mut self,
        kind: Option<Kind>,
        bytes: &mut u64,
        clock: &dyn Fn() -> Instant,
    ) -> Result<(Ignored, Changes), Failure> {
        let mut answer = Answer::default();
        if let Some(kind) = kind {
            let pulled = (self.pull)(kind);
            *bytes = pulled.bytes;
            answer = pulled.answer?;
        }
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
