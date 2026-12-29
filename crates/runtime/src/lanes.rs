// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The evaluation queue (D266): a bounded lane, first in first out, for each size of request.
//!
//! The next job comes from the lane served least so far, in weighted bytes, so that a flood of large requests delays
//! the large ones and not the others. One lock guards the lanes, and nothing under it blocks, allocates or runs a
//! caller's code.

use std::collections::VecDeque;
use std::sync::PoisonError;
use std::time::{Duration, Instant};

use crate::sync::{Condvar, Mutex, MutexGuard};

/// What serving a request costs beyond its bytes, in bytes.
const FIXED_COST: usize = 512;

/// The lane of a request, by its bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lane {
    UpTo2K,
    UpTo8K,
    UpTo32K,
    Larger,
}

impl Lane {
    /// From the smallest requests to the largest.
    pub(crate) const ALL: [Self; 4] = [Self::UpTo2K, Self::UpTo8K, Self::UpTo32K, Self::Larger];

    fn of(bytes: usize) -> Self {
        match bytes {
            ..=2_048 => Self::UpTo2K,
            2_049..=8_192 => Self::UpTo8K,
            8_193..=32_768 => Self::UpTo32K,
            32_769.. => Self::Larger,
        }
    }

    /// What a byte counts for: lanes that all have jobs waiting are served bytes in inverse proportion.
    fn weight(self) -> usize {
        match self {
            Self::UpTo2K => 1,
            Self::UpTo8K => 2,
            Self::UpTo32K => 4,
            Self::Larger => 8,
        }
    }

    /// Its `lane` label.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::UpTo2K => "2k",
            Self::UpTo8K => "8k",
            Self::UpTo32K => "32k",
            Self::Larger => "larger",
        }
    }
}

/// Why a job was not queued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// Its lane is full.
    Full(Lane),
    /// The queue is closed.
    Closed,
}

/// A job out of the queue.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Taken<T> {
    pub(crate) job: T,
    pub(crate) lane: Lane,
    pub(crate) waited: Duration,
    /// It waited longer than its timeout.
    pub(crate) expired: bool,
}

struct Waiting<T> {
    job: T,
    bytes: usize,
    arrived: Instant,
    timeout: Duration,
}

struct Queue<T> {
    lane: Lane,
    jobs: VecDeque<Waiting<T>>,
    /// The weighted bytes served to this lane beyond those of the lane served last, as that one was chosen. It never
    /// passes the cost of one job, so it cannot overflow however long the agent runs. As the others are served it falls
    /// to 0 and no lower, so an idle lane saves up no credit; and it is 0 once no job waits, so that an old job does not
    /// hold back the next of its lane.
    ahead: usize,
}

struct State<T> {
    /// In the order of [`Lane::ALL`].
    queues: [Queue<T>; Lane::ALL.len()],
    closed: bool,
}

impl<T> State<T> {
    fn new(capacity: usize) -> Self {
        Self {
            queues: Lane::ALL.map(|lane| Queue {
                lane,
                jobs: VecDeque::with_capacity(capacity),
                ahead: 0,
            }),
            closed: false,
        }
    }

    fn queue(&mut self, lane: Lane) -> &mut Queue<T> {
        let [small, medium, large, larger] = &mut self.queues;
        match lane {
            Lane::UpTo2K => small,
            Lane::UpTo8K => medium,
            Lane::UpTo32K => large,
            Lane::Larger => larger,
        }
    }

    /// The next job at `now`: one that expired, which costs its lane nothing, or else the first of the lane that is the
    /// least ahead, the smaller one of two.
    fn take(&mut self, now: Instant) -> Option<Taken<T>> {
        let (queue, waited, expired) = self
            .queues
            .iter_mut()
            .filter_map(|queue| {
                let first = queue.jobs.front()?;
                let waited = now.saturating_duration_since(first.arrived);
                let expired = waited > first.timeout;
                Some((queue, waited, expired))
            })
            .min_by_key(|(queue, _, expired)| (!expired, queue.ahead))?;
        let Waiting { job, bytes, .. } = queue.jobs.pop_front()?;
        let lane = queue.lane;
        if !expired {
            let least = queue.ahead;
            let cost = bytes
                .saturating_add(FIXED_COST)
                .saturating_mul(lane.weight());
            queue.ahead = least.saturating_add(cost);
            for queue in &mut self.queues {
                queue.ahead = queue.ahead.saturating_sub(least);
            }
        }
        if self.queues.iter().all(|queue| queue.jobs.is_empty()) {
            for queue in &mut self.queues {
                queue.ahead = 0;
            }
        }
        Some(Taken {
            job,
            lane,
            waited,
            expired,
        })
    }
}

/// The queue between the threads that submit and the workers.
pub(crate) struct Lanes<T> {
    state: Mutex<State<T>>,
    /// Told of each job, and of the close.
    ready: Condvar,
    /// The slots of each lane.
    capacity: usize,
}

impl<T> Lanes<T> {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(State::new(capacity)),
            ready: Condvar::new(),
            capacity,
        }
    }

    /// No code panics under the lock; were it poisoned all the same, the jobs in it are whole.
    fn lock(&self) -> MutexGuard<'_, State<T>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues the job of a request of `bytes`, which expires once it has waited longer than `timeout`. A refused job is
    /// dropped, after the lock.
    pub(crate) fn push(
        &self,
        job: T,
        bytes: usize,
        arrived: Instant,
        timeout: Duration,
    ) -> Result<(), Refused> {
        let lane = Lane::of(bytes);
        let mut state = self.lock();
        if state.closed {
            return Err(Refused::Closed);
        }
        let jobs = &mut state.queue(lane).jobs;
        if jobs.len() >= self.capacity {
            return Err(Refused::Full(lane));
        }
        jobs.push_back(Waiting {
            job,
            bytes,
            arrived,
            timeout,
        });
        drop(state);
        self.ready.notify_one();
        Ok(())
    }

    /// The next job, once there is one; nothing once the queue is closed and empty.
    pub(crate) fn pop(&self) -> Option<Taken<T>> {
        let mut state = self.lock();
        loop {
            if let Some(taken) = state.take(Instant::now()) {
                return Some(taken);
            }
            if state.closed {
                return None;
            }
            state = self
                .ready
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Refuses the jobs to come; those queued are still served.
    pub(crate) fn close(&self) {
        self.lock().closed = true;
        self.ready.notify_all();
    }
}

/// The queue alone under Shuttle's schedules (D72): `just shuttle`.
// Two attributes, as `pool::schedules` has.
#[cfg(test)]
#[cfg(shuttle)]
mod schedules {
    use std::sync::Arc;

    use super::*;
    use crate::sync::thread;

    const HOUR: Duration = Duration::from_secs(3600);

    /// Submitters of small and large jobs race two workers and a close: each job accepted comes out once, and every
    /// worker ends. A worker that slept while a job waits would be a deadlock, which Shuttle reports.
    #[test]
    fn schedules_of_the_lanes() {
        shuttle::check_random(
            || {
                let lanes = Arc::new(Lanes::new(2));
                let workers: Vec<_> = (0..2)
                    .map(|_| {
                        let lanes = Arc::clone(&lanes);
                        thread::spawn(move || {
                            std::iter::from_fn(|| lanes.pop())
                                .map(|taken| taken.job)
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                let submitters: Vec<_> = [100, 5_000, 100_000]
                    .into_iter()
                    .map(|bytes| {
                        let lanes = Arc::clone(&lanes);
                        thread::spawn(move || {
                            (0..3)
                                .map(|index| (bytes, index))
                                .filter(|job| lanes.push(*job, bytes, Instant::now(), HOUR).is_ok())
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                let closer = {
                    let lanes = Arc::clone(&lanes);
                    thread::spawn(move || lanes.close())
                };
                let join = |threads: Vec<thread::JoinHandle<Vec<(usize, usize)>>>| {
                    let mut jobs: Vec<_> = threads
                        .into_iter()
                        .flat_map(|thread| thread.join().expect("a thread ends"))
                        .collect();
                    jobs.sort_unstable();
                    jobs
                };
                let accepted = join(submitters);
                closer.join().expect("the close ends");
                assert_eq!(join(workers), accepted);
            },
            5_000,
        );
    }

    /// With no close, a job for each worker wakes them all, two of them for one lane: none sleeps while a job waits.
    #[test]
    fn schedules_of_the_wake_ups() {
        shuttle::check_random(
            || {
                let lanes = Arc::new(Lanes::new(2));
                let workers: Vec<_> = (0..3)
                    .map(|_| {
                        let lanes = Arc::clone(&lanes);
                        thread::spawn(move || lanes.pop().map(|taken| taken.job))
                    })
                    .collect();
                for bytes in [100, 200, 100_000] {
                    assert_eq!(lanes.push(bytes, bytes, Instant::now(), HOUR), Ok(()));
                }
                let mut jobs: Vec<_> = workers
                    .into_iter()
                    .map(|worker| worker.join().expect("a worker ends"))
                    .collect();
                jobs.sort_unstable();
                assert_eq!(jobs, [Some(100), Some(200), Some(100_000)]);
            },
            5_000,
        );
    }
}

// Two attributes, as `pool::schedules` has. Shuttle's locks work in its own runs only.
#[cfg(test)]
#[cfg(not(shuttle))]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const HOUR: Duration = Duration::from_secs(3600);

    /// Adds a job that never expires.
    fn add<T>(state: &mut State<T>, job: T, bytes: usize, arrived: Instant) {
        state.queue(Lane::of(bytes)).jobs.push_back(Waiting {
            job,
            bytes,
            arrived,
            timeout: Duration::MAX,
        });
    }

    /// The bytes of a job in the middle of each lane.
    const SIZES: [usize; 4] = [1_000, 5_000, 20_000, 100_000];

    #[test]
    fn each_lane_ends_at_its_last_byte() {
        let edges = [0, 2_048, 2_049, 8_192, 8_193, 32_768, 32_769, usize::MAX];
        assert_eq!(
            edges.map(|bytes| Lane::of(bytes).label()),
            ["2k", "2k", "8k", "8k", "32k", "32k", "larger", "larger"]
        );
    }

    #[test]
    fn the_queues_are_in_the_order_of_the_lanes() {
        let mut state = State::<()>::new(1);
        assert_eq!(Lane::ALL.map(|lane| state.queue(lane).lane), Lane::ALL);
    }

    #[test]
    fn a_full_lane_refuses_its_own_jobs_only() {
        let lanes = Lanes::new(2);
        let push = |bytes| lanes.push(bytes, bytes, Instant::now(), HOUR);
        assert_eq!([push(40_000), push(50_000)], [Ok(()), Ok(())]);
        assert_eq!(push(60_000), Err(Refused::Full(Lane::Larger)));
        assert_eq!(push(100), Ok(()));
        let jobs = [(); 3].map(|()| lanes.pop().map(|taken| taken.job));
        assert_eq!(jobs, [Some(100), Some(40_000), Some(50_000)]);
        assert_eq!(push(60_000), Ok(()), "a slot is free again");
    }

    #[test]
    fn a_closed_queue_gives_what_it_holds_and_takes_no_more() {
        let lanes = Lanes::new(2);
        let push = |bytes| lanes.push(bytes, bytes, Instant::now(), HOUR);
        assert_eq!([push(100), push(40_000)], [Ok(()), Ok(())]);
        lanes.close();
        assert_eq!(push(100), Err(Refused::Closed));
        let jobs = [(); 3].map(|()| lanes.pop().map(|taken| taken.job));
        assert_eq!(jobs, [Some(100), Some(40_000), None]);
    }

    #[test]
    fn a_poisoned_lock_loses_no_job() {
        let lanes = Lanes::new(2);
        assert_eq!(lanes.push(1, 100, Instant::now(), HOUR), Ok(()));
        std::thread::scope(|scope| {
            let holder = scope.spawn(|| {
                let _state = lanes.state.lock();
                panic!("poisons the lock");
            });
            assert!(holder.join().is_err());
        });
        assert!(lanes.state.is_poisoned());
        assert_eq!(lanes.push(2, 100, Instant::now(), HOUR), Ok(()));
        let jobs = [(); 2].map(|()| lanes.pop().map(|taken| taken.job));
        assert_eq!(jobs, [Some(1), Some(2)]);
    }

    /// Expired jobs come out first, whatever their lane is ahead by, and leave the shares as they were.
    #[test]
    fn an_expired_job_comes_first_and_costs_its_lane_nothing() {
        let start = Instant::now();
        let now = start + Duration::from_secs(10);
        let mut state = State::new(4);
        for bytes in [1_000, 100_000] {
            add(&mut state, "served", bytes, start);
        }
        for (job, timeout) in [("late", 9_999), ("in time", 10_000)] {
            state.queue(Lane::Larger).jobs.push_back(Waiting {
                job,
                bytes: 100_000,
                arrived: start,
                timeout: Duration::from_millis(timeout),
            });
        }
        // Two lanes are ahead of the others, each by one job.
        for _ in 0..2 {
            assert_eq!(state.take(start).map(|taken| taken.job), Some("served"));
        }
        let ahead = state.queues.each_ref().map(|queue| queue.ahead);
        assert_eq!(ahead, [1_512, 0, 0, 8 * 100_512]);
        add(&mut state, "small", 100, start);
        let late = Taken {
            job: "late",
            lane: Lane::Larger,
            waited: Duration::from_secs(10),
            expired: true,
        };
        assert_eq!(state.take(now), Some(late));
        assert_eq!(state.queues.each_ref().map(|queue| queue.ahead), ahead);
        assert_eq!(state.take(now).map(|taken| taken.job), Some("small"));
        let last = state.take(now).map(|taken| (taken.job, taken.expired));
        assert_eq!(last, Some(("in time", false)));
    }

    /// A clock read before the job arrived is no wait.
    #[test]
    fn a_job_of_the_future_has_not_waited() {
        let now = Instant::now();
        let mut state = State::new(1);
        add(&mut state, (), 0, now + HOUR);
        assert_eq!(
            state.take(now).map(|taken| taken.waited),
            Some(Duration::ZERO)
        );
    }

    /// With jobs waiting in every lane, the bytes served halve from each lane to the next.
    #[test]
    fn full_lanes_share_the_bytes_by_weight() {
        let now = Instant::now();
        let mut state = State::new(1);
        for bytes in SIZES {
            add(&mut state, bytes, bytes, now);
        }
        let mut served = [0_usize; 4];
        for _ in 0..20_000 {
            let taken = state.take(now).expect("every lane has a job");
            for (lane, served) in Lane::ALL.into_iter().zip(&mut served) {
                if lane == taken.lane {
                    *served += taken.job + FIXED_COST;
                }
            }
            add(&mut state, taken.job, taken.job, now);
        }
        let weighted = [served[0], 2 * served[1], 4 * served[2], 8 * served[3]];
        let (least, most) = (weighted.iter().min(), weighted.iter().max());
        let (least, most) = (least.expect("four lanes"), most.expect("four lanes"));
        assert!(most - least <= 8 * 100_512, "{weighted:?}");
        assert!(*least > 9_000_000, "every lane is served: {weighted:?}");
    }

    /// A lane that was idle while another was served starts level with it: it does not make up for the time.
    #[test]
    fn an_idle_lane_saves_up_no_credit() {
        let now = Instant::now();
        let mut state = State::new(1);
        add(&mut state, "small", 1_000, now);
        for _ in 0..1_000 {
            add(&mut state, "small", 1_000, now);
            assert!(state.take(now).is_some());
        }
        for _ in 0..4 {
            add(&mut state, "large", 100_000, now);
            add(&mut state, "small", 1_000, now);
        }
        let order: Vec<_> = std::iter::from_fn(|| state.take(now))
            .map(|taken| taken.job)
            .collect();
        // The first large job, then every small one before the second: 8 × 100,512 bytes are more than theirs.
        let expected = [
            "large", "small", "small", "small", "small", "small", "large", "large", "large",
        ];
        assert_eq!(order, expected);
    }

    /// What a lane was served counts against the jobs that waited beside it, not against those that come later.
    #[test]
    fn the_lanes_are_level_once_no_job_waits() {
        let now = Instant::now();
        let mut state = State::new(1);
        add(&mut state, "upload", 1_000_000, now);
        assert_eq!(state.take(now).map(|taken| taken.job), Some("upload"));
        add(&mut state, "large", 100_000, now);
        for _ in 0..3 {
            add(&mut state, "small", 1_000, now);
        }
        let order: Vec<_> = std::iter::from_fn(|| state.take(now))
            .map(|taken| taken.job)
            .collect();
        assert_eq!(order, ["small", "large", "small", "small"]);
    }

    #[test]
    fn the_largest_size_there_is_overflows_nothing() {
        let now = Instant::now();
        let mut state = State::new(1);
        for _ in 0..4 {
            add(&mut state, usize::MAX, usize::MAX, now);
        }
        for _ in 0..3 {
            assert!(state.take(now).is_some());
        }
        assert_eq!(state.queue(Lane::Larger).ahead, usize::MAX);
        add(&mut state, 1, 1, now);
        assert_eq!(state.take(now).map(|taken| taken.job), Some(1));
    }

    proptest! {
        /// Whatever arrives and whenever a job is taken: a lane gives its jobs in their order, each once; no lane is
        /// ahead by more than its largest job costs; and a lane with a job waiting is never passed by more than that.
        #[test]
        fn lanes_keep_their_order_and_their_share(
            steps in prop::collection::vec(prop::option::of(0..200_000_usize), 1..400),
        ) {
            let now = Instant::now();
            let mut state = State::new(1);
            let mut waiting: [VecDeque<(usize, usize)>; 4] = Default::default();
            let check = |state: &mut State<(usize, usize)>, waiting: &mut [VecDeque<_>; 4]| {
                let taken = state.take(now);
                prop_assert_eq!(taken.is_none(), waiting.iter().all(VecDeque::is_empty));
                if let Some(taken) = taken {
                    let (_, queue) = Lane::ALL
                        .into_iter()
                        .zip(waiting)
                        .find(|(lane, _)| *lane == Lane::of(taken.job.1))
                        .expect("a lane");
                    prop_assert_eq!(Some(taken.job), queue.pop_front());
                    prop_assert!(!taken.expired);
                }
                for queue in &state.queues {
                    prop_assert!(queue.ahead <= queue.lane.weight() * (200_000 + FIXED_COST));
                }
                Ok(())
            };
            for (index, step) in steps.into_iter().enumerate() {
                if let Some(bytes) = step {
                    add(&mut state, (index, bytes), bytes, now);
                    let lane = Lane::ALL.into_iter().zip(&mut waiting).find(|(lane, _)| *lane == Lane::of(bytes));
                    lane.expect("a lane").1.push_back((index, bytes));
                } else {
                    check(&mut state, &mut waiting)?;
                }
            }
            while waiting.iter().any(|queue| !queue.is_empty()) {
                check(&mut state, &mut waiting)?;
            }
        }
    }
}
