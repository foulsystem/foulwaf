// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The evaluation pool (D40): N threads behind one bounded queue, [`Lanes`].
//!
//! A full lane answers at once, and a free worker takes a job of any lane. Dropping the pool closes the queue; the
//! workers finish what is queued and exit.

use std::any::Any;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use foulwaf_engine::{Program, RuleProfile};

use crate::access::Match;
use crate::audit::{self, AuditQueue, Redaction};
use crate::config::{AuditLevel, OnTimeout};
use crate::geo::Location;
use crate::lanes::{Lanes, Refused, Taken};
use crate::profile::Profiles;
use crate::request::{self, Evaluation, Failure, Request, Summary};
use crate::sync::thread::{self, JoinHandle};
use crate::telemetry::{self, Counters, Meters};

/// What a submitted request comes back through. It can be awaited by any executor or blocked on (`recv`).
pub type Reply = oneshot::Receiver<Result<Summary, Failure>>;

/// A submitted request.
#[derive(Debug)]
pub struct Submitted {
    /// Its verdict, or its failure, once there is one.
    pub reply: Reply,
    /// Where its client is, for the integration to say with the reply, whichever it is. Nothing when no application
    /// takes the request and no condition of a route looked it up, or when a list of `deny` answers it (D234, D249).
    pub location: Location,
}

/// How the pool runs one request on one program, up to a deadline (D85), adding the cost of each rule to the
/// thread's profile when there is one (D190). [`evaluate`](crate::request::evaluate) in production; a test puts its
/// own to hold a thread or to panic.
pub(crate) type Evaluator = dyn Fn(&Program, &Request, Option<Instant>, Option<&mut RuleProfile>) -> Result<Evaluation, Failure>
    + Send
    + Sync;

/// The program a request was assigned at submission, what identifies it, and its application's evaluation
/// budget (D85).
#[derive(Clone, Debug)]
pub(crate) struct Selected {
    /// The handles of its metrics (D205), which hold the application's name.
    pub(crate) meters: Arc<Meters>,
    pub(crate) program: Arc<Program>,
    pub(crate) sha256: Arc<str>,
    pub(crate) evaluation_timeout: Duration,
    pub(crate) on_timeout: OnTimeout,
    /// The application's audit level, if set (D79).
    pub(crate) audit: Option<AuditLevel>,
    /// Its `audit_slow_threshold`, if set (D152).
    pub(crate) audit_slow_threshold: Option<Duration>,
    /// What its records hide (D79, D151).
    pub(crate) redaction: Arc<Redaction>,
    /// What the application's `allow` and `deny` say of the request, when an entry holds its client (D240).
    pub(crate) access: Option<Match>,
    /// Where the databases of `geo` say its client is (D234).
    pub(crate) location: Location,
}

impl Selected {
    /// The application's name.
    pub(crate) fn application(&self) -> &Arc<str> {
        self.meters.application()
    }

    /// Hands the writer the record of `request`, if its level writes one.
    fn log(
        &self,
        audit: &AuditQueue,
        request: &Request,
        evaluation: &Evaluation,
        answer: &Result<Summary, Failure>,
        waited: Duration,
    ) {
        let origin = audit::Origin {
            sha256: &self.sha256,
            application: self.application(),
            route: self.meters.route().map(|route| &**route),
            access: self.access.as_ref(),
            location: &self.location,
            level: self.audit,
            slow_threshold: self.audit_slow_threshold,
            redaction: &self.redaction,
        };
        if let Some(record) = audit::record(
            SystemTime::now(),
            &origin,
            request,
            evaluation,
            answer,
            waited,
        ) {
            audit.push(record);
        }
    }

    /// The failure of a request whose handling panicked, counted and logged (D40).
    fn panicked(
        &self,
        counters: &Counters,
        request: &Request,
        payload: &(dyn Any + Send),
        took: Duration,
    ) -> Failure {
        let failure = Failure::Panicked;
        counters.failed_transaction(&failure, &self.meters, took);
        log_panic(Some(self.application()), request, payload);
        failure
    }
}

/// Logs the panic of the handling of `request`, whose application there may not be yet.
pub(crate) fn log_panic(application: Option<&str>, request: &Request, payload: &(dyn Any + Send)) {
    tracing::error!(
        application,
        id = %request.id,
        panic = panic_message(payload),
        "the handling of a request panicked; the thread keeps serving"
    );
}

struct Job {
    selected: Selected,
    request: Request,
    /// The span current at submission, on the integration's thread: the worker enters it around the evaluation
    /// (D170).
    parent: tracing::Span,
    reply: oneshot::Sender<Result<Summary, Failure>>,
}

/// A reply that is already there.
pub(crate) fn replied(answer: Result<Summary, Failure>) -> Reply {
    let (sender, receiver) = oneshot::channel();
    // The receiver is in hand, so the send cannot fail.
    let _ = sender.send(answer);
    receiver
}

pub(crate) struct Pool {
    lanes: Arc<Lanes<Job>>,
    workers: Vec<JoinHandle<()>>,
    /// For the requests answered without an evaluation.
    audit: Option<AuditQueue>,
    counters: Arc<Counters>,
}

impl std::fmt::Debug for Pool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pool")
            .field("workers", &self.workers.len())
            .finish_non_exhaustive()
    }
}

impl Pool {
    pub(crate) fn start(
        workers: usize,
        queue_size: usize,
        evaluator: &Arc<Evaluator>,
        audit: Option<&AuditQueue>,
        counters: Arc<Counters>,
        profiles: &[Arc<Profiles>],
    ) -> io::Result<Self> {
        // Before the threads: were one not to start, dropping the pool ends the others.
        let mut pool = Self {
            lanes: Arc::new(Lanes::new(queue_size)),
            workers: Vec::with_capacity(workers),
            audit: audit.cloned(),
            counters,
        };
        for index in 0..workers {
            let worker = Worker {
                lanes: Arc::clone(&pool.lanes),
                evaluator: Arc::clone(evaluator),
                audit: audit.cloned(),
                counters: Arc::clone(&pool.counters),
                // Worker `index` keeps the profiles at `index`, when the rule profile is on (D190).
                profiles: profiles.get(index).cloned(),
            };
            pool.workers.push(
                thread::Builder::new()
                    .name(format!("foulwaf-eval-{index}"))
                    .spawn(move || {
                        // `evaluate` guards the evaluation. A panic in the little left outside, as a metric or the
                        // waker of a reply, costs that one job and not the thread: no one else might serve the queue.
                        while catch_unwind(AssertUnwindSafe(|| worker.run())).is_err() {}
                    })?,
            );
        }
        Ok(pool)
    }

    /// Answers `request` with `summary`, which its application's `allow` or `deny` decided, on the caller's thread and
    /// without an evaluation: its record holds no rule, and scores and times of 0 (D240).
    pub(crate) fn answer(&self, selected: &Selected, request: &Request, summary: Summary) -> Reply {
        // As in a worker: a panic answers this request, and the integration's thread keeps serving (D40).
        let answer = catch_unwind(AssertUnwindSafe(|| {
            let answer = Ok(summary);
            if let Some(audit) = &self.audit {
                selected.log(
                    audit,
                    request,
                    &Evaluation::default(),
                    &answer,
                    Duration::ZERO,
                );
            }
            answer.inspect(|summary| telemetry::unevaluated(&selected.meters, summary))
        }));
        match answer {
            Ok(answer) => replied(answer),
            Err(payload) => self.panicked(selected, request, payload.as_ref()),
        }
    }

    /// Answers `request`, whose handling panicked on the caller's thread (D40).
    pub(crate) fn panicked(
        &self,
        selected: &Selected,
        request: &Request,
        payload: &(dyn Any + Send),
    ) -> Reply {
        replied(Err(selected.panicked(
            &self.counters,
            request,
            payload,
            Duration::ZERO,
        )))
    }

    /// Queues the request, or answers it at once when its lane is full.
    pub(crate) fn submit(&self, selected: Selected, request: Request, timeout: Duration) -> Reply {
        let meters = Arc::clone(&selected.meters);
        let (reply, receiver) = oneshot::channel();
        let bytes = request.bytes();
        let job = Job {
            selected,
            request,
            parent: tracing::Span::current(),
            reply,
        };
        self.counters.queued();
        match self.lanes.push(job, bytes, Instant::now(), timeout) {
            Ok(()) => receiver,
            Err(refused) => {
                self.counters.dequeued();
                let failure = match refused {
                    Refused::Full(lane) => {
                        telemetry::queue_error(lane, &Failure::QueueFull);
                        Failure::QueueFull
                    }
                    Refused::Closed => Failure::Stopped,
                };
                self.counters
                    .failed_transaction(&failure, &meters, Duration::ZERO);
                replied(Err(failure))
            }
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.lanes.close();
        for worker in self.workers.drain(..) {
            // The thread catches every panic, which the panic hook reported.
            let _ = worker.join();
        }
    }
}

struct Worker {
    lanes: Arc<Lanes<Job>>,
    evaluator: Arc<Evaluator>,
    audit: Option<AuditQueue>,
    counters: Arc<Counters>,
    profiles: Option<Arc<Profiles>>,
}

impl Worker {
    /// Never inlined, for `benches/request.rs`, which counts the function that calls it.
    #[inline(never)]
    fn run(&self) {
        while let Some(taken) = self.lanes.pop() {
            self.counters.dequeued();
            let _busy = self.counters.busy();
            self.handle(taken);
        }
    }

    fn handle(&self, taken: Taken<Job>) {
        let Taken {
            job:
                Job {
                    selected,
                    request,
                    parent,
                    reply,
                },
            lane,
            waited,
            expired,
        } = taken;
        telemetry::queue_wait(&selected.meters, waited);
        let answer = if expired {
            let failure = Failure::Expired;
            telemetry::queue_error(lane, &failure);
            self.counters
                .failed_transaction(&failure, &selected.meters, waited);
            Err(failure)
        } else {
            self.evaluate(&selected, &request, &parent, waited)
        };
        // The receiver is gone when the integration gave up on the request (HAProxy's own timeout): nothing to do.
        let _ = reply.send(answer);
    }

    fn evaluate(
        &self,
        selected: &Selected,
        request: &Request,
        parent: &tracing::Span,
        waited: Duration,
    ) -> Result<Summary, Failure> {
        let application: &str = selected.application();
        let started = Instant::now();
        // The span of the request on the integration's thread is entered here too: the evaluation's spans are its
        // children, and a filter on its fields reaches them (D170).
        let _parent = parent.enter();
        let span = tracing::debug_span!("evaluate", application, id = %request.id);
        let _entered = span.enter();
        // The guard covers the metrics, the audit line and the summary too: a panic anywhere in the job answers
        // that one request and the thread keeps serving (D40).
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            // The deadline starts when the worker takes the job (D85).
            let deadline = deadline_in(selected.evaluation_timeout);
            let evaluate = |profile: Option<&mut RuleProfile>| {
                (self.evaluator)(&selected.program, request, deadline, profile)
            };
            let evaluated = match &self.profiles {
                Some(profiles) => {
                    profiles.with(selected.application(), &selected.program, evaluate)
                }
                None => evaluate(None),
            };
            let evaluation = match evaluated {
                Ok(evaluation) => evaluation,
                Err(failure) => {
                    self.counters.failed_transaction(
                        &failure,
                        &selected.meters,
                        waited + started.elapsed(),
                    );
                    return Err(failure);
                }
            };
            let answer = request::answer(&evaluation.verdict, selected.on_timeout);
            // The line is built and pushed before any counter moves: a panic in either leaves the counters as they
            // were, so the panic arm below counts the request once.
            if let Some(audit) = &self.audit {
                selected.log(audit, request, &evaluation, &answer, waited);
            }
            telemetry::transaction(&selected.meters, &evaluation, &answer, waited);
            // An evaluation that passed its deadline counts whatever `on_timeout` answered, phase 5 included.
            if evaluation.verdict.deadline_exceeded.is_some() {
                self.counters.timeout(selected.application());
            }
            if let Err(failure) = &answer {
                // The transaction is counted above, with the answer as its outcome.
                self.counters.failure(failure);
            }
            answer
        }));
        match outcome {
            Ok(answer) => {
                tracing::debug!(elapsed = ?started.elapsed(), ok = answer.is_ok(), "evaluated");
                answer
            }
            Err(payload) => Err(selected.panicked(
                &self.counters,
                request,
                payload.as_ref(),
                waited + started.elapsed(),
            )),
        }
    }
}

/// The deadline of an evaluation that may take `budget` from now. `checked_add` overflows only past `Instant`'s range:
/// there is no deadline then.
fn deadline_in(budget: Duration) -> Option<Instant> {
    Instant::now().checked_add(budget)
}

fn panic_message(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("not a string")
}

/// The pool and the audit writer under Shuttle's schedules (D72): `just shuttle`.
// Two attributes, not `cfg(all(test, shuttle))`: cargo-mutants skips an item only on a `cfg` whose top level names
// `test` (v27.1.0 `src/visit.rs:873-890`), and would mutate the helpers here.
#[cfg(test)]
#[cfg(shuttle)]
mod schedules {
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::PoisonError;

    use foulwaf_engine::{Connection, Interruption, Phase, Resolver, Source, Verdict};

    use super::*;

    struct NoIncludes;

    impl Resolver for NoIncludes {
        fn resolve(&self, _: &str) -> Option<Vec<u8>> {
            None
        }
    }

    /// A sink that keeps what it is given.
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for Kept {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn request(id: String, body: usize) -> Request {
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        Request {
            application: None,
            id,
            connection: Connection {
                client_addr: localhost,
            },
            client_port: 40_000,
            server: ([127, 0, 0, 1], 80).into(),
            method: b"GET".to_vec(),
            uri: b"/".to_vec(),
            proto: b"HTTP/1.1".to_vec(),
            headers: Vec::new(),
            body: vec![b'a'; body],
            body_truncated: None,
        }
    }

    /// Submitters racing two workers over two lanes of two, every evaluation logged through an audit channel of two:
    /// each request gets exactly one answer, the counters account for every refusal and every dropped line, and
    /// dropping the pool and the writer ends every thread.
    #[test]
    fn schedules() {
        let source = Source {
            name: "empty.conf",
            text: b"",
        };
        let program =
            Arc::new(Program::compile(&[source], &NoIncludes).expect("an empty program compiles"));
        shuttle::check_random(
            move || {
                let evaluator: Arc<Evaluator> = Arc::new(
                    |_: &Program, _: &Request, _: Option<Instant>, _: Option<&mut RuleProfile>| {
                        Ok(Evaluation {
                            verdict: Verdict {
                                would_interrupt: Some(Interruption {
                                    rule_id: 949_110,
                                    status: 403,
                                    phase: Phase::RequestHeaders,
                                }),
                                ..Verdict::default()
                            },
                            ..Evaluation::default()
                        })
                    },
                );
                let counters = Arc::new(Counters::default());
                let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
                let (queue, writer) =
                    audit::spawn(Box::new(Kept(Arc::clone(&kept))), 2, Arc::clone(&counters))
                        .expect("the writer starts");
                let pool = Arc::new(
                    Pool::start(2, 2, &evaluator, Some(&queue), Arc::clone(&counters), &[])
                        .expect("the pool starts"),
                );
                let selected = Selected {
                    meters: Arc::new(Meters::new(Arc::from("main"))),
                    program: Arc::clone(&program),
                    sha256: Arc::from("h"),
                    evaluation_timeout: Duration::from_secs(3600),
                    on_timeout: OnTimeout::Error,
                    audit: None,
                    audit_slow_threshold: None,
                    redaction: Arc::default(),
                    access: None,
                    location: Location::default(),
                };
                let submitters: Vec<_> = (0..3)
                    .map(|submitter| {
                        let pool = Arc::clone(&pool);
                        let selected = selected.clone();
                        thread::spawn(move || {
                            [0, 40_000].map(|body| {
                                let id = format!("{submitter}-{body}");
                                pool.submit(
                                    selected.clone(),
                                    request(id, body),
                                    Duration::from_secs(3600),
                                )
                            })
                        })
                    })
                    .collect();
                let replies: Vec<Reply> = submitters
                    .into_iter()
                    .flat_map(|submitter| submitter.join().expect("a submitter ends"))
                    .collect();
                let (mut answered, mut refused) = (0_u64, 0_u64);
                for reply in replies {
                    // A blocking receive would stall Shuttle's scheduler: poll and yield to the workers.
                    let answer = loop {
                        match reply.try_recv() {
                            Ok(answer) => break answer,
                            Err(oneshot::TryRecvError::Empty) => thread::yield_now(),
                            Err(oneshot::TryRecvError::Disconnected) => {
                                panic!("a job was lost unanswered")
                            }
                        }
                    };
                    match answer {
                        Ok(_) => answered += 1,
                        Err(Failure::QueueFull) => refused += 1,
                        Err(failure) => panic!("unexpected failure: {failure:?}"),
                    }
                }
                drop(pool);
                drop(queue);
                drop(writer);
                let stats = counters.stats();
                assert_eq!(answered + refused, 6);
                assert!(answered >= 4, "each lane holds two jobs");
                assert_eq!(stats.queue_rejected, refused);
                #[expect(clippy::naive_bytecount, reason = "a few short lines")]
                let lines = kept
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .iter()
                    .filter(|byte| **byte == b'\n')
                    .count();
                let lines = u64::try_from(lines).expect("a few lines");
                assert_eq!(stats.audit_lines, lines);
                assert_eq!(stats.audit_dropped_write_error, 0);
                assert_eq!(lines + stats.audit_dropped_full, answered);
            },
            1_000,
        );
    }
}

#[cfg(test)]
mod tests {
    use foulwaf_engine::{Connection, Resolver};

    use super::*;
    use crate::lanes::Lane;
    use crate::testmetrics::Recorded;

    struct NoIncludes;

    impl Resolver for NoIncludes {
        fn resolve(&self, _: &str) -> Option<Vec<u8>> {
            None
        }
    }

    /// A job that expired is answered without its evaluation and counted under its lane.
    #[test]
    fn an_expired_job_is_counted_under_its_lane() {
        let worker = Worker {
            lanes: Arc::new(Lanes::new(1)),
            evaluator: Arc::new(
                |_: &Program, _: &Request, _: Option<Instant>, _: Option<&mut RuleProfile>| {
                    panic!("an expired job is not evaluated")
                },
            ),
            audit: None,
            counters: Arc::default(),
            profiles: None,
        };
        let (reply, receiver) = oneshot::channel();
        let localhost = std::net::Ipv4Addr::LOCALHOST.into();
        let job = Job {
            selected: Selected {
                meters: Arc::new(Meters::new(Arc::from("main"))),
                program: Arc::new(Program::compile(&[], &NoIncludes).expect("nothing compiles")),
                sha256: Arc::from("h"),
                evaluation_timeout: Duration::from_secs(3600),
                on_timeout: OnTimeout::Error,
                audit: None,
                audit_slow_threshold: None,
                redaction: Arc::default(),
                access: None,
                location: Location::default(),
            },
            request: Request {
                application: None,
                id: String::new(),
                connection: Connection {
                    client_addr: localhost,
                },
                client_port: 40_000,
                server: (localhost, 80).into(),
                method: Vec::new(),
                uri: Vec::new(),
                proto: Vec::new(),
                headers: Vec::new(),
                body: Vec::new(),
                body_truncated: None,
            },
            parent: tracing::Span::none(),
            reply,
        };
        let recorded = Recorded::default();
        metrics::with_local_recorder(&recorded, || {
            worker.handle(Taken {
                job,
                lane: Lane::UpTo32K,
                waited: Duration::from_secs(1),
                expired: true,
            });
        });
        assert!(matches!(receiver.try_recv(), Ok(Err(Failure::Expired))));
        let series = "foulwaf_queue_errors_total{lane=32k,kind=expired}";
        assert_eq!(recorded.get(series), Some(1.0));
    }

    #[test]
    fn a_budget_past_the_end_of_time_is_no_deadline() {
        assert_eq!(deadline_in(Duration::MAX), None);
        assert!(deadline_in(Duration::from_secs(1)).is_some());
    }
}

/// Properties over any pool and any load (D73): every request gets exactly one answer, the one its evaluation
/// gives or `QueueFull`, and the counters account for each. Shuttle (`schedules`) explores the interleavings of one
/// shape; this explores the shapes.
// Two attributes, as `schedules` has.
#[cfg(test)]
#[cfg(not(shuttle))]
mod properties {
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Condvar, PoisonError};

    use foulwaf_engine::{Connection, Interruption, Phase, Resolver, Source, Verdict};
    use proptest::prelude::*;

    use super::*;

    /// What the evaluation of one request does.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Outcome {
        /// Passes, and is not logged.
        Pass,
        /// Would interrupt, and is logged.
        Logged,
        /// Fails.
        Fails,
        /// Panics.
        Panics,
        /// Passes its deadline in phase 2 with no interruption, and is logged.
        TimedOut,
        /// Passes its deadline in phase 5 only, and is logged: `on_timeout` does not apply.
        TimedOutLate,
    }

    struct NoIncludes;

    impl Resolver for NoIncludes {
        fn resolve(&self, _: &str) -> Option<Vec<u8>> {
            None
        }
    }

    /// A sink that keeps what it is given.
    struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for Kept {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Shut until every request was submitted, so that the queue fills.
    #[derive(Default)]
    struct Gate {
        open: std::sync::Mutex<bool>,
        opened: Condvar,
    }

    impl Gate {
        fn wait(&self) {
            let open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
            let _open = self
                .opened
                .wait_while(open, |open| !*open)
                .unwrap_or_else(PoisonError::into_inner);
        }

        fn open(&self) {
            *self.open.lock().unwrap_or_else(PoisonError::into_inner) = true;
            self.opened.notify_all();
        }
    }

    /// A body that puts a request in each lane.
    const BODIES: [usize; 4] = [0, 5_000, 20_000, 40_000];

    fn request(index: usize, body: usize) -> Request {
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        Request {
            application: None,
            id: index.to_string(),
            connection: Connection {
                client_addr: localhost,
            },
            client_port: 40_000,
            server: ([127, 0, 0, 1], 80).into(),
            method: b"GET".to_vec(),
            uri: b"/".to_vec(),
            proto: b"HTTP/1.1".to_vec(),
            headers: Vec::new(),
            body: vec![b'a'; body],
            body_truncated: None,
        }
    }

    fn outcome() -> impl Strategy<Value = Outcome> {
        prop::sample::select(
            &[
                Outcome::Pass,
                Outcome::Logged,
                Outcome::Fails,
                Outcome::Panics,
                Outcome::TimedOut,
                Outcome::TimedOutLate,
            ][..],
        )
    }

    fn on_timeout() -> impl Strategy<Value = OnTimeout> {
        prop::sample::select(&[OnTimeout::Error, OnTimeout::Pass, OnTimeout::Deny][..])
    }

    proptest! {
        #[test]
        fn every_request_gets_one_answer_and_is_counted(
            workers in 1..4_usize,
            queue_size in 1..8_usize,
            audit_size in 1..4_usize,
            submitters in 1..4_usize,
            load in prop::collection::vec((outcome(), 0..BODIES.len()), 1..24),
            on_timeout in on_timeout(),
        ) {
            let source = Source { name: "empty.conf", text: b"" };
            let program = Arc::new(Program::compile(&[source], &NoIncludes).expect("an empty program compiles"));
            let gate = Arc::new(Gate::default());
            let (outcomes, lanes): (Vec<_>, Vec<_>) = load.into_iter().unzip();
            let outcomes = Arc::new(outcomes);
            let evaluator: Arc<Evaluator> = {
                let (gate, outcomes) = (Arc::clone(&gate), Arc::clone(&outcomes));
                Arc::new(move |_: &Program, request: &Request, _: Option<Instant>, _: Option<&mut RuleProfile>| {
                    gate.wait();
                    let index: usize = request.id.parse().expect("an index");
                    let would_interrupt = Some(Interruption { rule_id: 949_110, status: 403, phase: Phase::RequestHeaders });
                    match outcomes[index] {
                        Outcome::Pass => Ok(Evaluation::default()),
                        Outcome::Logged => Ok(Evaluation {
                            verdict: Verdict { would_interrupt, ..Verdict::default() },
                            ..Evaluation::default()
                        }),
                        Outcome::Fails => Err(Failure::UnknownApplication(request.id.clone())),
                        Outcome::Panics => panic!("the evaluation of {} panics", request.id),
                        Outcome::TimedOut => Ok(Evaluation {
                            verdict: Verdict { deadline_exceeded: Some(Phase::RequestBody), ..Verdict::default() },
                            ..Evaluation::default()
                        }),
                        Outcome::TimedOutLate => Ok(Evaluation {
                            verdict: Verdict { deadline_exceeded: Some(Phase::Logging), ..Verdict::default() },
                            ..Evaluation::default()
                        }),
                    }
                })
            };
            let counters = Arc::new(Counters::default());
            let kept = Arc::new(std::sync::Mutex::new(Vec::new()));
            // One tuple, not two bindings: it drops the queue before the writer, whose drop waits for a thread that
            // ends once the queue is gone. A failing case then unwinds instead of hanging, and proptest can shrink it.
            let trail = audit::spawn(Box::new(Kept(Arc::clone(&kept))), audit_size, Arc::clone(&counters))
                .expect("the writer starts");
            let (queue, _) = &trail;
            let pool = Pool::start(workers, queue_size, &evaluator, Some(queue), Arc::clone(&counters), &[])
                .expect("the pool starts");
            let selected = Selected {
                meters: Arc::new(Meters::new(Arc::from("main"))),
                program,
                sha256: Arc::from("h"),
                evaluation_timeout: Duration::from_secs(3600),
                on_timeout,
                audit: None,
                    audit_slow_threshold: None,
                redaction: Arc::default(),
                access: None,
                location: Location::default(),
            };
            let replies: Vec<(usize, Reply)> = std::thread::scope(|scope| {
                let handles: Vec<_> = (0..submitters)
                    .map(|submitter| {
                        let (pool, selected, lanes) = (&pool, &selected, &lanes);
                        scope.spawn(move || {
                            (submitter..lanes.len())
                                .step_by(submitters)
                                .map(|index| (index, pool.submit(selected.clone(), request(index, BODIES[lanes[index]]), Duration::from_secs(3600))))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                handles.into_iter().flat_map(|handle| handle.join().expect("a submitter ends")).collect()
            });
            gate.open();
            let mut accepted = [0_usize; BODIES.len()];
            let (mut refused, mut logged, mut panics, mut fails, mut timed_out, mut answered_by_timeout) = (0_u64, 0_u64, 0_u64, 0_u64, 0_u64, 0_u64);
            for (index, reply) in replies {
                // A oneshot holds one answer at most; `recv` fails if the job was dropped unanswered.
                let answer = reply.recv().expect("an answer");
                if matches!(answer, Err(Failure::QueueFull)) {
                    refused += 1;
                    continue;
                }
                accepted[lanes[index]] += 1;
                match (outcomes[index], answer) {
                    (Outcome::Pass, Ok(_)) => {}
                    (Outcome::Logged, Ok(_)) => logged += 1,
                    (Outcome::Fails, Err(Failure::UnknownApplication(_))) => fails += 1,
                    (Outcome::Panics, Err(Failure::Panicked)) => panics += 1,
                    (Outcome::TimedOut, Err(Failure::Timeout)) if on_timeout == OnTimeout::Error => { logged += 1; timed_out += 1; answered_by_timeout += 1; }
                    // `pass` answers pass and `deny` answers the deny, as `on_timeout` says.
                    (Outcome::TimedOut, Ok(summary)) if on_timeout != OnTimeout::Error && summary.denial.is_some() == (on_timeout == OnTimeout::Deny) => { logged += 1; timed_out += 1; }
                    // A deadline that passes only in phase 5 leaves the answer as it was: counted, not answered.
                    (Outcome::TimedOutLate, Ok(summary)) if summary.denial.is_none() => { logged += 1; timed_out += 1; }
                    (outcome, answer) => prop_assert!(false, "{outcome:?} answered {answer:?}"),
                }
            }
            drop(pool);
            drop(trail);
            // What each lane holds of the requests sent to it, whatever the others hold.
            let held = [0, 1, 2, 3].map(|lane| lanes.iter().filter(|of| **of == lane).count().min(queue_size));
            for (accepted, held) in accepted.iter().zip(held) {
                prop_assert!(*accepted >= held, "a lane holds {queue_size} jobs: {accepted:?}");
            }
            let (accepted, held): (usize, usize) = (accepted.iter().sum(), held.iter().sum());
            prop_assert!(accepted <= workers + held, "{accepted} accepted by {workers} workers");
            let stats = counters.stats();
            prop_assert_eq!(stats.queue_rejected, refused);
            prop_assert_eq!(stats.panics, panics);
            prop_assert_eq!(stats.unknown_application, fails);
            // Each timed-out evaluation counts once, and is an error only when `on_timeout` says so and it stopped
            // phase 1 or 2.
            prop_assert_eq!(stats.timeouts, timed_out);
            prop_assert_eq!(stats.timeout_errors, if on_timeout == OnTimeout::Error { answered_by_timeout } else { 0 });
            #[expect(clippy::naive_bytecount, reason = "a few short lines")]
            let lines = kept.lock().unwrap_or_else(PoisonError::into_inner).iter().filter(|byte| **byte == b'\n').count();
            let lines = u64::try_from(lines).expect("a few lines");
            prop_assert_eq!(stats.audit_lines, lines);
            prop_assert_eq!(stats.audit_dropped_write_error, 0);
            prop_assert_eq!(lines + stats.audit_dropped_full, logged);
        }
    }
}
