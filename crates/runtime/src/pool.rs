//! The evaluation pool (D40): N threads behind one bounded queue.
//!
//! `std::sync::mpsc::sync_channel` is the queue: `try_send` is the immediate "queue full" answer, and the workers
//! share the receiver behind a mutex that is held only while waiting for a job, never while evaluating. Dropping the
//! pool closes the queue; the workers finish what is queued and exit.

use std::any::Any;
use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use foulwaf_engine::Program;

use crate::audit::{self, AuditQueue};
use crate::request::{Evaluation, Failure, Request, Summary};
use crate::telemetry::{self, Counters};

/// What a submitted request comes back through. It can be awaited by any executor or blocked on (`recv`).
pub type Reply = oneshot::Receiver<Result<Summary, Failure>>;

/// How the pool runs one request on one program. [`evaluate`](crate::request::evaluate) in production; a test puts
/// its own to hold a thread or to panic.
pub(crate) type Evaluator = dyn Fn(&Program, &Request) -> Result<Evaluation, Failure> + Send + Sync;

/// The program a request was assigned at submission, and what identifies it.
#[derive(Clone, Debug)]
pub(crate) struct Selected {
    pub(crate) application: Arc<str>,
    pub(crate) program: Arc<Program>,
    pub(crate) sha256: Arc<str>,
}

struct Job {
    selected: Selected,
    request: Request,
    arrived: Instant,
    timeout: Duration,
    reply: oneshot::Sender<Result<Summary, Failure>>,
}

/// A reply that is already an error.
pub(crate) fn failed(failure: Failure) -> Reply {
    let (sender, receiver) = oneshot::channel();
    // The receiver is in hand, so the send cannot fail.
    let _ = sender.send(Err(failure));
    receiver
}

pub(crate) struct Pool {
    sender: Option<SyncSender<Job>>,
    workers: Vec<JoinHandle<()>>,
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
    ) -> io::Result<Self> {
        let (sender, receiver) = mpsc::sync_channel(queue_size);
        let receiver = Arc::new(Mutex::new(receiver));
        let mut handles = Vec::with_capacity(workers);
        for index in 0..workers {
            let worker = Worker {
                receiver: Arc::clone(&receiver),
                evaluator: Arc::clone(evaluator),
                audit: audit.cloned(),
                counters: Arc::clone(&counters),
            };
            handles.push(
                thread::Builder::new()
                    .name(format!("foulwaf-eval-{index}"))
                    .spawn(move || worker.run())?,
            );
        }
        Ok(Self {
            sender: Some(sender),
            workers: handles,
            counters,
        })
    }

    /// Queues the request, or answers it at once when the queue is full.
    pub(crate) fn submit(&self, selected: Selected, request: Request, timeout: Duration) -> Reply {
        let application = Arc::clone(&selected.application);
        let Some(sender) = &self.sender else {
            return failed(Failure::Stopped);
        };
        let (reply, receiver) = oneshot::channel();
        let job = Job {
            selected,
            request,
            arrived: Instant::now(),
            timeout,
            reply,
        };
        self.counters.queued();
        match sender.try_send(job) {
            Ok(()) => receiver,
            Err(error) => {
                self.counters.dequeued();
                let failure = match error {
                    TrySendError::Full(_) => Failure::QueueFull,
                    TrySendError::Disconnected(_) => Failure::Stopped,
                };
                self.counters.failure(&failure, Some(&application));
                failed(failure)
            }
        }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.sender = None;
        for worker in self.workers.drain(..) {
            // The whole job handler runs under `catch_unwind`; a panic in the little left outside it (the
            // queue lock, a counter, the reply send) was reported by the panic hook, and joining stays sound.
            let _ = worker.join();
        }
    }
}

struct Worker {
    receiver: Arc<Mutex<Receiver<Job>>>,
    evaluator: Arc<Evaluator>,
    audit: Option<AuditQueue>,
    counters: Arc<Counters>,
}

impl Worker {
    fn run(&self) {
        loop {
            let job = {
                let receiver = self.receiver.lock().unwrap_or_else(PoisonError::into_inner);
                receiver.recv()
            };
            let Ok(job) = job else { return };
            self.counters.dequeued();
            self.handle(job);
        }
    }

    fn handle(&self, job: Job) {
        let Job {
            selected,
            request,
            arrived,
            timeout,
            reply,
        } = job;
        let application: &str = &selected.application;
        let waited = arrived.elapsed();
        let answer = if waited > timeout {
            let failure = Failure::Expired;
            self.counters.failure(&failure, Some(application));
            Err(failure)
        } else {
            self.evaluate(&selected, &request, waited)
        };
        // The receiver is gone when the integration gave up on the request (HAProxy's own timeout): nothing to do.
        let _ = reply.send(answer);
    }

    fn evaluate(
        &self,
        selected: &Selected,
        request: &Request,
        waited: Duration,
    ) -> Result<Summary, Failure> {
        let application: &str = &selected.application;
        let span = tracing::debug_span!("evaluate", application, id = %request.id);
        let _entered = span.enter();
        // The guard covers the metrics, the audit line and the summary too: a panic anywhere in the job answers
        // that one request and the thread keeps serving (D40).
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            let evaluation = (self.evaluator)(&selected.program, request)?;
            telemetry::transaction(application, &evaluation, waited);
            if let Some(audit) = &self.audit
                && audit::is_logged(&evaluation.verdict)
            {
                audit.push(audit::line(
                    SystemTime::now(),
                    &selected.sha256,
                    application,
                    request,
                    &evaluation,
                    waited,
                ));
            }
            Ok(Summary::of(&evaluation.verdict))
        }));
        match outcome {
            Ok(Ok(summary)) => Ok(summary),
            Ok(Err(failure)) => {
                self.counters.failure(&failure, Some(application));
                Err(failure)
            }
            Err(payload) => {
                let failure = Failure::Panicked;
                self.counters.failure(&failure, Some(application));
                tracing::error!(
                    application,
                    id = %request.id,
                    panic = panic_message(payload.as_ref()),
                    "an evaluation panicked; the thread keeps serving"
                );
                Err(failure)
            }
        }
    }
}

fn panic_message(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("not a string")
}
