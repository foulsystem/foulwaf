// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The runtime proper: the active programs (D31) and databases (D252), the evaluation pool (D40), the audit writer (D13)
//! and the poller that reloads them, behind one handle.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use foulwaf_engine::Program;

use crate::access::Match;
use crate::audit::{self, AuditWriter};
#[cfg(feature = "crowdsec")]
use crate::bans::Pullers;
use crate::config::{AuditTarget, Config, ConfigFile};
#[cfg(feature = "lists-http")]
use crate::fetch;
use crate::geo::{Client, Databases, Location};
use crate::lanes::Lane;
use crate::loader::{self, ContentHash, LoadError, Loaded, Refusal, Warning};
use crate::pool::{self, Evaluator, Pool, Selected, Submitted};
use crate::profile::{Profiles, RuleCosts};
use crate::request::{self, Failure, Request};
use crate::telemetry::{self, Counters, ReloadResult, Sizes, Stats};

/// Why the runtime did not start.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StartError {
    /// The config did not load or compile.
    #[error(transparent)]
    Load(#[from] LoadError),
    /// The audit log could not be opened.
    #[error("cannot open the audit log {path}")]
    Audit {
        /// The path.
        path: String,
        /// The I/O error.
        source: io::Error,
    },
    /// A thread could not be started.
    #[error("cannot start a thread")]
    Thread(#[from] io::Error),
}

/// What a reload did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReloadOutcome {
    /// The content hash now active.
    pub sha256: ContentHash,
    /// Whether the programs were replaced: `false` when the hash had not changed.
    pub changed: bool,
    /// The settings that differ from the ones the runtime started with and cannot change live (D31): the config
    /// keys, to log as needing a restart.
    pub restart_required: Vec<&'static str>,
}

/// The config keys fixed at start whose value differs: a reload reports and ignores them.
fn restart_required(started: &Config, new: &Config) -> Vec<&'static str> {
    [
        ("bind", started.bind != new.bind),
        ("workers", started.workers != new.workers),
        ("queue_size", started.queue_size != new.queue_size),
        ("max_in_flight", started.max_in_flight != new.max_in_flight),
        (
            "max_connections",
            started.max_connections != new.max_connections,
        ),
        (
            "handshake_timeout",
            started.handshake_timeout != new.handshake_timeout,
        ),
        ("idle_timeout", started.idle_timeout != new.idle_timeout),
        ("metrics.bind", started.metrics_bind != new.metrics_bind),
        (
            "metrics.rule_profile",
            started.rule_profiling != new.rule_profiling,
        ),
        ("audit_log", started.audit_log != new.audit_log),
        (
            "reload.check_interval",
            started.reload_check_interval != new.reload_check_interval,
        ),
        ("tracing", started.tracing != new.tracing),
    ]
    .into_iter()
    .filter(|(_, differs)| *differs)
    .map(|(key, _)| key)
    .collect()
}

/// The config, the programs compiled from it and the databases it names, swapped as one: a request reads one `Active`,
/// so all it does sees the same databases.
#[derive(Debug)]
struct Active {
    file: Arc<ConfigFile>,
    /// Shared with the `Active` that a changed database makes (D252).
    loaded: Arc<Loaded>,
    geo: Databases,
}

/// What [`Runtime::on_config`] calls with each config that becomes active.
type Observer = dyn Fn(&Config) + Send + Sync;

/// What [`Runtime::require`] calls with each config a reload reads: why the integration refuses it, if it does.
type Requirement = dyn Fn(&Config) -> Result<(), Refusal> + Send + Sync;

/// What a reload calls.
#[derive(Default)]
struct Hooks {
    requirements: Vec<Box<Requirement>>,
    observers: Vec<Box<Observer>>,
}

/// Each application's name and program.
pub(crate) type Programs = Vec<(Arc<str>, Arc<Program>)>;

pub(crate) struct State {
    active: ArcSwap<Active>,
    /// Held for the whole of a reload and of a check of the databases, so that each `Active` is made from the one it
    /// replaces. It holds what a reload calls.
    reloading: Mutex<Hooks>,
    /// Told of each config that becomes active, whose `geo.check_interval` may be another.
    wake: mpsc::Sender<Wake>,
    /// Whether the runtime is dropped: a reload its poller has in flight then changes nothing.
    stopped: AtomicBool,
    /// The config the runtime started with, whose settings fixed at start stay in force.
    startup: Arc<ConfigFile>,
    counters: Arc<Counters>,
    /// Told the lists of each config that becomes active.
    #[cfg(feature = "lists-http")]
    follower: fetch::Follower,
    #[cfg(feature = "crowdsec")]
    pullers: Pullers,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("active", &self.active)
            .field("startup", self.startup.config())
            .finish_non_exhaustive()
    }
}

impl State {
    /// The content hash of the active programs, and each application's program.
    pub(crate) fn programs(&self) -> (Arc<str>, Programs) {
        let active = self.active.load();
        let programs = active
            .loaded
            .applications
            .iter()
            .map(|application| {
                (
                    Arc::clone(&application.name),
                    Arc::clone(&application.program),
                )
            })
            .collect();
        (Arc::clone(&active.loaded.hex), programs)
    }

    fn reload(&self) -> Result<ReloadOutcome, LoadError> {
        let hooks = self
            .reloading
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // First, and whatever the config is now: the load below then shares them.
        self.refresh(Duration::ZERO);
        let current = self.active.load_full();
        // D31: an unchanged reload compiles nothing.
        if loader::current_hash(current.file.path(), &current.loaded.inputs)
            == Some(current.loaded.hash)
        {
            return Ok(self.unchanged(&current));
        }
        let started = Instant::now();
        let built = ConfigFile::read(current.file.path())
            .map_err(LoadError::from)
            .and_then(|file| {
                // Before the compile: a config that is refused costs none.
                hooks
                    .requirements
                    .iter()
                    .try_for_each(|require| require(file.config()))
                    .map_err(LoadError::Refused)?;
                let geo = file.config().geo.load(file.dir(), &current.geo)?;
                let loaded = loader::load(&file)?;
                #[cfg(feature = "crowdsec")]
                self.pullers
                    .prepare(&loaded.lists)
                    .map_err(LoadError::Thread)?;
                Ok((file, loaded, geo))
            });
        if self.stopped.load(Ordering::Relaxed) {
            return Ok(ReloadOutcome {
                sha256: current.loaded.hash,
                changed: false,
                restart_required: Vec::new(),
            });
        }
        let (file, mut loaded, geo) = match built {
            Ok(built) => built,
            Err(error) => {
                self.counters.reload(ReloadResult::Error);
                return Err(error);
            }
        };
        telemetry::ruleset_load(started.elapsed());
        let sha256 = loaded.hash;
        // The check above could not read an input, or the inputs changed and changed back before the load.
        if sha256 == current.loaded.hash {
            return Ok(self.unchanged(&current));
        }
        let restart_required = restart_required(self.startup.config(), file.config());
        loaded.warnings.iter().for_each(Warning::log);
        if !restart_required.is_empty() {
            tracing::warn!(keys = ?restart_required, "these settings changed and need a restart; the old values stay");
        }
        for observer in &hooks.observers {
            observer(file.config());
        }
        for list in &mut loaded.lists {
            list.keep_feeds(&current.loaded.lists);
        }
        #[cfg(feature = "crowdsec")]
        self.pullers
            .follow(&mut loaded.lists, &current.loaded.lists);
        telemetry::lists(&loaded.lists);
        #[cfg(feature = "lists-http")]
        self.follower.follow(&loaded.lists);
        // Counted before the swap: whoever sees the new programs answer sees the reload counted too.
        self.counters.reload(ReloadResult::Reloaded);
        self.active.store(Arc::new(Active {
            file: Arc::new(file),
            loaded: Arc::new(loaded),
            geo,
        }));
        // It fails when the runtime is dropped, and its poller with it.
        let _ = self.wake.send(Wake::Reloaded);
        tracing::info!(%sha256, previous = %current.loaded.hash, "reload: new programs are active");
        Ok(ReloadOutcome {
            sha256,
            changed: true,
            restart_required,
        })
    }

    /// The settings of the active config that differ from the ones the process started with. They need a restart and
    /// keep their old values, so every reload that changes nothing reports them again.
    fn restart_required(&self, current: &Active) -> Vec<&'static str> {
        restart_required(self.startup.config(), current.file.config())
    }

    /// The outcome of a reload that finds the active config and inputs as they are.
    fn unchanged(&self, current: &Active) -> ReloadOutcome {
        let sha256 = current.loaded.hash;
        self.counters.reload(ReloadResult::Unchanged);
        tracing::info!(%sha256, "reload: the programs did not change");
        ReloadOutcome {
            sha256,
            changed: false,
            restart_required: self.restart_required(current),
        }
    }

    /// Loads again each database whose file changed, and makes them active with the config and the programs as they are.
    /// The caller holds `reloading`. The same failure is not logged again for `repeat`.
    fn refresh(&self, repeat: Duration) {
        let current = self.active.load_full();
        if let Some(geo) = current.geo.refreshed(repeat) {
            self.active.store(Arc::new(Active {
                file: Arc::clone(&current.file),
                loaded: Arc::clone(&current.loaded),
                geo,
            }));
        }
    }

    /// What the poller does every `geo.check_interval`.
    fn check_databases(&self) {
        let _reloading = self
            .reloading
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.refresh(WARN_AGAIN);
    }

    fn poll(&self) -> Result<ReloadOutcome, LoadError> {
        let current = self.active.load_full();
        let unchanged = loader::current_hash(current.file.path(), &current.loaded.inputs)
            == Some(current.loaded.hash);
        if unchanged {
            return Ok(ReloadOutcome {
                sha256: current.loaded.hash,
                changed: false,
                restart_required: self.restart_required(&current),
            });
        }
        self.reload()
    }
}

/// The runtime an integration drives: [`submit`](Self::submit) requests, [`reload`](Self::reload) on its signal.
///
/// Dropping it shuts down gracefully: the queue closes, the workers finish what is queued, and the audit writer
/// drains and flushes.
#[derive(Debug)]
pub struct Runtime {
    state: Arc<State>,
    // Field order is drop order: the poller is told to stop, then the workers (which hold the audit queues) finish, then
    // the audit writer drains what they sent.
    _poller: Poller,
    #[cfg(feature = "lists-http")]
    _fetcher: fetch::Fetcher,
    pool: Pool,
    _audit: Option<AuditWriter>,
    rule_costs: Option<RuleCosts>,
}

impl Runtime {
    /// Loads `file`, opens the audit log it names (`audit_log`, or none) and starts the threads.
    ///
    /// # Errors
    ///
    /// Returns a [`StartError`] when an application does not compile, the audit log cannot be opened or a thread
    /// cannot be started.
    pub fn start(file: ConfigFile) -> Result<Self, StartError> {
        let sink = open_audit(file.config().audit_log.as_ref())?;
        let evaluator: Arc<Evaluator> = Arc::new(request::evaluate);
        Self::start_with(file, sink, &evaluator)
    }

    /// Like [`start`](Self::start), but the audit lines go to `sink` whatever `audit_log` says. For tests and for
    /// an embedding that owns its files.
    ///
    /// # Errors
    ///
    /// As [`start`](Self::start), but for the audit log.
    pub fn start_with_audit_sink(
        file: ConfigFile,
        sink: Box<dyn Write + Send>,
    ) -> Result<Self, StartError> {
        let evaluator: Arc<Evaluator> = Arc::new(request::evaluate);
        Self::start_with(file, Some(sink), &evaluator)
    }

    pub(crate) fn start_with(
        file: ConfigFile,
        sink: Option<Box<dyn Write + Send>>,
        evaluator: &Arc<Evaluator>,
    ) -> Result<Self, StartError> {
        telemetry::describe();
        let started = Instant::now();
        // Before the programs: a database that is refused costs no compile.
        let geo = file.config().geo.load(file.dir(), &Databases::default())?;
        let loaded = loader::load(&file)?;
        telemetry::ruleset_load(started.elapsed());
        telemetry::lists(&loaded.lists);
        let config = file.config();
        loaded.warnings.iter().for_each(Warning::log);
        let counters = Arc::new(Counters::default());
        tracing::info!(sha256 = %loaded.hash, applications = loaded.applications.len(), "programs loaded");

        let queue_size = config.queue_size.get();
        let (queue, writer) = match sink {
            Some(sink) => {
                let (queue, writer) = audit::spawn(sink, queue_size, Arc::clone(&counters))?;
                (Some(queue), Some(writer))
            }
            None => (None, None),
        };
        // One set of profiles per evaluation thread, when the rule profile is on (D190).
        let profiles: Arc<[Arc<Profiles>]> = if config.rule_profiling.is_on() {
            (0..config.workers.get()).map(|_| Arc::default()).collect()
        } else {
            Arc::new([])
        };
        let pool = Pool::start(
            config.workers.get(),
            queue_size,
            evaluator,
            queue.as_ref(),
            Arc::clone(&counters),
            &profiles,
        );
        // The local sender must die before an early return: `writer`'s drop joins the audit thread, which only
        // ends once every sender is gone, and `writer` (bound later in the tuple) drops before `queue`.
        drop(queue);
        let pool = pool?;
        let startup = Arc::new(file);
        #[cfg(feature = "lists-http")]
        let (follower, fetcher) = fetch::start(&loaded.lists)?;
        #[cfg(feature = "crowdsec")]
        let (pullers, loaded) = {
            let mut loaded = loaded;
            (Pullers::start(&mut loaded.lists)?, loaded)
        };
        let (wake, woken) = mpsc::channel();
        let state = Arc::new(State {
            active: ArcSwap::from_pointee(Active {
                file: Arc::clone(&startup),
                loaded: Arc::new(loaded),
                geo,
            }),
            reloading: Mutex::new(Hooks::default()),
            wake,
            stopped: AtomicBool::new(false),
            startup,
            counters,
            #[cfg(feature = "lists-http")]
            follower,
            #[cfg(feature = "crowdsec")]
            pullers,
        });
        let poller = Poller::start(Arc::clone(&state), woken)?;
        let rule_costs = (!profiles.is_empty()).then(|| RuleCosts {
            state: Arc::clone(&state),
            threads: profiles,
        });
        Ok(Self {
            state,
            _poller: poller,
            #[cfg(feature = "lists-http")]
            _fetcher: fetcher,
            pool,
            _audit: writer,
            rule_costs,
        })
    }

    /// Loads `file` as [`start`](Self::start) would, without opening the audit log or starting the pool, and
    /// returns what the operator should read (D83). The compile runs on a thread of its own that ends with it
    /// (D213). The checks of `--check`.
    ///
    /// # Errors
    ///
    /// Returns the [`LoadError`] a start would fail with.
    pub fn check(file: &ConfigFile) -> Result<Vec<Warning>, LoadError> {
        file.config().geo.load(file.dir(), &Databases::default())?;
        loader::load(file).map(|loaded| loaded.warnings)
    }

    /// Queues `request` for evaluation. The reply is a one-shot channel: block on it with `recv`, or `.await` it. Beside
    /// it is where the client is, which is known before the evaluation.
    ///
    /// The application is the one of the first route that matches; else the one `request` names; else the default
    /// (D77, D239).
    ///
    /// The application's `allow`, then its `deny`, may answer it here, without an evaluation (D240).
    ///
    /// The client is looked up in the databases of `geo` once: at the first `country` or `asn` condition reached, or else
    /// once an application is found and its blocks are read (D234, D250).
    ///
    /// The reply carries an error at once, without queueing, when the application is unknown and there is no default, or
    /// when the lane for its size is full (D266); later, when the job expired in the queue, its evaluation panicked or
    /// failed, or it passed the application's `evaluation_timeout` with `on_timeout: error` (D85).
    #[must_use]
    pub fn submit(&self, request: Request) -> Submitted {
        let active = self.state.active.load();
        let config = active.file.config();
        let loaded = &active.loaded;
        let find = |wanted: &str| {
            loaded
                .applications
                .iter()
                .find(|app| &*app.name == wanted)
                .map(|app| (app, &app.meters))
        };
        let client = Client::new(request.connection.client_addr, &active.geo);
        // The first route that matches, then the integration's name, then the default (D77, D239). As in a worker: a
        // panic, of a lookup or of a condition, answers this request, and the integration's thread keeps serving (D40).
        let selected = catch_unwind(AssertUnwindSafe(|| {
            loaded
                .routes
                .iter()
                .find(|chosen| chosen.route.matches(&request, &loaded.lists, &client))
                .map(|chosen| (&chosen.application, &chosen.meters))
                .or_else(|| request.application.as_deref().and_then(find))
                .or_else(|| config.default_application.as_deref().and_then(find))
        }));
        let (application, meters) = match selected {
            Ok(Some(selected)) => selected,
            // No application counts the request.
            unselected => {
                let failure = match unselected {
                    Ok(_) => Failure::UnknownApplication(request.application.unwrap_or_default()),
                    Err(payload) => {
                        pool::log_panic(None, &request, payload.as_ref());
                        Failure::Panicked
                    }
                };
                self.state.counters.failure(&failure);
                return Submitted {
                    reply: pool::replied(Err(failure)),
                    location: client.into_location(),
                };
            }
        };
        self.state.counters.request(meters);
        let mut selected = Selected {
            meters: Arc::clone(meters),
            program: Arc::clone(&application.program),
            sha256: Arc::clone(&active.loaded.hex),
            evaluation_timeout: application.evaluation_timeout,
            on_timeout: application.on_timeout,
            audit: application.audit,
            audit_slow_threshold: application.audit_slow_threshold,
            redaction: Arc::clone(&active.loaded.redaction),
            access: None,
            location: Location::default(),
        };
        // As above.
        let answer = catch_unwind(AssertUnwindSafe(|| {
            selected.access = application.access.check(&loaded.lists, &client);
            // If no condition has: the record and the reply say where the client is.
            client.location();
            let found = selected.access.as_ref()?;
            telemetry::access(&application.name, found);
            found.answer()
        }));
        selected.location = client.into_location();
        let location = if selected.access.as_ref().is_some_and(Match::is_deny_by_list) {
            // Its record alone has it (D234).
            Location::default()
        } else {
            selected.location.clone()
        };
        let reply = match answer {
            Ok(Some(summary)) => self.pool.answer(&selected, &request, summary),
            Ok(None) => self.pool.submit(selected, request, config.queue_timeout),
            Err(payload) => self.pool.panicked(&selected, &request, payload.as_ref()),
        };
        Submitted { reply, location }
    }

    /// Recomputes the content hash from disk; when it differs from the active one, recompiles everything from the
    /// config file and the files it includes and swaps the new programs in (D31). Requests already queued or running
    /// finish on the program they were assigned. Meant for the app's SIGHUP handler.
    ///
    /// Before that, whatever becomes of the config, each database of `geo` whose file changed is loaded again (D252). What
    /// comes of it is logged and counted apart (`foulwaf_geo_reload_total`), and is not in the outcome.
    ///
    /// On failure the old programs stay active; the failure is counted (`foulwaf_reload_total{result="error"}`)
    /// and returned for the caller to log.
    ///
    /// # Errors
    ///
    /// Returns a [`LoadError`] when the config file cannot be read, parsed or compiled, or the integration refuses it
    /// ([`require`](Self::require)).
    pub fn reload(&self) -> Result<ReloadOutcome, LoadError> {
        self.state.reload()
    }

    /// Recomputes the content hash from disk, and reloads if it changed: what the poller does every
    /// `reload.check_interval`.
    ///
    /// # Errors
    ///
    /// As [`reload`](Self::reload).
    pub fn poll(&self) -> Result<ReloadOutcome, LoadError> {
        self.state.poll()
    }

    /// The content hash of the active programs.
    #[must_use]
    pub fn sha256(&self) -> ContentHash {
        self.state.active.load().loaded.hash
    }

    /// The config file now active, for the settings the runtime does not own (`log_level`, `log_format`).
    #[must_use]
    pub fn config(&self) -> Arc<ConfigFile> {
        Arc::clone(&self.state.active.load().file)
    }

    /// Calls `observe` with the active config now, and with each config a reload makes active, from
    /// [`reload`](Self::reload) or the poller: for a setting the app applies live itself, `log_filter` (D170). It
    /// runs on the reloading thread, one reload at a time, before the new programs are active and the reload is
    /// logged.
    pub fn on_config(&self, observe: impl Fn(&Config) + Send + Sync + 'static) {
        let mut hooks = self
            .state
            .reloading
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        observe(self.state.active.load().file.config());
        hooks.observers.push(Box::new(observe));
    }

    /// Makes each later reload, from [`reload`](Self::reload) or the poller, fail with [`LoadError::Refused`] on a
    /// config `require` refuses: for what a config needs of the integration's process, which the runtime does not
    /// read, as the open files `max_connections` takes (D223). The config the runtime started with is the
    /// integration's to check, before the start.
    pub fn require(
        &self,
        require: impl Fn(&Config) -> Result<(), Refusal> + Send + Sync + 'static,
    ) {
        self.state
            .reloading
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .requirements
            .push(Box::new(require));
    }

    /// The runtime's own counters.
    #[must_use]
    pub fn stats(&self) -> Stats {
        self.state.counters.stats()
    }

    /// The cost of each rule of the active programs, which the evaluation threads keep when `metrics.rule_profile`
    /// turns it on (D190): a handle that stays valid as programs are reloaded.
    #[must_use]
    pub fn rule_costs(&self) -> Option<RuleCosts> {
        self.rule_costs.clone()
    }

    /// What sets the runtime's gauges. It outlives the runtime, whose threads it does not hold.
    #[must_use]
    pub fn gauges(&self) -> Gauges {
        Gauges {
            state: Arc::clone(&self.state),
        }
    }
}

/// Sets the runtime's gauges (D161): the version, the pool's size and use, and the active programs. The runtime sets
/// no gauge itself; an app calls [`publish`](Self::publish) before each scrape, so that an exporter that prunes the
/// gauges a scrape did not see set drops the `foulwaf_ruleset_info` of a replaced program.
#[derive(Clone, Debug)]
pub struct Gauges {
    state: Arc<State>,
}

impl Gauges {
    /// Sets every gauge to its value now.
    pub fn publish(&self) {
        let sizes = Sizes {
            workers: self.state.startup.config().workers.get(),
            queue_capacity: (self.state.startup.config().queue_size.get())
                .saturating_mul(Lane::ALL.len()),
        };
        let active = self.state.active.load();
        telemetry::publish(sizes, &self.state.counters, &active.loaded, &active.geo);
    }
}

/// How long the poller leaves the same failure of a database unsaid: the longest delay between two tries of a list (D232).
const WARN_AGAIN: Duration = Duration::from_mins(15);

/// What the poller is woken for.
#[derive(Clone, Copy, Debug)]
enum Wake {
    Reloaded,
    Stop,
}

/// The thread that calls [`State::poll`] every `reload.check_interval` (D31), and [`State::check_databases`] every
/// `geo.check_interval` (D252). Dropping it tells the thread to stop, without waiting for a file system that hangs.
#[derive(Debug)]
struct Poller(Arc<State>);

impl Poller {
    /// Starts the thread, whether or not it has anything to do: a reload that brings the first database has no thread to
    /// start, which could fail.
    fn start(state: Arc<State>, woken: mpsc::Receiver<Wake>) -> io::Result<Self> {
        let polled = Arc::clone(&state);
        thread::Builder::new()
            .name("foulwaf-reload".to_owned())
            .spawn(move || poll(&polled, &woken))?;
        Ok(Self(state))
    }
}

impl Drop for Poller {
    fn drop(&mut self) {
        self.0.stopped.store(true, Ordering::Relaxed);
        // It fails when the thread is gone, which is what is asked.
        let _ = self.0.wake.send(Wake::Stop);
        // Here, as the state outlives the runtime in `Gauges`.
        #[cfg(feature = "crowdsec")]
        self.0.pullers.stop();
    }
}

fn poll(state: &State, woken: &mpsc::Receiver<Wake>) {
    let left = |interval: Option<Duration>, last: Instant| {
        interval.map(|interval| interval.saturating_sub(last.elapsed()))
    };
    let (mut polled, mut checked) = (Instant::now(), Instant::now());
    loop {
        let reload = left(state.startup.config().reload_check_interval, polled);
        let geo = left(
            state.active.load().file.config().geo.check_interval(),
            checked,
        );
        let message = match reload.into_iter().chain(geo).min() {
            Some(wait) => woken.recv_timeout(wait),
            None => woken.recv().map_err(RecvTimeoutError::from),
        };
        match message {
            // The intervals are read again.
            Ok(Wake::Reloaded) => {}
            Ok(Wake::Stop) | Err(RecvTimeoutError::Disconnected) => return,
            // The one that was due first.
            Err(RecvTimeoutError::Timeout)
                if geo.is_none_or(|geo| reload.is_some_and(|reload| reload <= geo)) =>
            {
                outlive(|| {
                    if let Err(error) = state.poll() {
                        tracing::error!(%error, "reload failed: the old programs stay active");
                    }
                });
                polled = Instant::now();
            }
            Err(RecvTimeoutError::Timeout) => {
                outlive(|| state.check_databases());
                checked = Instant::now();
            }
        }
    }
}

/// Runs `job` of the poller, which goes on when it panics (D40).
fn outlive(job: impl FnOnce()) {
    if catch_unwind(AssertUnwindSafe(job)).is_err() {
        // What panicked may be the log.
        let _ = catch_unwind(|| {
            tracing::error!(
                "the thread that polls the config and the databases panicked: it goes on"
            );
        });
    }
}

fn open_audit(target: Option<&AuditTarget>) -> Result<Option<Box<dyn Write + Send>>, StartError> {
    Ok(match target {
        None => None,
        Some(AuditTarget::Stdout) => Some(Box::new(io::stdout())),
        Some(AuditTarget::Stderr) => Some(Box::new(io::stderr())),
        Some(AuditTarget::File(path)) => Some(Box::new(
            OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .map_err(|source| StartError::Audit {
                    path: path.display().to_string(),
                    source,
                })?,
        )),
    })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod routes;

#[cfg(test)]
mod access;

#[cfg(test)]
mod geo;

#[cfg(test)]
mod geo_reload;

#[cfg(test)]
#[cfg(feature = "lists-http")]
mod lists;

#[cfg(test)]
#[cfg(feature = "crowdsec")]
mod bans;
