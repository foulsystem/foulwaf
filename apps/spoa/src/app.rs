// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the binary does (D106): check a config, or serve until told to stop.

use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use foulwaf_runtime::{
    ANOMALY_SCORE_BUCKETS, Bind, Config, ConfigFile, Gauges, RuleCosts, RuleProfiling, Runtime,
};
use foulwaf_spoa::agent;
use foulwaf_spoa::connection;
use foulwaf_spoa::exposition::RuleMetrics;
use foulwaf_spoa::ops::rules::Rules;
use foulwaf_spoa::ops::{Exposition, Limits, Ops};
use foulwaf_spoa::telemetry::process::{self, Process};
use foulwaf_spoa::telemetry::{self, Load};
use metrics_exporter_prometheus::{
    Matcher, NativeHistogramConfig, PrometheusBuilder, PrometheusHandle,
};
use metrics_util::MetricKindMask;
use tokio::net::TcpListener;
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::sync::oneshot;
use tokio::task::{JoinError, JoinHandle};
use tokio::time::interval;
use tokio_util::sync::CancellationToken;

use crate::{descriptors, logging};

/// How often the exporter drains its histograms (its builder's own default).
const UPKEEP: Duration = Duration::from_secs(5);

/// The suffix of the latency histograms, which are native histograms (D160).
const LATENCY: &str = "_seconds";

/// The growth factor of a native histogram's buckets: 1.1 gives schema 3, eight buckets per power of two, the value
/// `client_golang` calls a good trade-off (`v1.24.1:prometheus/histogram.go:432`).
const BUCKET_FACTOR: f64 = 1.1;

/// The most buckets a native histogram keeps before it halves its resolution: a bound on what a burst of odd
/// latencies costs, as `client_golang` advises for observations from outside (`histogram.go:465-471`).
const MAX_BUCKETS: u32 = 160;

/// The width of a native histogram's zero bucket, `client_golang`'s `DefNativeHistogramZeroThreshold`, 2^-128
/// (`histogram.go:278`).
const ZERO_THRESHOLD: f64 = 2.938_735_877_055_719e-39;

/// How long the exporter keeps a gauge that no render saw set again (D161): not at all. Every gauge is set before each
/// render, so a gauge a render finds as the previous one left it is one nothing publishes any more, as the
/// `foulwaf_ruleset_info` of a replaced program.
const GAUGE_IDLE_TIMEOUT: Duration = Duration::ZERO;

/// `--check` (D83): loads and compiles the config as a start would, and says what it found. Warnings go to `err`
/// and the verdict to `out`.
///
/// # Errors
///
/// The config cannot be read, parsed or compiled, or needs more open files than the process may have, or `out` or
/// `err` cannot be written.
pub(crate) fn check(path: &Path, out: &mut impl Write, err: &mut impl Write) -> anyhow::Result<()> {
    let file = ConfigFile::read(path)?;
    // A start refuses a unix bind and a `max_connections` over the limit on open files: so does a check, or it says
    // ok to a config that does not run.
    tcp_addr(&file.config().bind)?;
    open_files_fit(file.config())?;
    for warning in Runtime::check(&file)? {
        writeln!(err, "warning: {warning}")?;
    }
    writeln!(out, "{}: ok", path.display())?;
    Ok(())
}

/// The address to listen on (D14): TCP only, for now.
///
/// # Errors
///
/// `bind` is a Unix socket.
fn tcp_addr(bind: &Bind) -> anyhow::Result<SocketAddr> {
    match bind {
        Bind::Tcp(addr) => Ok(*addr),
        Bind::Unix(path) => bail!(
            "`bind: unix://{}` is not supported yet (D14): the agent listens on TCP, as `host:port`",
            path.display()
        ),
    }
}

/// Whether the open files `config` asks for fit under the soft limit of the process, read at each call (D223).
///
/// # Errors
///
/// `max_connections` and what the agent needs besides are over the limit.
fn open_files_fit(config: &Config) -> Result<(), descriptors::OverLimit> {
    descriptors::fit(descriptors::soft_limit(), config.max_connections)
}

/// Serves the config at `path` until SIGTERM or SIGINT (D106).
///
/// # Errors
///
/// The config does not load, or the agent cannot start: a unix `bind`, a `max_connections` over the limit on open
/// files, an address in use, a thread that does not start; or the accept loop fails, or a second stop signal comes
/// during the drain.
pub(crate) fn run(path: &Path) -> anyhow::Result<()> {
    let file = ConfigFile::read(path)?;
    let config = file.config();
    let addr = tcp_addr(&config.bind)?;
    open_files_fit(config)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?;
    // Before the logging, whose OTLP export makes its counters as it starts: a counter made before the recorder is
    // installed counts nothing (D245).
    let recorder = {
        let _context = runtime.enter();
        config.metrics_bind.map(|_| install_metrics()).transpose()?
    };
    let filter = logging::init(config)?;
    let result = runtime.block_on(serve(file, addr, filter, recorder));
    // Without a wait for the runtime's threads.
    runtime.shutdown_background();
    result
}

/// The exporter behind `/metrics`: the buckets coraza-spoa sets (D32), the latencies as native histograms (D160), and
/// the gauges no render saw set pruned (D161).
fn exporter() -> anyhow::Result<PrometheusBuilder> {
    let native = NativeHistogramConfig::new(BUCKET_FACTOR, MAX_BUCKETS, ZERO_THRESHOLD)
        .map_err(|reason| anyhow!("invalid native histogram config: {reason}"))?;
    Ok(PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Full("foulwaf_inbound_anomaly_score".to_owned()),
            &ANOMALY_SCORE_BUCKETS,
        )?
        .set_native_histogram_for_metric(Matcher::Suffix(LATENCY.to_owned()), native)
        .idle_timeout(MetricKindMask::GAUGE, Some(GAUGE_IDLE_TIMEOUT)))
}

/// Installs [`exporter`]'s recorder, and starts the task that keeps it tidy.
fn install_metrics() -> anyhow::Result<PrometheusHandle> {
    let handle = exporter()?
        .install_recorder()
        .context("cannot install the metrics recorder")?;
    let upkeep = handle.clone();
    tokio::spawn(async move {
        let mut tick = interval(UPKEEP);
        loop {
            tick.tick().await;
            upkeep.run_upkeep();
        }
    });
    Ok(handle)
}

/// The rule costs the runtime keeps when `metrics.rule_profile` is on (D190), set once the runtime has started: the
/// endpoint, which serves them, starts first.
type LateCosts = Arc<OnceLock<RuleCosts>>;

/// The endpoint of `metrics.bind` (D84); `/readyz` follows `ready`, and `load` is the SPOE layer's (D162).
/// `recorder` is installed already, so that the runtime's descriptions and first counts reach it; the runtime's gauges
/// join the scrape once it has started. `profiling` says whether the rule costs go into `/metrics` and whether
/// `/debug/rules` serves them (D190).
async fn start_ops(
    bind: SocketAddr,
    recorder: PrometheusHandle,
    ready: &Arc<AtomicBool>,
    load: Arc<Load>,
    profiling: RuleProfiling,
    costs: &LateCosts,
) -> anyhow::Result<(Ops, Arc<Scrape>)> {
    let scrape = Arc::new(Scrape::new(
        recorder,
        load,
        profiling.prometheus.then(|| Arc::clone(costs)),
    ));
    telemetry::describe();
    process::describe();
    let rendered = Arc::clone(&scrape);
    let rules = profiling.endpoint.then(|| {
        let costs = Arc::clone(costs);
        let rules: Arc<Rules> =
            Arc::new(move |application: &str, top: usize| costs.get()?.top_json(application, top));
        rules
    });
    let ops = Ops::start(
        bind,
        Arc::clone(ready),
        move |exposition| rendered.render(exposition),
        rules,
        Limits::default(),
    )
    .await?;
    tracing::info!(addr = %ops.addr(), "metrics endpoint listening");
    Ok((ops, scrape))
}

/// What `/metrics` renders: the gauges, set again, the process's and the async executor's included (D163), then the
/// exposition (D161). One scrape at a time, so that no render prunes a gauge another scrape has set and not rendered
/// yet.
struct Scrape {
    handle: PrometheusHandle,
    load: Arc<Load>,
    process: Process,
    gauges: OnceLock<Gauges>,
    /// The rule costs, when `metrics.rule_profile.prometheus` puts them in `/metrics` (D190), in either exposition
    /// (D191).
    rule_costs: Option<LateCosts>,
    serial: Mutex<()>,
}

impl Scrape {
    /// The scrape of the async executor `new` is called on, if any.
    fn new(handle: PrometheusHandle, load: Arc<Load>, rule_costs: Option<LateCosts>) -> Self {
        Self {
            handle,
            load,
            process: Process::current(),
            gauges: OnceLock::new(),
            rule_costs,
            serial: Mutex::new(()),
        }
    }

    /// Adds the runtime's gauges to every later scrape.
    fn attach(&self, gauges: Gauges) {
        // Set once, by `serve`.
        let _ = self.gauges.set(gauges);
    }

    /// What `/metrics` answers in `exposition`: the exporter's, then the rule metrics, if any.
    fn render(&self, exposition: Exposition) -> Vec<u8> {
        let _serial = self.serial.lock().unwrap_or_else(PoisonError::into_inner);
        self.load.publish();
        self.process.publish();
        if let Some(gauges) = self.gauges.get() {
            gauges.publish();
        }
        let rules = self
            .rule_costs
            .as_ref()
            .and_then(|costs| costs.get())
            .map(|costs| RuleMetrics::new(&costs.all()));
        match exposition {
            Exposition::Text => {
                let mut text = self.handle.render();
                if let Some(rules) = rules {
                    text.push_str(&rules.text());
                }
                text.into_bytes()
            }
            Exposition::Protobuf => {
                let mut protobuf = self.handle.render_protobuf();
                if let Some(rules) = rules {
                    protobuf.extend(rules.protobuf());
                }
                protobuf
            }
        }
    }
}

fn signals() -> anyhow::Result<[Signal; 3]> {
    let listen = |kind| signal(kind).context("cannot listen for signals");
    Ok([
        listen(SignalKind::hangup())?,
        listen(SignalKind::terminate())?,
        listen(SignalKind::interrupt())?,
    ])
}

/// The reloads, each on a thread of its own: a compile takes long enough to stall the accepts. One runs at a time,
/// and the SIGHUPs that come while it does are one more reload after it, so that a burst does not queue a compile
/// per signal and the last write of the file is always the one loaded.
///
/// The thread is `std`'s, not the blocking pool's: the pool panics when the OS refuses it a thread, and `std` says so
/// in a `Result`, which a reload turns into a failed reload (D215).
struct Reloads {
    /// The reload that runs: its thread sends when it is done, and drops the sender if it panicked.
    running: Option<oneshot::Receiver<()>>,
    /// A SIGHUP came while one ran.
    owed: bool,
}

impl Reloads {
    fn new() -> Self {
        Self {
            running: None,
            owed: false,
        }
    }

    /// Starts `job`, unless one runs: then one is owed. Says whether it started.
    ///
    /// # Errors
    ///
    /// The OS refuses the thread: nothing runs and nothing is owed, so the next SIGHUP asks again.
    fn request(&mut self, job: impl FnOnce() + Send + 'static) -> io::Result<bool> {
        if self.running.is_some() {
            self.owed = true;
            return Ok(false);
        }
        let (done, ended) = oneshot::channel();
        thread::Builder::new()
            .name("foulwaf-sighup".to_owned())
            .spawn(move || {
                job();
                // The receiver is gone only once the process is leaving.
                let _ = done.send(());
            })?;
        self.running = Some(ended);
        Ok(true)
    }

    /// Waits for the reload to end, `None` when none runs. A reload that panicked is logged: the default panic hook
    /// writes its message as plain text to stderr, whatever `log_format` says.
    async fn next_done(&mut self) -> Option<()> {
        let ended = self.running.as_mut()?.await;
        self.running = None;
        if ended.is_err() {
            tracing::error!("a reload panicked");
        }
        Some(())
    }

    /// Says whether a reload is owed, and clears the debt: the caller pays it by asking for a reload.
    fn take_owed(&mut self) -> bool {
        std::mem::take(&mut self.owed)
    }
}

fn reload(runtime: &Arc<Runtime>, reloads: &mut Reloads) {
    let target = Arc::clone(runtime);
    let requested = reloads.request(move || {
        // The runtime logs a success itself.
        if let Err(error) = target.reload() {
            tracing::error!(%error, "reload failed: the old programs stay active");
        }
    });
    match requested {
        Ok(true) => tracing::info!("reloading"),
        Ok(false) => tracing::info!("a reload is running: another follows it"),
        Err(error) => {
            metrics::counter!("foulwaf_reload_total", "result" => "error").increment(1);
            tracing::error!(%error, "reload failed: cannot start a thread, the old programs stay active");
        }
    }
}

/// The failure of the accept loop, which only a stop signal is to end.
fn agent_failure(ended: Result<(), JoinError>) -> anyhow::Error {
    match ended {
        Ok(()) => anyhow!("the accept loop ended without a stop signal"),
        Err(error) => anyhow::Error::new(error).context("the accept loop failed"),
    }
}

/// SPOP has no authentication (D15, D223), so `bind` should name the interface HAProxy reaches, not every one.
fn warn_if_unspecified(addr: SocketAddr) {
    if addr.ip().is_unspecified() {
        tracing::warn!(
            %addr,
            "bind is an unspecified address: SPOP has no authentication, so any host that reaches the port can \
             open connections and send requests; bind the interface HAProxy connects to, or restrict the port by \
             network policy"
        );
    }
}

/// `recorder` is there when `metrics.bind` is set.
async fn serve(
    file: ConfigFile,
    addr: SocketAddr,
    filter: logging::Filter,
    recorder: Option<PrometheusHandle>,
) -> anyhow::Result<()> {
    // First, so that a signal that comes during the start is acted on once it is done.
    let [mut hangup, mut terminate, mut interrupt] = signals()?;
    let ready = Arc::new(AtomicBool::new(false));
    let config = file.config();
    let (max_connections, metrics_bind) = (config.max_connections, config.metrics_bind);
    let limits = connection::Limits {
        max_in_flight: config.max_in_flight,
        handshake_timeout: config.handshake_timeout,
        idle_timeout: config.idle_timeout,
    };
    let (rule_profiling, rule_costs) = (config.rule_profiling, LateCosts::default());
    let budget = agent::drain_budget(config);
    let load = Arc::new(Load::default());
    let (ops, scrape) = match metrics_bind.zip(recorder) {
        Some((bind, recorder)) => {
            let (ops, scrape) = start_ops(
                bind,
                recorder,
                &ready,
                Arc::clone(&load),
                rule_profiling,
                &rule_costs,
            )
            .await?;
            (Some(ops), Some(scrape))
        }
        None => (None, None),
    };

    let runtime = Arc::new(Runtime::start(file)?);
    if let Some(scrape) = scrape {
        scrape.attach(runtime.gauges());
    }
    if let Some(costs) = runtime.rule_costs() {
        // Set once, here: the cell is new.
        let _ = rule_costs.set(costs);
    }
    runtime.on_config(move |config| filter.apply(config));
    // A reload of a config that does not fit fails as one that does not parse: the old programs stay (D223).
    runtime.require(|config| Ok(open_files_fit(config)?));
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot listen on {addr}"))?;
    warn_if_unspecified(addr);
    tracing::info!(%addr, "listening");
    ready.store(true, Ordering::Release);

    let shutdown = CancellationToken::new();
    let mut agent = tokio::spawn(agent::run(
        listener,
        Arc::clone(&runtime),
        load,
        limits,
        max_connections,
        budget,
        shutdown.clone(),
    ));
    let mut reloads = Reloads::new();
    let mut agent_done = false;
    let stopped = loop {
        tokio::select! {
            _ = hangup.recv() => reload(&runtime, &mut reloads),
            _ = terminate.recv() => break Ok(()),
            _ = interrupt.recv() => break Ok(()),
            ended = &mut agent => {
                agent_done = true;
                break Err(agent_failure(ended));
            }
            Some(()) = reloads.next_done() => {
                if reloads.take_owed() {
                    reload(&runtime, &mut reloads);
                }
            }
        }
    };

    match &stopped {
        Ok(()) => tracing::info!("shutting down: draining the connections"),
        Err(error) => tracing::error!(%error, "shutting down"),
    }
    ready.store(false, Ordering::Release);
    shutdown.cancel();
    let wound_down = wind_down(agent, agent_done, reloads, runtime, ops);
    tokio::select! {
        wound_down = wound_down => stopped.and(wound_down),
        _ = terminate.recv() => Err(second_signal()),
        _ = interrupt.recv() => Err(second_signal()),
    }
}

/// The exit of a second stop signal during the wind-down: the status is the failure's (D106).
fn second_signal() -> anyhow::Error {
    tracing::error!("second stop signal: exiting without waiting for the drain");
    anyhow!("a second stop signal came during the drain: exited without waiting for it")
}

/// What follows the stop of the loop: the drain, the end of a running reload, the drop of the runtime and the stop
/// of the endpoint, in that order, `/readyz` answering 503 and `/metrics` still served until the end.
///
/// A running reload is waited for, however long it takes: it holds the runtime, whose drop flushes the audit log
/// (D104). The reload that a SIGHUP owes is not started. A second signal ends the wait (`serve`).
async fn wind_down(
    agent: JoinHandle<()>,
    agent_done: bool,
    mut reloads: Reloads,
    runtime: Arc<Runtime>,
    ops: Option<Ops>,
) -> anyhow::Result<()> {
    let drained = if agent_done {
        Ok(())
    } else {
        agent.await.context("the accept loop failed")
    };
    reloads.next_done().await;
    // The runtime's drop joins its threads: not on this one, unless the OS refuses a thread (D215): `spawn` then
    // drops the closure, and the runtime with it, here.
    let (done, dropped) = oneshot::channel();
    let _ = thread::Builder::new()
        .name("foulwaf-stop".to_owned())
        .spawn(move || {
            drop(runtime);
            let _ = done.send(());
        });
    let _ = dropped.await;
    if let Some(ops) = ops {
        ops.stop().await;
    }
    drained
}

#[cfg(test)]
mod tests;
