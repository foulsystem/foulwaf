// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Downloads the `http` sources of the lists (D81, D243): one thread, one download at a time, the longest due first.
//!
//! No output of this module holds a URL beyond its label, nor the text of an error of `ureq`, which quotes URLs.

use std::io::{self, Read};
use std::num::NonZeroU64;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::slice;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::{CertificateError, RootCertStore, crypto::ring};
use ureq::Agent;
use ureq::http::header::{
    CONTENT_LENGTH, ETAG, HeaderName, HeaderValue, IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED,
    TRANSFER_ENCODING,
};
use ureq::http::{HeaderMap, StatusCode, Uri};
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, parse_pem};

use crate::list::{AddressSet, Download, Feed, Held};
use crate::telemetry;

#[cfg(test)]
pub(crate) mod tests;

/// How long a source that never succeeded is tried every [`STARTUP_RETRY`] (D232).
const STARTUP: Duration = Duration::from_mins(1);
const STARTUP_RETRY: Duration = Duration::from_secs(10);

/// The redirects followed, each to an `https` URL.
const MAX_REDIRECTS: u32 = 5;

/// How long a download may keep the thread from the other sources.
#[derive(Clone, Copy, Debug)]
struct Limits {
    /// To resolve the name, then to connect, TLS included.
    connect: Duration,
    /// Between two reads.
    read: Duration,
    /// The whole download, redirects included.
    total: Duration,
}

/// The longest delay after a failure (D232).
const RETRY: Duration = Duration::from_mins(15);

const LIMITS: Limits = Limits {
    connect: Duration::from_secs(10),
    read: Duration::from_secs(10),
    total: Duration::from_mins(1),
};

/// Why a download failed: the `reason` of the log, and the `result` of `list_fetch_total`.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
enum Failure {
    #[error("the server answered with status {0}")]
    Status(u16),
    #[error("{0}")]
    Transport(&'static str),
    #[error("{0}")]
    Io(io::ErrorKind),
    #[error(
        "the body gives no address: {invalid} entries are no address or range, {too_broad} are broader than `min_prefix`"
    )]
    NoAddress { invalid: u32, too_broad: u32 },
    #[error("the body is over `max_bytes`, {0}")]
    TooLarge(NonZeroU64),
    #[error("the download panicked")]
    Panic,
}

impl Failure {
    fn label(&self) -> &'static str {
        match self {
            Self::Status(_) => "status",
            Self::Transport(_) | Self::Io(_) => "transport",
            Self::NoAddress { .. } => "parse",
            Self::TooLarge(_) => "too_large",
            Self::Panic => "panic",
        }
    }
}

impl From<ureq::Error> for Failure {
    fn from(error: ureq::Error) -> Self {
        match error {
            ureq::Error::StatusCode(status) => Self::Status(status),
            ureq::Error::Timeout(_) => Self::Transport("timed out"),
            ureq::Error::HostNotFound => Self::Transport("host not found"),
            ureq::Error::RequireHttpsOnly(_) => {
                Self::Transport("redirected to a URL that is not https")
            }
            ureq::Error::TooManyRedirects => Self::Transport("too many redirects"),
            ureq::Error::Rustls(error) => Self::Transport(tls_fault(&error)),
            ureq::Error::Io(error) if is_lookup(&error) => {
                Self::Transport("the lookup of the host name failed")
            }
            // The handshake wraps the error of rustls in one of I/O.
            ureq::Error::Io(error) => {
                match error.get_ref().and_then(|inner| inner.downcast_ref()) {
                    Some(error) => Self::Transport(tls_fault(error)),
                    None => Self::Io(error.kind()),
                }
            }
            _ => Self::Transport("the HTTP exchange failed"),
        }
    }
}

/// Whether `error` is that of a failed lookup of a name: std gives it no kind of its own, only this text.
fn is_lookup(error: &io::Error) -> bool {
    error
        .to_string()
        .starts_with("failed to lookup address information")
}

fn tls_fault(error: &rustls::Error) -> &'static str {
    match error {
        rustls::Error::InvalidCertificate(CertificateError::UnknownIssuer) => {
            "the certificate is of an unknown issuer"
        }
        rustls::Error::InvalidCertificate(
            CertificateError::Expired | CertificateError::ExpiredContext { .. },
        ) => "the certificate has expired",
        rustls::Error::InvalidCertificate(
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. },
        ) => "the certificate is for another host",
        rustls::Error::InvalidCertificate(_) => "the certificate is not valid",
        _ => "TLS failed",
    }
}

/// What the server said of the copy a feed holds, sent back to ask whether it changed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Validators {
    etag: Option<HeaderValue>,
    last_modified: Option<HeaderValue>,
}

impl Validators {
    fn of(headers: &HeaderMap) -> Self {
        Self {
            etag: headers.get(ETAG).cloned(),
            last_modified: headers.get(LAST_MODIFIED).cloned(),
        }
    }

    /// The headers of a conditional request; none before the first copy.
    fn headers(&self) -> impl Iterator<Item = (HeaderName, &HeaderValue)> {
        [
            (IF_NONE_MATCH, &self.etag),
            (IF_MODIFIED_SINCE, &self.last_modified),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value.as_ref()?)))
    }
}

/// What a download that succeeded gave.
#[derive(Debug)]
enum Answer {
    NotModified,
    Changed {
        held: Held,
        validators: Validators,
        /// The time to parse and merge the body.
        built_in: Duration,
    },
}

/// How a source is downloaded; the tests of the schedule give their own.
type Fetch = dyn FnMut(&Download, &Validators) -> Result<Answer, Failure>;

/// The certificates of the PEM file `content`, each one that TLS can trust.
fn certificates(content: &[u8]) -> Result<Vec<Certificate<'static>>, &'static str> {
    let mut found = Vec::new();
    for item in parse_pem(content) {
        if let PemItem::Certificate(certificate) = item.map_err(|_| "`ca_file` is not valid PEM")? {
            RootCertStore::empty()
                .add(certificate.der().into())
                .map_err(|_| "`ca_file` holds a certificate that is not valid")?;
            found.push(certificate);
        }
    }
    if found.is_empty() {
        return Err("`ca_file` holds no certificate");
    }
    Ok(found)
}

/// The client of one download.
#[expect(
    deprecated,
    reason = "rustls deprecates `ring` for its lack of post-quantum key exchange; the other provider adds twice as much to the binary (D243)"
)]
fn agent(download: &Download, limits: Limits) -> Result<Agent, &'static str> {
    let roots = match &download.ca {
        Some(content) => RootCerts::new_with_certs(&certificates(content)?),
        None => RootCerts::WebPki,
    };
    let tls = TlsConfig::builder()
        .root_certs(roots)
        .unversioned_rustls_crypto_provider(Arc::new(ring::default_provider()))
        .build();
    Ok(Agent::config_builder()
        .tls_config(tls)
        .https_only(true)
        .max_redirects(MAX_REDIRECTS)
        // `ureq` reads the proxy of the environment otherwise, and the runtime reads no environment variable (D29).
        .proxy(None)
        .user_agent(concat!("foulwaf/", env!("CARGO_PKG_VERSION")))
        .timeout_resolve(Some(limits.connect))
        .timeout_connect(Some(limits.connect))
        .timeout_per_read(Some(limits.read))
        .timeout_global(Some(limits.total))
        .build()
        .into())
}

/// Checks all that a download needs and that is known without one, for the load.
pub(crate) fn check(download: &Download) -> Result<(), &'static str> {
    Uri::try_from(download.http.url.full()).map_err(|_| "the URL is not valid")?;
    agent(download, LIMITS).map(|_| ())
}

fn fetch(download: &Download, validators: &Validators, limits: Limits) -> Result<Answer, Failure> {
    let agent = agent(download, limits).map_err(Failure::Transport)?;
    let mut request = agent.get(download.http.url.full());
    for (name, value) in validators.headers() {
        request = request.header(name, value);
    }
    let mut response = request.call()?;
    let status = response.status();
    // Without validators nothing was asked that a 304 can answer.
    if status == StatusCode::NOT_MODIFIED && *validators != Validators::default() {
        return Ok(Answer::NotModified);
    }
    // A 206 is a part of the list.
    if status != StatusCode::OK {
        return Err(Failure::Status(status.as_u16()));
    }
    // Without either, a cut connection looks like the end of the body, and `ureq` takes it for one (`ureq
    // 3.6.1:src/run.rs:811-817`). It refuses a transfer coding that is not `chunked` (`src/run.rs:704-726`).
    let framed = [CONTENT_LENGTH, TRANSFER_ENCODING];
    if !framed
        .iter()
        .any(|name| response.headers().contains_key(name))
    {
        return Err(Failure::Transport(
            "the server gives neither the length of the body nor chunks, so a part would pass for the whole",
        ));
    }
    let max_bytes = download.http.max_bytes;
    let mut body = Vec::new();
    let read = response
        .body_mut()
        .as_reader()
        .take(max_bytes.get().saturating_add(1))
        .read_to_end(&mut body);
    let size = u64::try_from(body.len()).unwrap_or(u64::MAX);
    telemetry::list_downloaded(&download.list, &download.http.url.label, size);
    read.map_err(ureq::Error::from)?;
    if size > max_bytes.get() {
        return Err(Failure::TooLarge(max_bytes));
    }
    let started = Instant::now();
    let held = tracing::debug_span!("list_build").in_scope(|| download.read(&body));
    let built_in = started.elapsed();
    if held.filled.entries == 0 {
        return Err(Failure::NoAddress {
            invalid: held.filled.invalid,
            too_broad: held.filled.too_broad,
        });
    }
    Ok(Answer::Changed {
        held,
        validators: Validators::of(response.headers()),
        built_in,
    })
}

/// When a source is downloaded next.
#[derive(Debug)]
struct Schedule {
    interval: Duration,
    stage: Stage,
    /// The failures in a row.
    failures: u32,
}

#[derive(Debug)]
enum Stage {
    /// Never tried: the minute of [`STARTUP`] starts with the first try, which another source may delay.
    New,
    /// Tried since, and never with success.
    Starting(Instant),
    /// It succeeded or its first minute is over; the failures in a row since.
    Started(u32),
}

impl Schedule {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            stage: Stage::New,
            failures: 0,
        }
    }

    fn begin(&mut self, now: Instant) {
        if let Stage::New = self.stage {
            self.stage = Stage::Starting(now);
        }
    }

    /// The delay after a success.
    fn succeeded(&mut self) -> Duration {
        self.stage = Stage::Started(0);
        self.failures = 0;
        self.interval
    }

    /// The delay after a failure (D232), never over the interval.
    fn failed(&mut self, now: Instant) -> Duration {
        self.failures = self.failures.saturating_add(1);
        let before = match self.stage {
            Stage::Starting(since) if now.duration_since(since) < STARTUP => {
                return STARTUP_RETRY.min(self.interval);
            }
            Stage::New | Stage::Starting(_) => 0,
            Stage::Started(failures) => failures,
        };
        self.stage = Stage::Started(before.saturating_add(1));
        let delay = match before {
            0 => Duration::from_mins(5),
            1 => Duration::from_mins(10),
            _ => RETRY,
        };
        delay.min(self.interval)
    }
}

/// A feed the thread keeps up to date.
struct Job {
    feed: Arc<Feed>,
    schedule: Schedule,
    due: Instant,
    /// Those of the copy the feed holds.
    validators: Validators,
}

impl Job {
    fn new(feed: Arc<Feed>) -> Self {
        Self {
            schedule: Schedule::new(feed.download.http.interval),
            due: Instant::now(),
            validators: Validators::default(),
            feed,
        }
    }

    /// Downloads the source once, and outlives a panic in all it does (D40).
    fn run(&mut self, fetch: &mut Fetch) {
        // First: a job that panics must not stay due.
        self.due = Instant::now() + RETRY.min(self.schedule.interval);
        if catch_unwind(AssertUnwindSafe(|| self.download(fetch))).is_err() {
            let (list, source) = (&self.feed.download.list, &self.feed.download.http.url.label);
            // What panicked may be the log.
            let _ = catch_unwind(AssertUnwindSafe(|| {
                tracing::error!(%list, %source, "the thread that downloads the lists panicked: it goes on");
            }));
        }
    }

    /// A failure, a panic of `fetch` included, leaves the feed and the validators as they are.
    fn download(&mut self, fetch: &mut Fetch) {
        let download = &self.feed.download;
        let (list, source) = (&download.list, &download.http.url.label);
        let span =
            tracing::debug_span!("list_fetch", %list, %source, error = tracing::field::Empty);
        let _entered = span.enter();
        let started = Instant::now();
        self.schedule.begin(started);
        let answer = catch_unwind(AssertUnwindSafe(|| fetch(download, &self.validators)))
            .unwrap_or(Err(Failure::Panic));
        let now = Instant::now();
        let result = match &answer {
            Ok(Answer::NotModified) => "not_modified",
            Ok(Answer::Changed { .. }) => "ok",
            Err(failure) => failure.label(),
        };
        telemetry::list_fetched(list, source, result, now.duration_since(started));
        let delay = match answer {
            Ok(answer) => {
                if let Answer::Changed {
                    held,
                    validators,
                    built_in,
                } = answer
                {
                    telemetry::list_built(list, built_in, slice::from_ref(&held.filled));
                    self.feed.held.store(Arc::new(held));
                    self.validators = validators;
                }
                let unix = SystemTime::now().duration_since(UNIX_EPOCH);
                self.feed
                    .last_success
                    .store(unix.unwrap_or_default().as_secs(), Ordering::Relaxed);
                if self.schedule.failures > 0 {
                    let failures = self.schedule.failures;
                    tracing::info!(%list, %source, failures, "the source of a list is downloaded again");
                }
                self.schedule.succeeded()
            }
            Err(failure) => {
                span.record("error", tracing::field::display(&failure));
                let delay = self.schedule.failed(now);
                tracing::warn!(
                    %list,
                    %source,
                    reason = %failure,
                    failures = self.schedule.failures,
                    retry_in = ?delay,
                    "cannot download the source of a list: it keeps what it holds"
                );
                delay
            }
        };
        self.due = now + delay;
    }
}

enum Message {
    /// The feeds of the config now active.
    Follow(Vec<Arc<Feed>>),
    Stop,
}

/// Tells the thread which feeds to keep up to date.
#[derive(Debug)]
pub(crate) struct Follower(Sender<Message>);

impl Follower {
    /// Follows the feeds of `lists`: the thread keeps the schedule of those it has, starts the new ones and drops the
    /// others. It reads this between two downloads.
    pub(crate) fn follow(&self, lists: &[AddressSet]) {
        let feeds = lists.iter().flat_map(|list| &list.feeds).cloned().collect();
        // The thread ends on `Stop` alone, when the runtime is dropped.
        if self.0.send(Message::Follow(feeds)).is_err() {
            tracing::error!(
                "the thread that downloads the lists is gone: they stay as they are until a restart"
            );
        }
    }
}

/// Stops the thread when dropped, without waiting for it: a download that runs ends within [`LIMITS`], or with the
/// process, and nothing reads what it gives.
#[derive(Debug)]
pub(crate) struct Fetcher(Sender<Message>);

impl Drop for Fetcher {
    fn drop(&mut self) {
        // It fails when the thread is gone, which is what is asked.
        let _ = self.0.send(Message::Stop);
    }
}

/// Starts the thread, whether or not `lists` have a feed: a reload that brings the first one has no thread to start,
/// which could fail.
pub(crate) fn start(lists: &[AddressSet]) -> io::Result<(Follower, Fetcher)> {
    let (tell, told) = mpsc::channel();
    let fetcher = Fetcher(tell.clone());
    let follower = Follower(tell);
    follower.follow(lists);
    thread::Builder::new()
        .name("foulwaf-lists".to_owned())
        .spawn(move || {
            run(&told, &mut |download, validators| {
                fetch(download, validators, LIMITS)
            });
        })?;
    Ok((follower, fetcher))
}

fn run(told: &Receiver<Message>, fetch: &mut Fetch) {
    let mut jobs: Vec<Job> = Vec::new();
    loop {
        // A message comes before a job that is due.
        let message = match jobs.iter().map(|job| job.due).min() {
            Some(due) => told.recv_timeout(due.saturating_duration_since(Instant::now())),
            None => told.recv().map_err(RecvTimeoutError::from),
        };
        match message {
            Ok(Message::Follow(feeds)) => jobs = follow(jobs, feeds),
            Ok(Message::Stop) | Err(RecvTimeoutError::Disconnected) => return,
            Err(RecvTimeoutError::Timeout) => {
                if let Some(job) = jobs.iter_mut().min_by_key(|job| job.due) {
                    job.run(fetch);
                }
            }
        }
    }
}

/// The jobs of `feeds`: those among `jobs`, as they are, and new ones for the others.
fn follow(mut jobs: Vec<Job>, feeds: Vec<Arc<Feed>>) -> Vec<Job> {
    feeds
        .into_iter()
        .map(
            |feed| match jobs.iter().position(|job| Arc::ptr_eq(&job.feed, &feed)) {
                Some(known) => jobs.swap_remove(known),
                None => Job::new(feed),
            },
        )
        .collect()
}
