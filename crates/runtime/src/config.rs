// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The YAML config (D30): a typed superset of coraza-spoa's, parsed at the boundary.
//!
//! The keys and their meaning follow `coraza-spoa v0.9.1+15:config.go:54-65`. `RawConfig` is the serde shape, with
//! `deny_unknown_fields`; [`Config`] is the checked value built from it. An entry of `applications` may name a file
//! of its own instead of holding the application (D107). The runtime reads no environment variable and no
//! command-line flag: an app builds the path and the process around it (D29).

use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde::de::{self, IgnoredAny};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::Builder;

use crate::access::{self, Access, Blocks, WrittenAllow, WrittenDeny};
use crate::disk::read_regular;
use crate::geo::Geo;
use crate::list::{self, List};
use crate::route::{self, Route};

/// The default `queue_timeout`; with `DEFAULT_EVALUATION_TIMEOUT` it fits the reference `timeout processing` (D206).
const DEFAULT_QUEUE_TIMEOUT: Duration = Duration::from_millis(200);

/// The default `evaluation_timeout` (D85).
const DEFAULT_EVALUATION_TIMEOUT: Duration = Duration::from_millis(50);

/// The default `queue_size`.
const DEFAULT_QUEUE_SIZE: NonZeroUsize = NonZeroUsize::MIN.saturating_add(1023);

/// The default `max_in_flight` (D103).
const DEFAULT_MAX_IN_FLIGHT: NonZeroUsize = NonZeroUsize::MIN.saturating_add(19);

/// The largest `max_in_flight` a file may set (D103): far over what HAProxy keeps in flight, and small enough that a
/// typo cannot turn a connection into an unbounded queue.
const MAX_IN_FLIGHT_LIMIT: usize = 65_535;

/// The default `max_connections` (D223): about ten times the connections a saturated agent has open with HAProxy.
const DEFAULT_MAX_CONNECTIONS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(511);

/// The largest `max_connections` a file may set (D223): a descriptor and a few KiB of buffers each, and a number past
/// what a process may open is a typo.
const MAX_CONNECTIONS_LIMIT: usize = 65_535;

/// The default `handshake_timeout` (D223): HAProxy sends HAPROXY-HELLO as soon as it is connected, and the request
/// that waits for the connection fails at the reference `timeout processing`, 500ms (D206): four times that.
const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// The bounds of `handshake_timeout` (D223): under the lower, a slow network refuses a real HAProxy; over the upper, a
/// stalled handshake holds its memory and its descriptor for a minute.
const HANDSHAKE_TIMEOUT_RANGE: RangeInclusive<Duration> =
    Duration::from_millis(100)..=Duration::from_secs(60);

/// The default `idle_timeout` (D223): four times the 30s `timeout server` of the reference config, the idle timeout of
/// a pooled SPOP connection in HAProxy (`src/mux_spop.c:646`), which closes first and leaves this to dead peers.
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_mins(2);

/// The bounds of `idle_timeout` (D223): under the lower, a quiet connection costs a reconnect at every pause; over the
/// upper, a dead peer holds its place for a day.
const IDLE_TIMEOUT_RANGE: RangeInclusive<Duration> =
    Duration::from_secs(1)..=Duration::from_hours(24);

/// Why a config file could not be turned into a [`Config`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The config file could not be read.
    #[error("cannot read config file {}: {source}", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: io::Error,
    },
    /// An application file (D107) could not be read.
    #[error("cannot read application file {}: {source}", path.display())]
    ReadApplication {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: io::Error,
    },
    /// The config file, or an application file it names (D107), is not valid YAML, holds an unknown key or a value of
    /// the wrong type, or breaks a rule between keys.
    #[error("invalid config {}: {source}", path.display())]
    Parse {
        /// The file.
        path: PathBuf,
        /// What the parser found.
        source: Box<serde_saphyr::Error>,
    },
}

/// Where the agent listens: `bind`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Bind {
    /// `unix:///run/foulwaf.sock`: a Unix socket at an absolute path.
    Unix(PathBuf),
    /// `0.0.0.0:9000`, or `tcp://0.0.0.0:9000`.
    Tcp(SocketAddr),
}

/// The level of the agent's own logs: `log_level`. The apps map it onto their `tracing` subscriber.
///
/// coraza-spoa takes zerolog's names: `warning` is `warn`, and `fatal` and `panic` are the loudest level, `error`
/// here.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// `trace`.
    Trace,
    /// `debug`.
    Debug,
    /// `info`, the default.
    #[default]
    Info,
    /// `warn`, or `warning`.
    #[serde(alias = "warning")]
    Warn,
    /// `error`, `fatal` or `panic`.
    #[serde(alias = "fatal", alias = "panic")]
    Error,
}

/// What the agent's own logs keep: `log_filter`, `tracing-subscriber` directives (`info,foulwaf_runtime=debug`) that
/// take the place of `log_level` when set (D170).
///
/// It is checked when the config is parsed, so that a bad one fails a start, `--check` and a reload as any other key
/// does. A field value in a directive matches the value as displayed: regular expressions are off. It also matches
/// every value it starts with, under `tracing-subscriber` 0.3.24: `id=7-1-10` matches `7-1-1` and `7` too
/// (`docs/TODECIDE.md`).
///
/// It holds the directives trimmed, and the last of those that select the same thing, so that `tracing-subscriber`
/// never reads one with white space around it, nor two it compares as equal (D220).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogFilter(String);

impl LogFilter {
    fn builder() -> Builder {
        EnvFilter::builder().with_regex(false)
    }

    /// The filter for the app's subscriber.
    #[must_use]
    pub fn env_filter(&self) -> EnvFilter {
        // Parsed once already: the lossy parse drops nothing.
        Self::builder().parse_lossy(&self.0)
    }

    /// Each directive is read alone, which `EnvFilter` does at every comma, so that none reaches it with white space
    /// around it, and one of two that select the same thing is dropped before it compares them (D220).
    fn parse(text: &str) -> Result<Self, Invalid> {
        let mut directives = Vec::new();
        for directive in text.split(',').map(str::trim).filter(|d| !d.is_empty()) {
            let filter = Self::builder()
                .parse(directive)
                .map_err(|error| Invalid::LogFilter {
                    value: text.to_owned(),
                    reason: error.to_string(),
                })?;
            directives.push((selector(&filter), directive));
        }
        // An empty filter keeps nothing: `off` says so.
        if directives.is_empty() {
            return Err(Invalid::EmptyLogFilter);
        }
        // The last of each selector, in the order of the last ones: what a release build keeps.
        let mut seen = HashSet::new();
        let mut kept: Vec<&str> = directives
            .iter()
            .rev()
            .filter(|(selector, _)| seen.insert(selector))
            .map(|(_, directive)| *directive)
            .collect();
        kept.reverse();
        Ok(Self(kept.join(",")))
    }
}

/// What the one directive of `filter` selects: its display without the level, which is what two directives compare
/// as equal on (D220).
fn selector(filter: &EnvFilter) -> String {
    let shown = filter.to_string();
    // A level alone, the directive of no target and no field, has no `=`.
    shown
        .rsplit_once('=')
        .map_or("", |(selector, _level)| selector)
        .to_owned()
}

/// The OpenTelemetry export of the spans of the requests: `tracing` (D171). The app exports; the runtime checks the
/// keys.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Tracing {
    /// `tracing.otlp_endpoint`: the OTLP/HTTP traces URL the spans are posted to. Required.
    pub otlp_endpoint: OtlpEndpoint,
    /// `tracing.sample_ratio`: the share of the requests exported whatever their time and outcome; default 0.01.
    #[serde(default)]
    pub sample_ratio: SampleRatio,
    /// `tracing.slow`: a request that takes at least this long is exported; default `DEFAULT_SLOW`.
    #[serde(default = "default_slow", deserialize_with = "interval")]
    pub slow: Duration,
}

/// The default `tracing.slow`: half the default `evaluation_timeout`, so that a request is seen before it times out.
const DEFAULT_SLOW: Duration = Duration::from_millis(25);

const fn default_slow() -> Duration {
    DEFAULT_SLOW
}

pub(crate) fn interval<'de, D: de::Deserializer<'de>>(
    deserializer: D,
) -> Result<Duration, D::Error> {
    Interval::deserialize(deserializer).map(|interval| interval.0)
}

/// `tracing.otlp_endpoint`: an `http://` URL, as OTLP/HTTP's `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`. Without a path, the
/// path is OTLP's `/v1/traces`. No TLS: the collector is a neighbour (D171).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtlpEndpoint(String);

impl OtlpEndpoint {
    /// The URL.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for OtlpEndpoint {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::parse(String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

impl OtlpEndpoint {
    fn parse(url: String) -> Result<Self, Invalid> {
        let invalid = |reason: &str| Invalid::OtlpEndpoint {
            value: url.clone(),
            reason: reason.to_owned(),
        };
        let rest = url
            .strip_prefix("http://")
            .ok_or_else(|| invalid("expected http://host:port/path"))?;
        let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        if authority.is_empty() {
            return Err(invalid("no host"));
        }
        if authority.contains('@') || url.contains(|c: char| c.is_ascii_whitespace()) {
            return Err(invalid("no user and no space"));
        }
        Ok(Self(if path.is_empty() {
            format!("{url}/v1/traces")
        } else {
            url
        }))
    }
}

/// `tracing.sample_ratio`: a share in `[0, 1]`.
#[derive(Clone, Copy, Debug)]
pub struct SampleRatio(f64);

impl SampleRatio {
    /// The share.
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

impl Default for SampleRatio {
    fn default() -> Self {
        Self(0.01)
    }
}

impl<'de> Deserialize<'de> for SampleRatio {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let ratio = f64::deserialize(deserializer)?;
        if (0.0..=1.0).contains(&ratio) {
            Ok(Self(ratio))
        } else {
            Err(de::Error::custom(Invalid::SampleRatio(ratio)))
        }
    }
}

// Never NaN: the bits compare as the values.
impl PartialEq for SampleRatio {
    fn eq(&self, other: &Self) -> bool {
        self.0.to_bits() == other.0.to_bits()
    }
}

impl Eq for SampleRatio {}

/// The format of the agent's own logs: `log_format`.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// Human-readable lines, the default.
    #[default]
    Console,
    /// One JSON object per line.
    Json,
}

/// Where the audit log goes: `audit_log` (D13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditTarget {
    /// `/dev/stdout`.
    Stdout,
    /// `/dev/stderr`.
    Stderr,
    /// A file, created if absent and appended to.
    File(PathBuf),
}

/// What a request whose evaluation passed its deadline is answered with: `on_timeout` (D85).
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OnTimeout {
    /// An answer with `error` set (D37), the default.
    #[default]
    Error,
    /// Pass.
    Pass,
    /// The normal deny (D38).
    Deny,
}

/// What the audit log records of a transaction: `audit`, the application's or else the top-level one (D79).
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum AuditLevel {
    /// A record when a rule that logs matched, when the transaction was or would have been interrupted, or when its
    /// evaluation passed the deadline (D71, D85).
    Relevant,
    /// A record for every transaction.
    All,
    /// `all`, with the request headers and, in each rule, the values it matched.
    Verbose,
}

/// The default `audit_redact` (D79, D151): headers that carry credentials.
pub(crate) const DEFAULT_AUDIT_REDACT: [&str; 4] = [
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
];

/// The default `audit_redact_args` (D151): what the name of an argument that holds a credential contains.
pub(crate) const DEFAULT_AUDIT_REDACT_ARGS: [&str; 6] =
    ["pass", "pwd", "secret", "token", "apikey", "api_key"];

/// What the rule profile (D190) feeds: `metrics.rule_profile`. Each is off by default; either turns the profile on.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct RuleProfiling {
    /// `endpoint`: the ops port serves `/debug/rules`.
    #[serde(default)]
    pub endpoint: bool,
    /// `prometheus`: `/metrics` carries a time and an evaluation counter per rule and application.
    #[serde(default)]
    pub prometheus: bool,
}

impl RuleProfiling {
    /// Whether the evaluation threads keep a profile.
    #[must_use]
    pub const fn is_on(self) -> bool {
        self.endpoint || self.prometheus
    }
}

/// An application file, as read: its path, which is the entry's `file` joined to the config file's directory, and
/// the bytes the hash covers (D31, D107).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApplicationFile {
    pub(crate) path: PathBuf,
    pub(crate) bytes: Vec<u8>,
}

/// One application: a name the integration selects, its SecLang, and its evaluation budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Application {
    /// `name`: unique and not empty.
    pub name: String,
    /// `directives`: inline SecLang, which may `Include` embedded files (D30) or files on disk, relative to the
    /// directory of the file that holds the application: the config file, or the application file (D107).
    pub directives: String,
    /// `evaluation_timeout`, the application's or else the top-level one: how long an evaluation may run once a
    /// worker took it; default `DEFAULT_EVALUATION_TIMEOUT` (D85).
    pub evaluation_timeout: Duration,
    /// `on_timeout`, the application's or else the top-level one; default `error`.
    pub on_timeout: OnTimeout,
    /// `audit`, the application's or else the top-level one. Unset, each transaction takes `all` when it ran under
    /// `DetectionOnly` and `relevant` otherwise (D79, D151).
    pub audit: Option<AuditLevel>,
    /// `audit_slow_threshold`, the application's or else the top-level one: a transaction whose evaluation takes
    /// this long or longer is logged whatever its level (D152). Unset, none is logged for its time.
    pub audit_slow_threshold: Option<Duration>,
    /// `allow` and `deny`, each the application's or else the top-level one (D240).
    pub(crate) access: Access,
    /// The application file it was read from, or none for an application written in the config file (D107).
    pub(crate) file: Option<ApplicationFile>,
}

/// The checked config.
///
/// A key that is absent takes the default its field documents. Every field is public, so an app reads what it
/// needs; `#[non_exhaustive]` means a `Config` is only ever built by parsing (no struct literal outside the crate).
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Config {
    /// `bind`. Required. The runtime does not listen: the app does.
    pub bind: Bind,
    /// `log_level`; default `info`.
    pub log_level: LogLevel,
    /// `log_filter`: when set, it filters the logs instead of `log_level` (D170).
    pub log_filter: Option<LogFilter>,
    /// `log_format`; default `console`.
    pub log_format: LogFormat,
    /// `default_application`: the application a request that names no known one uses. It exists in `applications`.
    pub default_application: Option<String>,
    /// `applications`, in file order: those written in the config file and those read from application files.
    pub applications: Vec<Application>,
    /// `lists`, in file order: named sets of addresses (D81, D242); none by default.
    pub lists: Vec<List>,
    /// `routes`, in file order: the first that matches a request chooses its application (D77, D239); none by default.
    pub routes: Vec<Route>,
    /// `geo`: the databases that locate a client (D234, D248); none by default.
    pub geo: Geo,
    /// `workers`: the evaluation threads; default the available parallelism.
    pub workers: NonZeroUsize,
    /// `queue_size`: the slots of each lane of the evaluation queue (D266) and of the audit channel (D40); default 1024.
    pub queue_size: NonZeroUsize,
    /// `max_in_flight`: the requests an integration holds in flight on one connection (D103); default 20. The runtime
    /// does not read it: the app does, as `bind`.
    pub max_in_flight: NonZeroUsize,
    /// `max_connections`: the SPOP connections the agent holds open at once; one over it is closed at its accept
    /// (D223); default 512. The runtime does not read it: the app does, as `bind`, and refuses one its limit on open
    /// files has no room for.
    pub max_connections: NonZeroUsize,
    /// `handshake_timeout`: how long a connection may take to send HAPROXY-HELLO (D223); default 2s. The runtime
    /// does not read it: the app does, as `bind`.
    pub handshake_timeout: Duration,
    /// `idle_timeout`: how long a connection past its handshake may go with no frame and nothing in flight (D223);
    /// default 2m. The runtime does not read it: the app does, as `bind`.
    pub idle_timeout: Duration,
    /// `queue_timeout`: how long a job may wait in the queue (D40); default `DEFAULT_QUEUE_TIMEOUT` (D85).
    pub queue_timeout: Duration,
    /// `audit_log`: where the audit lines go (D13); unset, there is no audit log.
    pub audit_log: Option<AuditTarget>,
    /// `audit_redact`: the request headers whose value the audit log hides, lower case (D79, D89); default
    /// `authorization`, `proxy-authorization`, `cookie`, `set-cookie`.
    pub audit_redact: Vec<String>,
    /// `audit_redact_args`: an argument whose name holds one of these, in any case, has its value hidden (D151);
    /// default `pass`, `pwd`, `secret`, `token`, `apikey`, `api_key`.
    pub audit_redact_args: Vec<String>,
    /// `metrics.bind`: the Prometheus exporter's address (D32). The app serves it.
    pub metrics_bind: Option<SocketAddr>,
    /// `metrics.rule_profile`: what the rule profile feeds (D190); it needs `metrics.bind`.
    pub rule_profiling: RuleProfiling,
    /// `reload.check_interval`: how often the runtime recomputes the content hash (D31); unset, it never does.
    pub reload_check_interval: Option<Duration>,
    /// `tracing`: the OpenTelemetry export of the requests' spans (D171); unset, none.
    pub tracing: Option<Tracing>,
    ignored: Vec<String>,
}

impl Config {
    /// Parses `text`, the content of the file `path` (which the errors name), and reads from disk the application
    /// files it names (D107).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ReadApplication`] if an application file cannot be read, and
    /// [`ConfigError::Parse`], naming the file at fault (the config or an application file), for invalid YAML, an
    /// unknown key, a value of the wrong type or kind, a missing `bind`, a missing, duplicate or empty application
    /// name, an entry that holds `file` and another key, or a `default_application` that is not defined.
    pub fn from_yaml(text: &str, path: &Path) -> Result<Self, ConfigError> {
        Self::from_yaml_with(text, path, &read_regular)
    }

    /// Like [`from_yaml`](Self::from_yaml), but `read` supplies the application files. A relative `file` is joined to
    /// the directory of `path` (D107).
    pub(crate) fn from_yaml_with(
        text: &str,
        path: &Path,
        read: &Reader<'_>,
    ) -> Result<Self, ConfigError> {
        let mut raw: RawConfig = from_text(text).map_err(|source| parse_error(path, source))?;
        let dir = dir_of(path);
        let entries = std::mem::take(&mut raw.applications);
        let mut applications: Vec<(Resolved, Blocks)> = Vec::with_capacity(entries.len());
        for entry in entries {
            let resolved = match entry {
                Entry::Inline(fields) => Resolved {
                    fields: *fields,
                    file: None,
                },
                Entry::File(file) => read_application(dir.join(file), read)?,
            };
            if let Some((first, _)) = applications
                .iter()
                .find(|(known, _)| known.fields.name.0 == resolved.fields.name.0)
            {
                let error = Invalid::DuplicateApplication {
                    name: resolved.fields.name.0.clone(),
                    first: first.origin(path).display().to_string(),
                };
                return Err(rejected(resolved.origin(path), error));
            }
            let fields = &resolved.fields;
            let blocks = Blocks::resolve(
                fields.allow.as_ref(),
                fields.deny.as_ref(),
                &raw.lists,
                &raw.geo,
            )
            .map_err(|error| {
                let name = fields.name.0.clone();
                rejected(
                    resolved.origin(path),
                    Invalid::ApplicationAccess { name, error },
                )
            })?;
            applications.push((resolved, blocks));
        }
        Self::assemble(raw, applications).map_err(|error| rejected(path, error))
    }

    /// The coraza-spoa keys the file sets that mean nothing here (D30), as `log_file` or
    /// `applications.<name>.response_check`, followed by ` in <path>` for an application file (D107). The runtime
    /// warns of each at load.
    #[must_use]
    pub fn ignored_keys(&self) -> &[String] {
        &self.ignored
    }
}

/// A config file read from disk: its path, its bytes (which the hash covers, D31) and what they say.
#[derive(Clone, Debug)]
pub struct ConfigFile {
    path: PathBuf,
    bytes: Vec<u8>,
    config: Config,
}

impl ConfigFile {
    /// Reads and parses the file at `path`, and the application files it names. The path is made absolute, so that
    /// a relative `Include` keeps its meaning if the process changes directory.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Read`] if the file cannot be read; otherwise as [`from_bytes`](Self::from_bytes).
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let read_error = |source| ConfigError::Read {
            path: path.to_owned(),
            source,
        };
        let path = std::path::absolute(path).map_err(read_error)?;
        let bytes = read_regular(&path).map_err(|source| ConfigError::Read {
            path: path.clone(),
            source,
        })?;
        Self::from_bytes(path, bytes)
    }

    /// Parses `bytes` as the content of the file at the absolute `path`, and reads from disk the application files
    /// it names.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::ReadApplication`] if an application file cannot be read, [`ConfigError::Parse`] if
    /// the content or an application file is not valid.
    pub fn from_bytes(path: PathBuf, bytes: Vec<u8>) -> Result<Self, ConfigError> {
        Self::from_bytes_with(path, bytes, &read_regular)
    }

    /// Like [`from_bytes`](Self::from_bytes), but `read` supplies the application files, so that a fuzz target reads
    /// no disk.
    ///
    /// # Errors
    ///
    /// As [`from_bytes`](Self::from_bytes).
    pub fn from_bytes_with(
        path: PathBuf,
        bytes: Vec<u8>,
        read: &Reader<'_>,
    ) -> Result<Self, ConfigError> {
        let text = std::str::from_utf8(&bytes).map_err(|error| rejected(&path, error))?;
        let config = Config::from_yaml_with(text, &path, read)?;
        Ok(Self {
            path,
            bytes,
            config,
        })
    }

    /// The absolute path of the file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The raw bytes of the file.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The parsed content.
    #[must_use]
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// The directory a relative `Include` is read from.
    pub(crate) fn dir(&self) -> &Path {
        dir_of(&self.path)
    }
}

/// The directory of the config file: what a relative `file` and a relative `Include` of an inline application are
/// joined to.
fn dir_of(path: &Path) -> &Path {
    path.parent().unwrap_or_else(|| Path::new("/"))
}

/// The serde shape of the file. Every coraza-spoa key that means nothing here is an `Option<IgnoredAny>`: present
/// means warn (D30).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    bind: String,
    #[serde(default)]
    log_level: LogLevel,
    #[serde(default, deserialize_with = "log_filter")]
    log_filter: Option<LogFilter>,
    #[serde(default)]
    log_format: LogFormat,
    log_file: Option<IgnoredAny>,
    default_application: Option<String>,
    #[serde(default)]
    applications: Vec<Entry>,
    #[serde(default)]
    lists: Vec<List>,
    #[serde(default, deserialize_with = "present")]
    allow: Option<WrittenAllow>,
    #[serde(default, deserialize_with = "present")]
    deny: Option<WrittenDeny>,
    #[serde(default)]
    routes: Vec<route::Written>,
    #[serde(default)]
    geo: Geo,
    workers: Option<NonZeroUsize>,
    queue_size: Option<NonZeroUsize>,
    max_in_flight: Option<NonZeroUsize>,
    max_connections: Option<NonZeroUsize>,
    handshake_timeout: Option<Interval>,
    idle_timeout: Option<Interval>,
    queue_timeout: Option<Interval>,
    evaluation_timeout: Option<Interval>,
    on_timeout: Option<OnTimeout>,
    audit: Option<AuditLevel>,
    audit_slow_threshold: Option<Interval>,
    audit_log: Option<PathBuf>,
    audit_redact: Option<Names>,
    audit_redact_args: Option<Names>,
    metrics: Option<RawMetrics>,
    reload: Option<RawReload>,
    tracing: Option<Tracing>,
}

/// An entry of `applications`. Every key is optional here, so that one shape serves an inline application and a
/// `file`; [`Entry`] is what its keys allow, and the errors of its `TryFrom` carry the line of the entry.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApplication {
    /// Present when the key is, even with no value: that is an error, and not an inline application.
    #[serde(default, deserialize_with = "present")]
    file: Option<FilePath>,
    name: Option<Name>,
    directives: Option<String>,
    evaluation_timeout: Option<Interval>,
    on_timeout: Option<OnTimeout>,
    audit: Option<AuditLevel>,
    audit_slow_threshold: Option<Interval>,
    #[serde(default, deserialize_with = "present")]
    allow: Option<WrittenAllow>,
    #[serde(default, deserialize_with = "present")]
    deny: Option<WrittenDeny>,
    response_check: Option<IgnoredAny>,
    transaction_ttl_ms: Option<IgnoredAny>,
    log_level: Option<IgnoredAny>,
    log_file: Option<IgnoredAny>,
    log_format: Option<IgnoredAny>,
}

/// An application as written, inline or in a file, checked on its own: the whole of an application file (D107), so no
/// `file`, which `deny_unknown_fields` refuses. serde-saphyr gives no line to an error of a `TryFrom` on the document, so
/// what the file may hold is said by its fields, whose errors carry their line.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    name: Name,
    directives: Option<String>,
    evaluation_timeout: Option<Interval>,
    on_timeout: Option<OnTimeout>,
    audit: Option<AuditLevel>,
    audit_slow_threshold: Option<Interval>,
    #[serde(default, deserialize_with = "present")]
    allow: Option<WrittenAllow>,
    #[serde(default, deserialize_with = "present")]
    deny: Option<WrittenDeny>,
    response_check: Option<IgnoredAny>,
    transaction_ttl_ms: Option<IgnoredAny>,
    log_level: Option<IgnoredAny>,
    log_file: Option<IgnoredAny>,
    log_format: Option<IgnoredAny>,
}

/// The name of an application: not empty.
#[derive(Deserialize)]
#[serde(try_from = "String")]
struct Name(String);

/// A list of names compared in any case (`audit_redact`, `audit_redact_args`): none empty, kept in lower case.
#[derive(Deserialize)]
#[serde(try_from = "Vec<String>")]
struct Names(Vec<String>);

impl TryFrom<Vec<String>> for Names {
    type Error = Invalid;

    fn try_from(names: Vec<String>) -> Result<Self, Invalid> {
        if names.iter().any(String::is_empty) {
            return Err(Invalid::EmptyName);
        }
        Ok(Self(
            names.iter().map(|name| name.to_ascii_lowercase()).collect(),
        ))
    }
}

/// `names`, or else `default`.
fn names_or(names: Option<Names>, default: &[&str]) -> Vec<String> {
    names.map_or_else(
        || default.iter().map(|&name| name.to_owned()).collect(),
        |names| names.0,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMetrics {
    bind: Option<SocketAddr>,
    #[serde(default)]
    rule_profile: RuleProfiling,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReload {
    check_interval: Option<Interval>,
}

/// A rule between keys that a file breaks.
#[derive(Debug, thiserror::Error)]
enum Invalid {
    #[error("`bind` {value:?}: {reason}")]
    Bind { value: String, reason: String },
    #[error("an application has no `name`")]
    MissingApplicationName,
    #[error("an application has an empty `name`")]
    EmptyApplicationName,
    #[error("application {name:?} is defined twice, first in {first}")]
    DuplicateApplication { name: String, first: String },
    #[error("`file` is an empty path")]
    EmptyFile,
    #[error("an entry with `file` sets `{0}` too: it belongs in the file")]
    FileAlone(String),
    #[error("`default_application` {0:?} is not among `applications`")]
    UnknownDefault(String),
    #[error(transparent)]
    List(#[from] list::Error),
    #[error(transparent)]
    Access(#[from] access::Error),
    #[error("application {name:?}: {error}")]
    ApplicationAccess { name: String, error: access::Error },
    #[error(transparent)]
    Route(#[from] route::Error),
    #[error("`audit_log` is an empty path")]
    EmptyAuditLog,
    #[error("a list of names holds an empty one")]
    EmptyName,
    #[error("`max_in_flight` {0} is over {MAX_IN_FLIGHT_LIMIT}")]
    MaxInFlight(usize),
    #[error("`max_connections` {0} is over {MAX_CONNECTIONS_LIMIT}")]
    MaxConnections(usize),
    #[error("`{key}` {value:?} is not between {min:?} and {max:?}")]
    OutOfRange {
        key: &'static str,
        value: Duration,
        min: Duration,
        max: Duration,
    },
    #[error("`log_filter` is empty: `off` keeps no log")]
    EmptyLogFilter,
    #[error("`log_filter` {value:?}: {reason}")]
    LogFilter { value: String, reason: String },
    #[error("`tracing.otlp_endpoint` {value:?}: {reason}")]
    OtlpEndpoint { value: String, reason: String },
    #[error("`tracing.sample_ratio` {0} is not between 0 and 1")]
    SampleRatio(f64),
    #[error("`metrics.rule_profile` is on without `metrics.bind`, which would serve it")]
    RuleProfileUnserved,
}

/// The value of a `file` key: a path, or nothing if the key has no value or an empty one.
#[derive(Deserialize)]
#[serde(from = "Option<PathBuf>")]
struct FilePath(Option<PathBuf>);

impl From<Option<PathBuf>> for FilePath {
    fn from(path: Option<PathBuf>) -> Self {
        Self(path.filter(|path| !path.as_os_str().is_empty()))
    }
}

/// Reads `log_filter`, which the error of a bad one locates.
fn log_filter<'de, D: de::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<LogFilter>, D::Error> {
    let text = String::deserialize(deserializer)?;
    LogFilter::parse(&text).map(Some).map_err(de::Error::custom)
}

/// Reads a key that is present, null or not, as `Some`: only an absent key is `None`.
pub(crate) fn present<'de, D: de::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// What an entry of `applications` is (D107).
#[derive(Deserialize)]
#[serde(try_from = "RawApplication")]
enum Entry {
    Inline(Box<Fields>),
    File(PathBuf),
}

/// The names among `keys` whose flag says the file sets them.
fn set_keys(
    keys: impl IntoIterator<Item = (&'static str, bool)>,
) -> impl Iterator<Item = &'static str> {
    keys.into_iter().filter(|(_, set)| *set).map(|(key, _)| key)
}

impl RawApplication {
    /// The keys other than `file`.
    fn other_keys(&self) -> [(&'static str, bool); 13] {
        [
            ("name", self.name.is_some()),
            ("directives", self.directives.is_some()),
            ("evaluation_timeout", self.evaluation_timeout.is_some()),
            ("on_timeout", self.on_timeout.is_some()),
            ("audit", self.audit.is_some()),
            ("audit_slow_threshold", self.audit_slow_threshold.is_some()),
            ("allow", self.allow.is_some()),
            ("deny", self.deny.is_some()),
            ("response_check", self.response_check.is_some()),
            ("transaction_ttl_ms", self.transaction_ttl_ms.is_some()),
            ("log_level", self.log_level.is_some()),
            ("log_file", self.log_file.is_some()),
            ("log_format", self.log_format.is_some()),
        ]
    }
}

impl TryFrom<RawApplication> for Entry {
    type Error = Invalid;

    /// A `file` that stands alone, or an application.
    fn try_from(mut raw: RawApplication) -> Result<Self, Invalid> {
        let Some(file) = raw.file.take() else {
            return Fields::inline(raw).map(|fields| Self::Inline(Box::new(fields)));
        };
        let file = file.0.ok_or(Invalid::EmptyFile)?;
        let others: Vec<&str> = set_keys(raw.other_keys()).collect();
        if others.is_empty() {
            Ok(Entry::File(file))
        } else {
            Err(Invalid::FileAlone(others.join("`, `")))
        }
    }
}

impl Fields {
    /// The application that an inline entry holds.
    fn inline(raw: RawApplication) -> Result<Self, Invalid> {
        Ok(Self {
            name: raw.name.ok_or(Invalid::MissingApplicationName)?,
            directives: raw.directives,
            evaluation_timeout: raw.evaluation_timeout,
            on_timeout: raw.on_timeout,
            audit: raw.audit,
            audit_slow_threshold: raw.audit_slow_threshold,
            allow: raw.allow,
            deny: raw.deny,
            response_check: raw.response_check,
            transaction_ttl_ms: raw.transaction_ttl_ms,
            log_level: raw.log_level,
            log_file: raw.log_file,
            log_format: raw.log_format,
        })
    }

    /// The coraza-spoa keys it sets that mean nothing here (D30).
    fn ignored_keys(&self) -> impl Iterator<Item = &'static str> {
        set_keys([
            ("response_check", self.response_check.is_some()),
            ("transaction_ttl_ms", self.transaction_ttl_ms.is_some()),
            ("log_level", self.log_level.is_some()),
            ("log_file", self.log_file.is_some()),
            ("log_format", self.log_format.is_some()),
        ])
    }
}

impl TryFrom<String> for Name {
    type Error = Invalid;

    fn try_from(name: String) -> Result<Self, Invalid> {
        if name.is_empty() {
            Err(Invalid::EmptyApplicationName)
        } else {
            Ok(Self(name))
        }
    }
}

/// An application with the file it came from, if any.
struct Resolved {
    fields: Fields,
    file: Option<ApplicationFile>,
}

impl Resolved {
    /// The file that holds the application: its own, or else the config file `config`.
    fn origin<'path>(&'path self, config: &'path Path) -> &'path Path {
        self.file.as_ref().map_or(config, |file| &file.path)
    }
}

/// How a file is read from disk: the application files (D107) and those of the lists (D242).
pub(crate) type Reader<'captured> = dyn Fn(&Path) -> io::Result<Vec<u8>> + 'captured;

/// Reads and parses the application file `path` (D107).
fn read_application(path: PathBuf, read: &Reader<'_>) -> Result<Resolved, ConfigError> {
    let bytes = read(&path).map_err(|source| ConfigError::ReadApplication {
        path: path.clone(),
        source,
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|error| rejected(&path, error))?;
    let fields: Fields = from_text(text).map_err(|source| parse_error(&path, source))?;
    Ok(Resolved {
        fields,
        file: Some(ApplicationFile { path, bytes }),
    })
}

/// Parses the YAML of a config or application file. An error shows the lines around it, unless they may hold a URL,
/// whose query string may be a secret, or an API key that belongs in a file: it then gives the position and the reason
/// alone (D243, D256).
///
/// Only `true` and `false`, in YAML 1.2's three cases, are booleans: an unquoted `NO` is the text it is, a country (D250).
fn from_text<T: de::DeserializeOwned>(text: &str) -> Result<T, serde_saphyr::Error> {
    // The last one stands for what the parser cut from a very long line.
    let may_hold_a_secret = |text: &str| {
        let text = text.to_ascii_lowercase();
        ["://", "http:", "?", "key", "token", "…"]
            .iter()
            .any(|mark| text.contains(mark))
    };
    let options = serde_saphyr::options! { strict_booleans: true };
    serde_saphyr::from_str_with_options(text, options).map_err(|error| match error {
        serde_saphyr::Error::WithSnippet { regions, error, .. }
            if regions.iter().any(|shown| may_hold_a_secret(&shown.text)) =>
        {
            *error
        }
        error => error,
    })
}

fn parse_error(path: &Path, source: serde_saphyr::Error) -> ConfigError {
    ConfigError::Parse {
        path: path.to_owned(),
        source: Box::new(source),
    }
}

/// A [`ConfigError::Parse`] for `reason`, which has no position in the file.
fn rejected(path: &Path, reason: impl fmt::Display) -> ConfigError {
    parse_error(path, <serde_saphyr::Error as de::Error>::custom(reason))
}

impl Config {
    /// Checks the rules between keys, and builds the config from `raw` and its applications, which are read and
    /// checked on their own.
    fn assemble(raw: RawConfig, resolved: Vec<(Resolved, Blocks)>) -> Result<Self, Invalid> {
        list::check(&raw.lists)?;
        let default_access =
            Blocks::resolve(raw.allow.as_ref(), raw.deny.as_ref(), &raw.lists, &raw.geo)?;
        let mut ignored = Vec::new();
        if raw.log_file.is_some() {
            ignored.push("log_file".to_owned());
        }
        let mut applications = Vec::with_capacity(resolved.len());
        for (Resolved { fields, file }, blocks) in resolved {
            ignored.extend(fields.ignored_keys().map(|key| {
                let name = &fields.name.0;
                match &file {
                    Some(file) => format!("applications.{name}.{key} in {}", file.path.display()),
                    None => format!("applications.{name}.{key}"),
                }
            }));
            applications.push(Application {
                name: fields.name.0,
                directives: fields.directives.unwrap_or_default(),
                evaluation_timeout: fields
                    .evaluation_timeout
                    .or(raw.evaluation_timeout)
                    .map_or(DEFAULT_EVALUATION_TIMEOUT, |interval| interval.0),
                on_timeout: fields.on_timeout.or(raw.on_timeout).unwrap_or_default(),
                audit: fields.audit.or(raw.audit),
                audit_slow_threshold: fields
                    .audit_slow_threshold
                    .or(raw.audit_slow_threshold)
                    .map(|interval| interval.0),
                access: blocks.or(&default_access),
                file,
            });
        }
        if let Some(default) = &raw.default_application
            && !applications.iter().any(|app| &app.name == default)
        {
            return Err(Invalid::UnknownDefault(default.clone()));
        }
        let routes = route::resolve(raw.routes, &applications, &raw.lists, &raw.geo)?;
        let audit_log = raw.audit_log.map(audit_target).transpose()?;
        let max_in_flight = raw.max_in_flight.unwrap_or(DEFAULT_MAX_IN_FLIGHT);
        if max_in_flight.get() > MAX_IN_FLIGHT_LIMIT {
            return Err(Invalid::MaxInFlight(max_in_flight.get()));
        }
        let max_connections = raw.max_connections.unwrap_or(DEFAULT_MAX_CONNECTIONS);
        if max_connections.get() > MAX_CONNECTIONS_LIMIT {
            return Err(Invalid::MaxConnections(max_connections.get()));
        }
        let handshake_timeout = within(
            "handshake_timeout",
            raw.handshake_timeout
                .map_or(DEFAULT_HANDSHAKE_TIMEOUT, |interval| interval.0),
            &HANDSHAKE_TIMEOUT_RANGE,
        )?;
        let idle_timeout = within(
            "idle_timeout",
            raw.idle_timeout
                .map_or(DEFAULT_IDLE_TIMEOUT, |interval| interval.0),
            &IDLE_TIMEOUT_RANGE,
        )?;
        let (metrics_bind, rule_profiling) = raw
            .metrics
            .map_or((None, RuleProfiling::default()), |metrics| {
                (metrics.bind, metrics.rule_profile)
            });
        if rule_profiling.is_on() && metrics_bind.is_none() {
            return Err(Invalid::RuleProfileUnserved);
        }
        Ok(Self {
            bind: parse_bind(&raw.bind)?,
            log_level: raw.log_level,
            log_filter: raw.log_filter,
            log_format: raw.log_format,
            default_application: raw.default_application,
            applications,
            lists: raw.lists,
            routes,
            geo: raw.geo,
            workers: raw.workers.unwrap_or_else(default_workers),
            queue_size: raw.queue_size.unwrap_or(DEFAULT_QUEUE_SIZE),
            max_in_flight,
            max_connections,
            handshake_timeout,
            idle_timeout,
            queue_timeout: raw
                .queue_timeout
                .map_or(DEFAULT_QUEUE_TIMEOUT, |interval| interval.0),
            audit_log,
            audit_redact: names_or(raw.audit_redact, &DEFAULT_AUDIT_REDACT),
            audit_redact_args: names_or(raw.audit_redact_args, &DEFAULT_AUDIT_REDACT_ARGS),
            metrics_bind,
            rule_profiling,
            reload_check_interval: raw
                .reload
                .and_then(|reload| reload.check_interval)
                .map(|interval| interval.0),
            tracing: raw.tracing,
            ignored,
        })
    }
}

fn default_workers() -> NonZeroUsize {
    std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN)
}

fn audit_target(path: PathBuf) -> Result<AuditTarget, Invalid> {
    if path.as_os_str().is_empty() {
        return Err(Invalid::EmptyAuditLog);
    }
    Ok(match path.to_str() {
        Some("/dev/stdout") => AuditTarget::Stdout,
        Some("/dev/stderr") => AuditTarget::Stderr,
        _ => AuditTarget::File(path),
    })
}

fn parse_bind(value: &str) -> Result<Bind, Invalid> {
    let invalid = |reason: &str| Invalid::Bind {
        value: value.to_owned(),
        reason: reason.to_owned(),
    };
    if let Some(path) = value.strip_prefix("unix://") {
        return if path.starts_with('/') {
            Ok(Bind::Unix(PathBuf::from(path)))
        } else {
            Err(invalid("a Unix socket path must be absolute: unix:///path"))
        };
    }
    let address = value.strip_prefix("tcp://").unwrap_or(value);
    address
        .parse()
        .map(Bind::Tcp)
        .map_err(|_| invalid("expected unix:///path or an IP address and port, like 0.0.0.0:9000"))
}

/// `value`, if the file's `key` allows it.
fn within(
    key: &'static str,
    value: Duration,
    range: &RangeInclusive<Duration>,
) -> Result<Duration, Invalid> {
    if range.contains(&value) {
        Ok(value)
    } else {
        Err(Invalid::OutOfRange {
            key,
            value,
            min: *range.start(),
            max: *range.end(),
        })
    }
}

/// A positive duration written as an integer and a unit: `250ms`, `2s`, `5m`, `1h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Interval(pub(crate) Duration);

impl<'de> Deserialize<'de> for Interval {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = Interval;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a duration like 250ms, 2s, 5m or 1h")
            }

            fn visit_str<E: de::Error>(self, text: &str) -> Result<Interval, E> {
                parse_interval(text).map(Interval).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}

fn parse_interval(text: &str) -> Result<Duration, String> {
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| format!("duration {text:?} has no unit (ms, s, m or h)"))?;
    let (digits, unit) = text.split_at(split);
    let count: u64 = digits
        .parse()
        .map_err(|_| format!("duration {text:?} must start with a whole number"))?;
    let seconds_per_unit = match unit {
        "ms" => None,
        "s" => Some(1),
        "m" => Some(60),
        "h" => Some(3600),
        _ => return Err(format!("duration {text:?}: unit must be ms, s, m or h")),
    };
    let duration = match seconds_per_unit {
        None => Duration::from_millis(count),
        Some(per) => Duration::from_secs(count.checked_mul(per).ok_or("duration too large")?),
    };
    if duration.is_zero() {
        return Err(format!("duration {text:?} must not be zero"));
    }
    Ok(duration)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Config, ConfigError> {
        Config::from_yaml(text, Path::new("test.yaml"))
    }

    fn message(text: &str) -> String {
        parse(text).unwrap_err().to_string()
    }

    #[test]
    fn minimal_config_takes_the_defaults() {
        let config = parse("bind: 127.0.0.1:9000\n").unwrap();
        assert_eq!(config.bind, Bind::Tcp("127.0.0.1:9000".parse().unwrap()));
        assert_eq!(config.log_level, LogLevel::Info);
        assert_eq!(config.log_filter, None);
        assert_eq!(config.log_format, LogFormat::Console);
        assert_eq!(config.queue_size.get(), 1024);
        assert_eq!(config.max_in_flight.get(), 20);
        assert_eq!(config.queue_timeout, DEFAULT_QUEUE_TIMEOUT);
        assert_eq!(config.max_connections.get(), 512);
        assert_eq!(config.handshake_timeout, Duration::from_secs(2));
        assert_eq!(config.idle_timeout, Duration::from_mins(2));
        assert!(config.workers.get() >= 1);
        assert_eq!(config.applications, Vec::new());
        assert_eq!(config.audit_log, None);
        assert_eq!(config.metrics_bind, None);
        assert_eq!(config.rule_profiling, RuleProfiling::default());
        assert!(!config.rule_profiling.is_on());
        assert_eq!(config.reload_check_interval, None);
        assert_eq!(config.ignored_keys(), Vec::<String>::new());
    }

    #[test]
    fn the_rule_profile_is_off_by_default_and_needs_metrics_bind() {
        let on = |keys: &str| {
            parse(&format!(
                "bind: 127.0.0.1:1\nmetrics:\n  bind: 127.0.0.1:9100\n  rule_profile:\n{keys}"
            ))
            .map(|config| config.rule_profiling)
        };
        let endpoint = on("    endpoint: true\n").unwrap();
        assert!(endpoint.endpoint && !endpoint.prometheus && endpoint.is_on());
        let prometheus = on("    prometheus: true\n").unwrap();
        assert!(!prometheus.endpoint && prometheus.prometheus && prometheus.is_on());
        assert!(!on("    endpoint: false\n").unwrap().is_on());
        assert!(
            on("    bogus: true\n")
                .unwrap_err()
                .to_string()
                .contains("bogus")
        );
        assert!(
            message("bind: 127.0.0.1:1\nmetrics:\n  rule_profile:\n    endpoint: true\n")
                .contains("metrics.bind")
        );
        let off =
            parse("bind: 127.0.0.1:1\nmetrics:\n  rule_profile:\n    prometheus: false\n").unwrap();
        assert!(!off.rule_profiling.is_on());
    }

    #[test]
    fn coraza_spoa_example_parses_and_warns_of_what_it_ignores() {
        let config = parse(
            "bind: unix:///run/coraza-spoa/coraza-spoa.sock\n\
             log_level: warning\n\
             log_file: /dev/stdout\n\
             log_format: json\n\
             default_application: sample_app\n\
             applications:\n\
             \x20 - name: sample_app\n\
             \x20   directives: |\n\
             \x20     Include @coraza.conf-recommended\n\
             \x20   response_check: false\n\
             \x20   transaction_ttl_ms: 60000\n\
             \x20   log_level: info\n\
             \x20   log_file: /dev/stdout\n\
             \x20   log_format: console\n",
        )
        .unwrap();
        assert_eq!(
            config.bind,
            Bind::Unix("/run/coraza-spoa/coraza-spoa.sock".into())
        );
        assert_eq!(config.log_level, LogLevel::Warn);
        assert_eq!(config.log_format, LogFormat::Json);
        assert_eq!(
            config.applications[0].directives,
            "Include @coraza.conf-recommended\n"
        );
        assert_eq!(
            config.ignored_keys(),
            [
                "log_file",
                "applications.sample_app.response_check",
                "applications.sample_app.transaction_ttl_ms",
                "applications.sample_app.log_level",
                "applications.sample_app.log_file",
                "applications.sample_app.log_format",
            ]
        );
    }

    #[test]
    fn our_own_keys_parse() {
        let config = parse(
            "bind: tcp://0.0.0.0:9000\n\
             workers: 3\n\
             queue_size: 8\n\
             max_in_flight: 5\n\
             max_connections: 9\n\
             handshake_timeout: 750ms\n\
             idle_timeout: 90s\n\
             queue_timeout: 1s\n\
             audit_log: /var/log/foulwaf/audit.jsonl\n\
             metrics:\n\x20 bind: 127.0.0.1:9100\n\
             reload:\n\x20 check_interval: 30s\n",
        )
        .unwrap();
        assert_eq!(config.workers.get(), 3);
        assert_eq!(config.queue_size.get(), 8);
        assert_eq!(config.max_in_flight.get(), 5);
        assert_eq!(config.max_connections.get(), 9);
        assert_eq!(config.handshake_timeout, Duration::from_millis(750));
        assert_eq!(config.idle_timeout, Duration::from_secs(90));
        assert_eq!(config.queue_timeout, Duration::from_secs(1));
        assert_eq!(
            config.audit_log,
            Some(AuditTarget::File("/var/log/foulwaf/audit.jsonl".into()))
        );
        assert_eq!(config.metrics_bind, Some("127.0.0.1:9100".parse().unwrap()));
        assert_eq!(config.reload_check_interval, Some(Duration::from_secs(30)));
    }

    /// D171: `tracing` needs an `http://` endpoint, defaults its path, ratio and threshold, and refuses a ratio out of
    /// `[0, 1]`.
    #[test]
    fn tracing_is_checked_when_the_config_is_parsed() {
        let tracing = |keys: &str| {
            parse(&format!("bind: 127.0.0.1:1\ntracing:\n{keys}")).map(|config| config.tracing)
        };
        let set = tracing("  otlp_endpoint: http://alloy:4318\n")
            .unwrap()
            .expect("set");
        assert_eq!(set.otlp_endpoint.as_str(), "http://alloy:4318/v1/traces");
        assert_eq!(set.sample_ratio.get().to_bits(), 0.01_f64.to_bits());
        assert_eq!(set.slow, Duration::from_millis(25));
        let set =
            tracing("  otlp_endpoint: http://alloy:4318/otlp\n  sample_ratio: 1\n  slow: 1s\n")
                .unwrap()
                .expect("set");
        assert_eq!(set.otlp_endpoint.as_str(), "http://alloy:4318/otlp");
        assert_eq!(set.sample_ratio, SampleRatio(1.0));
        assert_eq!(set.slow, Duration::from_secs(1));
        assert_eq!(parse("bind: 127.0.0.1:1\n").unwrap().tracing, None);
        for (keys, error) in [
            ("  sample_ratio: 0.5\n", "otlp_endpoint"),
            (
                "  otlp_endpoint: https://alloy:4318\n",
                "expected http://host:port/path",
            ),
            ("  otlp_endpoint: http:///v1/traces\n", "no host"),
            (
                "  otlp_endpoint: http://me@alloy:4318\n",
                "no user and no space",
            ),
            (
                "  otlp_endpoint: \"http://alloy:4318/a b\"\n",
                "no user and no space",
            ),
            (
                "  otlp_endpoint: http://a\n  sample_ratio: 1.5\n",
                "1.5 is not between 0 and 1",
            ),
            (
                "  otlp_endpoint: http://a\n  sample_ratio: -0.1\n",
                "not between 0 and 1",
            ),
            (
                "  otlp_endpoint: http://a\n  slow: 0ms\n",
                "must not be zero",
            ),
            ("  otlp_endpoint: http://a\n  head: 1\n", "head"),
        ] {
            let message = tracing(keys).unwrap_err().to_string();
            assert!(message.contains(error), "{keys}: {message}");
        }
    }

    /// D170: `log_filter` is parsed with the config, and a bad one fails it with its line.
    #[test]
    fn log_filter_is_checked_when_the_config_is_parsed() {
        let config =
            parse("bind: 127.0.0.1:1\nlog_filter: \"warn,foulwaf_runtime[notify{id=a}]=trace\"\n")
                .unwrap();
        let filter = config.log_filter.expect("set");
        assert_eq!(
            filter.env_filter().to_string(),
            "warn,foulwaf_runtime[notify{id=a}]=trace"
        );
        let bad = message("bind: 127.0.0.1:1\nlog_filter: foulwaf=loud\n");
        assert!(bad.contains("`log_filter` \"foulwaf=loud\""), "{bad}");
        assert!(bad.contains("line 2"), "{bad}");
        assert!(
            message("bind: 127.0.0.1:1\nlog_filter: \" \"\n").contains("`log_filter` is empty")
        );
        assert!(message("bind: 127.0.0.1:1\nlog_filter:\n").contains("log_filter"));
    }

    /// D170: a field value in `log_filter` is the value as displayed, not a regular expression: an id such as `a(`,
    /// no valid one, is taken as it is.
    #[test]
    fn a_log_filter_field_value_is_matched_literally() {
        let config =
            parse("bind: 127.0.0.1:1\nlog_filter: \"warn,[notify{id=a(}]=debug\"\n").unwrap();
        assert_eq!(
            config.log_filter.expect("set").env_filter().to_string(),
            "warn,[notify{id=a(}]=debug"
        );
    }

    /// D220: `tracing-subscriber` 0.3.24 slices a directive at offsets shifted by its leading white space, which
    /// panics before a non-ASCII character and takes a target for another. The setting reaches it trimmed: the spaced
    /// form is the plain form.
    #[test]
    fn log_filter_directives_are_trimmed_before_tracing_subscriber_reads_them() {
        let filter = |text: &str| {
            parse(&format!("bind: 127.0.0.1:1\nlog_filter: {text:?}\n"))
                .unwrap()
                .log_filter
                .expect("set")
                .env_filter()
                .to_string()
        };
        for plain in [
            "warn,foulwaf_runtime=debug",
            "warn,foulwaf_runtime",
            "warn,[notify{id=a}]=trace",
            "warn,é=trace",
        ] {
            for spaced in [
                plain.replace(',', ", "),
                plain.replace(',', " ,\t"),
                format!(" {plain}\n"),
                plain.replace(',', ",,  ,"),
            ] {
                assert_eq!(filter(&spaced), filter(plain), "{spaced:?}");
            }
        }
    }

    /// D220: the input of the fuzz crash of 2026-12-26 (`fuzz/seeds/runtime_config/`) is refused or taken, and no
    /// panic.
    #[test]
    fn a_log_filter_with_white_space_before_a_multibyte_character_is_no_panic() {
        let crash = include_str!(
            "../../../fuzz/seeds/runtime_config/log-filter-multibyte-after-space.yaml"
        );
        let bad = message(&format!("bind: 127.0.0.1:1\n{crash}"));
        assert!(bad.contains("`log_filter` \"1~W"), "{bad}");
        assert!(parse("bind: 127.0.0.1:1\nlog_filter: \"warn,  أ=debug\"\n").is_ok());
    }

    /// D220: a filter of separators alone keeps nothing, as an empty one.
    #[test]
    fn a_log_filter_of_separators_is_empty() {
        assert!(
            message("bind: 127.0.0.1:1\nlog_filter: \" , ,\"\n").contains("`log_filter` is empty")
        );
    }

    /// D220: two directives that select the same thing are one, and the last wins, as in a release build of
    /// `tracing-subscriber` 0.3.24. A build with debug assertions panics on a pair that differs in a field value
    /// (`[{id=a}],[{id=a}]`), so the pair never reaches it.
    #[test]
    fn a_log_filter_keeps_the_last_of_two_directives_that_select_the_same() {
        for (text, kept, shown) in [
            ("[{id=a}],[{id=a}]", "[{id=a}]", "[{id=a}]=trace"),
            (
                "[{id=a}]=trace,[{id=a}]=debug",
                "[{id=a}]=debug",
                "[{id=a}]=debug",
            ),
            ("x[s{id=a}],x[s{id=a}]", "x[s{id=a}]", "x[s{id=a}]=trace"),
            ("a=debug,a=info", "a=info", "a=info"),
            ("a=info,a=debug", "a=debug", "a=debug"),
            ("a,a=info", "a=info", "a=info"),
            // The last of each selector, in the order of those last ones.
            (
                "[{id=a}],[{id=b}]=info, [{id=a}]=warn",
                "[{id=b}]=info,[{id=a}]=warn",
                "[{id=b}]=info,[{id=a}]=warn",
            ),
        ] {
            let filter = LogFilter::parse(text).expect(text);
            assert_eq!(filter.0, kept, "{text}");
            assert_eq!(filter.env_filter().to_string(), shown, "{text}");
        }
    }

    /// D220: directives that differ in the target, the span, the field or its value select different things.
    #[test]
    fn a_log_filter_keeps_directives_that_select_different_things() {
        let text = "a,ab,[s],[t],[{id=a}],[{id=b}],[{k=a}],[s{id=a}],a[{id=a}],[{id=1}],[{id=1.5}]";
        assert_eq!(LogFilter::parse(text).expect(text).0, text);
    }

    #[test]
    fn audit_log_names_the_standard_streams() {
        let target = |path| {
            parse(&format!("bind: 127.0.0.1:1\naudit_log: {path}\n"))
                .unwrap()
                .audit_log
        };
        assert_eq!(target("/dev/stdout"), Some(AuditTarget::Stdout));
        assert_eq!(target("/dev/stderr"), Some(AuditTarget::Stderr));
    }

    #[test]
    fn an_application_overrides_the_top_level_evaluation_budget() {
        let config = parse(
            "bind: 127.0.0.1:1\n\
             evaluation_timeout: 1s\n\
             on_timeout: pass\n\
             applications:\n\
             \x20 - name: own\n\
             \x20   evaluation_timeout: 50ms\n\
             \x20   on_timeout: deny\n\
             \x20 - name: inherited\n",
        )
        .unwrap();
        let budget = |app: &Application| (app.evaluation_timeout, app.on_timeout);
        assert_eq!(
            budget(&config.applications[0]),
            (Duration::from_millis(50), OnTimeout::Deny)
        );
        assert_eq!(
            budget(&config.applications[1]),
            (Duration::from_secs(1), OnTimeout::Pass)
        );
        let defaults = parse("bind: 127.0.0.1:1\napplications:\n  - name: a\n").unwrap();
        assert_eq!(
            budget(&defaults.applications[0]),
            (DEFAULT_EVALUATION_TIMEOUT, OnTimeout::Error)
        );
        assert!(message("bind: 127.0.0.1:1\non_timeout: drop\n").contains("on_timeout"));
    }

    /// D79: `audit` is set at the top level and per application, the application's winning; unset, the record's
    /// builder picks it from the rule engine. D151: the redaction lists are lower-cased, and an empty name refused.
    #[test]
    fn audit_levels_and_redaction_lists_parse() {
        let config = parse(
            "bind: 127.0.0.1:1\n\
             audit: all\n\
             audit_redact: [Authorization, X-Api-Key]\n\
             audit_redact_args: [PIN]\n\
             applications:\n\
             \x20 - name: own\n\
             \x20   audit: verbose\n\
             \x20 - name: inherited\n",
        )
        .unwrap();
        assert_eq!(config.applications[0].audit, Some(AuditLevel::Verbose));
        assert_eq!(config.applications[1].audit, Some(AuditLevel::All));
        assert_eq!(config.audit_redact, ["authorization", "x-api-key"]);
        assert_eq!(config.audit_redact_args, ["pin"]);
        let defaults = parse("bind: 127.0.0.1:1\napplications:\n  - name: a\n").unwrap();
        assert_eq!(defaults.applications[0].audit, None);
        assert_eq!(defaults.audit_redact, DEFAULT_AUDIT_REDACT);
        assert_eq!(defaults.audit_redact_args, DEFAULT_AUDIT_REDACT_ARGS);
        let none = parse("bind: 127.0.0.1:1\naudit_redact: []\naudit_redact_args: []\n").unwrap();
        assert!(none.audit_redact.is_empty() && none.audit_redact_args.is_empty());
        assert!(message("bind: 127.0.0.1:1\naudit: everything\n").contains("everything"));
        assert!(message("bind: 127.0.0.1:1\naudit_redact: ['']\n").contains("empty"));
        assert!(message("bind: 127.0.0.1:1\naudit_redact_args: [a, '']\n").contains("empty"));
    }

    /// D152: `audit_slow_threshold` is set at the top level and per application, the application's winning; unset,
    /// it is none; zero is refused, as every duration.
    #[test]
    fn the_slow_threshold_parses_at_both_levels() {
        let config = parse(
            "bind: 127.0.0.1:1\n\
             audit_slow_threshold: 250ms\n\
             applications:\n\
             \x20 - name: own\n\
             \x20   audit_slow_threshold: 2s\n\
             \x20 - name: inherited\n",
        )
        .unwrap();
        assert_eq!(
            config.applications[0].audit_slow_threshold,
            Some(Duration::from_secs(2))
        );
        assert_eq!(
            config.applications[1].audit_slow_threshold,
            Some(Duration::from_millis(250))
        );
        let unset = parse("bind: 127.0.0.1:1\napplications:\n  - name: a\n").unwrap();
        assert_eq!(unset.applications[0].audit_slow_threshold, None);
        assert!(message("bind: 127.0.0.1:1\naudit_slow_threshold: 0ms\n").contains("zero"));
        assert!(
            message(
                "bind: 127.0.0.1:1\napplications:\n  - file: a.yaml\n    audit_slow_threshold: 1s\n"
            )
            .contains("audit_slow_threshold")
        );
    }

    #[test]
    fn unknown_keys_are_rejected_at_every_level() {
        assert!(message("bind: 127.0.0.1:1\nbogus: 1\n").contains("bogus"));
        assert!(
            message("bind: 127.0.0.1:1\napplications:\n  - name: a\n    bogus: 1\n")
                .contains("bogus")
        );
        assert!(message("bind: 127.0.0.1:1\nmetrics:\n  bogus: 1\n").contains("bogus"));
        assert!(message("bind: 127.0.0.1:1\nreload:\n  bogus: 1\n").contains("bogus"));
    }

    #[test]
    fn bad_values_say_what_is_wrong() {
        assert!(message("log_level: info\n").contains("bind"));
        assert!(message("bind: nowhere\n").contains("unix:///path or an IP address and port"));
        assert!(message("bind: unix://relative.sock\n").contains("must be absolute"));
        assert!(message("bind: 127.0.0.1:1\nworkers: 0\n").contains("workers"));
        assert!(message("bind: 127.0.0.1:1\nmax_in_flight: 0\n").contains("max_in_flight"));
        assert!(
            message("bind: 127.0.0.1:1\nmax_in_flight: 65536\n")
                .contains("`max_in_flight` 65536 is over 65535")
        );
        let largest = parse("bind: 127.0.0.1:1\nmax_in_flight: 65535\n")
            .expect("the limit itself is allowed");
        assert_eq!(largest.max_in_flight.get(), 65_535);
        assert!(message("bind: 127.0.0.1:1\nmax_connections: 0\n").contains("max_connections"));
        assert!(
            message("bind: 127.0.0.1:1\nmax_connections: 65536\n")
                .contains("`max_connections` 65536 is over 65535")
        );
        let most = parse("bind: 127.0.0.1:1\nmax_connections: 65535\n")
            .expect("the limit itself is allowed");
        assert_eq!(most.max_connections.get(), 65_535);
        assert!(
            message("bind: 127.0.0.1:1\nhandshake_timeout: 99ms\n")
                .contains("`handshake_timeout` 99ms is not between 100ms and 60s")
        );
        assert!(
            message("bind: 127.0.0.1:1\nhandshake_timeout: 61s\n").contains("61s is not between")
        );
        for edge in ["100ms", "60s"] {
            parse(&format!("bind: 127.0.0.1:1\nhandshake_timeout: {edge}\n"))
                .expect("the bounds themselves are allowed");
        }
        assert!(
            message("bind: 127.0.0.1:1\nidle_timeout: 999ms\n")
                .contains("`idle_timeout` 999ms is not between 1s and 86400s")
        );
        assert!(
            message("bind: 127.0.0.1:1\nidle_timeout: 25h\n").contains("90000s is not between")
        );
        for edge in ["1s", "24h"] {
            parse(&format!("bind: 127.0.0.1:1\nidle_timeout: {edge}\n"))
                .expect("the bounds themselves are allowed");
        }
        assert!(message("bind: 127.0.0.1:1\nlog_level: loud\n").contains("loud"));
        assert!(message("bind: 127.0.0.1:1\nqueue_timeout: 0ms\n").contains("must not be zero"));
        assert!(message("bind: 127.0.0.1:1\nqueue_timeout: 5\n").contains("no unit"));
        assert!(message("bind: 127.0.0.1:1\nqueue_timeout: 5d\n").contains("unit must be"));
        assert!(message("bind: 127.0.0.1:1\naudit_log: ''\n").contains("empty path"));
        assert!(message("bind: [\n").contains("test.yaml"));
    }

    #[test]
    fn applications_are_checked_against_each_other() {
        assert!(
            message("bind: 127.0.0.1:1\napplications:\n  - name: ''\n").contains("empty `name`")
        );
        assert!(
            message("bind: 127.0.0.1:1\napplications:\n  - name: a\n  - name: a\n")
                .contains("defined twice")
        );
        assert!(
            message("bind: 127.0.0.1:1\ndefault_application: b\napplications:\n  - name: a\n")
                .contains("not among `applications`")
        );
    }

    /// Parses `text` as `/etc/foulwaf/foulwaf.yaml`, with `files` (full path, content) as the disk.
    fn parse_with(text: &str, files: &[(&str, &str)]) -> Result<Config, ConfigError> {
        Config::from_yaml_with(text, Path::new("/etc/foulwaf/foulwaf.yaml"), &|path| {
            files
                .iter()
                .find(|(known, _)| Path::new(known) == path)
                .map(|(_, content)| content.as_bytes().to_vec())
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))
        })
    }

    fn message_with(text: &str, files: &[(&str, &str)]) -> String {
        parse_with(text, files).unwrap_err().to_string()
    }

    /// D243.
    #[test]
    fn an_error_shows_its_lines_unless_they_may_hold_a_url() {
        let shown =
            "# See https://example.com/?a\n\n\n\nbind: 127.0.0.1:1\ndefault_aplication: a\n";
        let error = message(shown);
        assert!(error.contains("| default_aplication: a"), "{error}");

        let file = |text| {
            let config = "bind: 127.0.0.1:1\napplications: [{file: a.yaml}]\n";
            message_with(config, &[("/etc/foulwaf/a.yaml", text)])
        };
        let error = file("name: a\ndirective: SecRuleEngine On\n");
        assert!(error.contains("| directive: SecRuleEngine On"), "{error}");
        let error = file("name: a\nhttp: 'https://h/a?s3cret'\n");
        assert!(
            error.contains("a.yaml") && error.contains("line 2"),
            "{error}"
        );
        assert!(!error.contains("s3cret"), "{error}");
    }

    const APPLICATION_FILE: &str = "name: api\ndirectives: SecRuleEngine On\n";

    #[test]
    fn inline_and_file_applications_mix_in_list_order() {
        let config = parse_with(
            "bind: 127.0.0.1:1\napplications:\n  - name: web\n  - file: api.yaml\n  - name: admin\n",
            &[("/etc/foulwaf/api.yaml", APPLICATION_FILE)],
        )
        .unwrap();
        let names: Vec<_> = config
            .applications
            .iter()
            .map(|app| app.name.as_str())
            .collect();
        assert_eq!(names, ["web", "api", "admin"]);
        assert_eq!(config.applications[0].file, None);
        assert_eq!(config.applications[1].directives, "SecRuleEngine On");
        assert_eq!(config.applications[2].file, None);
        let file = config.applications[1].file.as_ref().unwrap();
        assert_eq!(file.bytes, APPLICATION_FILE.as_bytes());
    }

    #[test]
    fn a_relative_file_is_relative_to_the_config_directory_and_an_absolute_one_is_kept() {
        let config = parse_with(
            "bind: 127.0.0.1:1\napplications:\n  - file: apps/a.yaml\n  - file: /srv/b.yaml\n  - file: ../c.yaml\n",
            &[
                ("/etc/foulwaf/apps/a.yaml", "name: a\n"),
                ("/srv/b.yaml", "name: b\n"),
                ("/etc/foulwaf/../c.yaml", "name: c\n"),
            ],
        )
        .unwrap();
        let paths: Vec<_> = config
            .applications
            .iter()
            .map(|app| app.file.as_ref().unwrap().path.clone())
            .collect();
        assert_eq!(
            paths,
            [
                Path::new("/etc/foulwaf/apps/a.yaml"),
                Path::new("/srv/b.yaml"),
                Path::new("/etc/foulwaf/../c.yaml"),
            ]
        );
    }

    #[test]
    fn an_application_file_takes_the_top_level_budget_and_reports_what_it_ignores() {
        let config = parse_with(
            "bind: 127.0.0.1:1\nevaluation_timeout: 7ms\non_timeout: pass\napplications:\n  - file: a.yaml\n  - file: b.yaml\n",
            &[
                ("/etc/foulwaf/a.yaml", "name: a\nlog_level: debug\n"),
                (
                    "/etc/foulwaf/b.yaml",
                    "name: b\nevaluation_timeout: 9ms\non_timeout: error\n",
                ),
            ],
        )
        .unwrap();
        assert_eq!(
            config.applications[0].evaluation_timeout,
            Duration::from_millis(7)
        );
        assert_eq!(config.applications[0].on_timeout, OnTimeout::Pass);
        assert_eq!(
            config.applications[1].evaluation_timeout,
            Duration::from_millis(9)
        );
        assert_eq!(config.applications[1].on_timeout, OnTimeout::Error);
        assert_eq!(
            config.ignored_keys(),
            ["applications.a.log_level in /etc/foulwaf/a.yaml"]
        );
    }

    #[test]
    fn a_missing_application_file_is_named() {
        let error = parse_with(
            "bind: 127.0.0.1:1\napplications:\n  - file: gone.yaml\n",
            &[],
        )
        .unwrap_err();
        assert!(matches!(error, ConfigError::ReadApplication { .. }));
        assert_eq!(
            error.to_string(),
            "cannot read application file /etc/foulwaf/gone.yaml: no such file"
        );
    }

    #[test]
    fn an_application_file_that_is_not_a_regular_file_is_refused() {
        let text = "bind: 127.0.0.1:1\napplications:\n  - file: /dev/null\n";
        let error = Config::from_yaml(text, Path::new("/etc/foulwaf/foulwaf.yaml")).unwrap_err();
        assert!(
            matches!(error, ConfigError::ReadApplication { .. }),
            "{error}"
        );
        assert!(error.to_string().contains("not a regular file"), "{error}");
    }

    #[test]
    fn a_bad_application_file_is_named_with_its_line() {
        let text = "bind: 127.0.0.1:1\napplications:\n  - file: bad.yaml\n";
        let broken = message_with(
            text,
            &[("/etc/foulwaf/bad.yaml", "name: a\ndirectives: [\n")],
        );
        assert!(broken.contains("/etc/foulwaf/bad.yaml"), "{broken}");
        assert!(!broken.contains("foulwaf.yaml"), "{broken}");
        assert!(broken.contains("line 2 column 13"), "{broken}");
        let unknown = message_with(text, &[("/etc/foulwaf/bad.yaml", "name: a\nbogus: 1\n")]);
        assert!(unknown.contains("/etc/foulwaf/bad.yaml"), "{unknown}");
        assert!(unknown.contains("bogus"), "{unknown}");
        assert!(unknown.contains("line 2"), "{unknown}");
        let wrong_type = message_with(text, &[("/etc/foulwaf/bad.yaml", "- name: a\n")]);
        assert!(wrong_type.contains("/etc/foulwaf/bad.yaml"), "{wrong_type}");
    }

    #[test]
    fn an_application_file_holds_one_named_application() {
        let text = "bind: 127.0.0.1:1\napplications:\n  - file: a.yaml\n";
        let at = |content| message_with(text, &[("/etc/foulwaf/a.yaml", content)]);
        let missing = at("directives: x\n");
        assert!(missing.contains("missing field `name`"), "{missing}");
        assert!(missing.contains("line 1"), "{missing}");
        let empty = at("directives: x\nname: ''\n");
        assert!(empty.contains("empty `name`"), "{empty}");
        assert!(empty.contains("line 2"), "{empty}");
        let nested = at("name: a\nfile: b.yaml\n");
        assert!(nested.contains("unknown field `file`"), "{nested}");
        assert!(nested.contains("line 2"), "{nested}");
        assert!(at("name: a\n---\nname: b\n").contains("a.yaml"));
    }

    #[test]
    fn an_application_entry_without_a_name_is_reported_at_its_line() {
        let error = message("bind: 127.0.0.1:1\napplications:\n  - name: a\n  - directives: x\n");
        assert!(error.contains("no `name`"), "{error}");
        assert!(error.contains("line 4"), "{error}");
    }

    #[test]
    fn a_file_with_no_path_is_refused() {
        for value in ["~", "''", "null", "\"\""] {
            let text = format!("bind: 127.0.0.1:1\napplications:\n  - file: {value}\n");
            let error = message_with(&text, &[]);
            assert!(
                error.contains("`file` is an empty path"),
                "{value}: {error}"
            );
            assert!(error.contains("line 3"), "{value}: {error}");
        }
    }

    #[test]
    fn an_entry_with_a_file_holds_nothing_else() {
        for (key, value) in [
            ("name", "a"),
            ("directives", "x"),
            ("evaluation_timeout", "1s"),
            ("on_timeout", "pass"),
            ("response_check", "true"),
            ("transaction_ttl_ms", "1"),
            ("log_level", "info"),
            ("log_file", "/dev/null"),
            ("log_format", "json"),
        ] {
            let text =
                format!("bind: 127.0.0.1:1\napplications:\n  - file: a.yaml\n    {key}: {value}\n");
            let error = message_with(&text, &[("/etc/foulwaf/a.yaml", "name: a\n")]);
            assert!(
                error.contains(&format!("sets `{key}` too")),
                "{key}: {error}"
            );
            assert!(error.contains("foulwaf.yaml"), "{key}: {error}");
            assert!(error.contains("line 3"), "{key}: {error}");
        }
    }

    #[test]
    fn the_same_name_twice_is_refused_across_files_and_names_both() {
        let files = [
            ("/etc/foulwaf/a.yaml", "name: x\n"),
            ("/etc/foulwaf/b.yaml", "name: x\n"),
        ];
        let two_files = message_with(
            "bind: 127.0.0.1:1\napplications:\n  - file: a.yaml\n  - file: b.yaml\n",
            &files,
        );
        assert!(
            two_files.contains("invalid config /etc/foulwaf/b.yaml"),
            "{two_files}"
        );
        assert!(two_files.contains("\"x\" is defined twice"), "{two_files}");
        assert!(
            two_files.contains("first in /etc/foulwaf/a.yaml"),
            "{two_files}"
        );
        let inline_first = message_with(
            "bind: 127.0.0.1:1\napplications:\n  - name: x\n  - file: a.yaml\n",
            &files,
        );
        assert!(
            inline_first.contains("invalid config /etc/foulwaf/a.yaml"),
            "{inline_first}"
        );
        assert!(
            inline_first.contains("first in /etc/foulwaf/foulwaf.yaml"),
            "{inline_first}"
        );
        let file_first = message_with(
            "bind: 127.0.0.1:1\napplications:\n  - file: a.yaml\n  - name: x\n",
            &files,
        );
        assert!(
            file_first.contains("invalid config /etc/foulwaf/foulwaf.yaml"),
            "{file_first}"
        );
        assert!(
            file_first.contains("first in /etc/foulwaf/a.yaml"),
            "{file_first}"
        );
    }

    #[test]
    fn the_default_application_may_be_in_a_file() {
        let config = parse_with(
            "bind: 127.0.0.1:1\ndefault_application: api\napplications:\n  - file: api.yaml\n",
            &[("/etc/foulwaf/api.yaml", APPLICATION_FILE)],
        )
        .unwrap();
        assert!(config.applications.iter().any(|app| app.name == "api"));
    }

    #[test]
    fn intervals_have_units() {
        assert_eq!(parse_interval("250ms"), Ok(Duration::from_millis(250)));
        assert_eq!(parse_interval("2s"), Ok(Duration::from_secs(2)));
        assert_eq!(parse_interval("5m"), Ok(Duration::from_secs(300)));
        assert_eq!(parse_interval("1h"), Ok(Duration::from_secs(3600)));
        assert!(parse_interval("ms").is_err());
        assert!(parse_interval("1.5s").is_err());
    }
}

/// Properties over any config (D73): a typed config written as YAML parses back to itself.
#[cfg(test)]
mod properties {
    use std::fmt::Write as _;
    use std::net::IpAddr;

    use proptest::prelude::*;

    use super::*;

    /// `text` as a YAML double-quoted scalar: every byte outside printable ASCII escaped, so that no character of
    /// any string is read as YAML.
    fn quoted(text: &str) -> String {
        let mut out = String::from("\"");
        for c in text.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                ' '..='~' => out.push(c),
                c => {
                    let _ = write!(out, "\\U{:08X}", u32::from(c));
                }
            }
        }
        out.push('"');
        out
    }

    const UNITS: [(&str, u64); 4] = [("ms", 0), ("s", 1), ("m", 60), ("h", 3600)];

    /// A duration as `Interval` writes it, and its value.
    fn interval() -> impl Strategy<Value = (String, Duration)> {
        (1..100_000_u64, prop::sample::select(&UNITS[..])).prop_map(|(count, (unit, seconds))| {
            let duration = if seconds == 0 {
                Duration::from_millis(count)
            } else {
                Duration::from_secs(count * seconds)
            };
            (format!("{count}{unit}"), duration)
        })
    }

    /// A `log_filter` directive of a small alphabet, so that some of them select the same thing: a target, a span, a
    /// field and a value of each kind `tracing-subscriber` tells apart, and a level.
    fn log_filter_directive() -> impl Strategy<Value = String> {
        (
            prop::sample::select(&["", "a", "ab"][..]),
            prop::sample::select(&["", "s", "t"][..]),
            prop::sample::select(
                &[
                    "", "id", "id=a", "id=b", "k=a", "id=a b", "id=a-0", "id=true", "id=1",
                    "id=+1", "id=-1", "id=1.0", "id=0.0", "id=-0.0", "id=nan", "id=NaN",
                ][..],
            ),
            prop::sample::select(&["", "trace", "debug", "off", "error"][..]),
        )
            .prop_map(|(target, span, field, level)| {
                let selector = match (span, field) {
                    ("", "") => target.to_owned(),
                    (span, "") => format!("{target}[{span}]"),
                    (span, field) => format!("{target}[{span}{{{field}}}]"),
                };
                match (selector.as_str(), level) {
                    ("", "") => "warn".to_owned(),
                    ("", level) => level.to_owned(),
                    (_, "") => selector,
                    (_, level) => format!("{selector}={level}"),
                }
            })
    }

    fn handshake_timeout() -> impl Strategy<Value = (String, Duration)> {
        (100..=60_000_u64).prop_map(|ms| (format!("{ms}ms"), Duration::from_millis(ms)))
    }

    fn idle_timeout() -> impl Strategy<Value = (String, Duration)> {
        (1..=86_400_u64).prop_map(|s| (format!("{s}s"), Duration::from_secs(s)))
    }

    fn address() -> impl Strategy<Value = SocketAddr> {
        (any::<IpAddr>(), any::<u16>()).prop_map(SocketAddr::from)
    }

    fn bind() -> impl Strategy<Value = (String, Bind)> {
        prop_oneof![
            (address(), any::<bool>()).prop_map(|(address, scheme)| {
                let text = if scheme {
                    format!("tcp://{address}")
                } else {
                    address.to_string()
                };
                (text, Bind::Tcp(address))
            }),
            "(/[^/\0]{1,12}){1,4}"
                .prop_map(|path| (format!("unix://{path}"), Bind::Unix(path.into()))),
        ]
    }

    /// The coraza-spoa keys of an application that mean nothing here (D30).
    const IGNORED: [&str; 5] = [
        "response_check",
        "transaction_ttl_ms",
        "log_level",
        "log_file",
        "log_format",
    ];

    fn on_timeout() -> impl Strategy<Value = Option<(&'static str, OnTimeout)>> {
        prop::option::of(prop::sample::select(
            &[
                ("error", OnTimeout::Error),
                ("pass", OnTimeout::Pass),
                ("deny", OnTimeout::Deny),
            ][..],
        ))
    }

    /// An application as written: its name, its directives, the ignored keys it sets, and its own
    /// `evaluation_timeout` and `on_timeout` if any.
    #[derive(Clone, Debug)]
    struct Written {
        name: String,
        directives: String,
        ignored: Vec<&'static str>,
        evaluation_timeout: Option<(String, Duration)>,
        on_timeout: Option<(&'static str, OnTimeout)>,
        /// Written in a file of its own, and not inline.
        in_file: bool,
    }

    impl Written {
        /// The keys of the application, one per line.
        fn keys(&self) -> Vec<String> {
            let mut keys = vec![
                format!("name: {}", quoted(&self.name)),
                format!("directives: {}", quoted(&self.directives)),
            ];
            keys.extend(self.ignored.iter().map(|key| format!("{key}: 1")));
            if let Some((interval, _)) = &self.evaluation_timeout {
                keys.push(format!("evaluation_timeout: {interval}"));
            }
            if let Some((answer, _)) = self.on_timeout {
                keys.push(format!("on_timeout: {answer}"));
            }
            keys
        }
    }

    fn applications() -> impl Strategy<Value = Vec<Written>> {
        prop::collection::btree_map(
            ".{1,12}",
            (
                ".{0,40}",
                prop::sample::subsequence(&IGNORED[..], 0..=IGNORED.len()),
                prop::option::of(interval()),
                on_timeout(),
                any::<bool>(),
            ),
            0..4,
        )
        .prop_map(|applications| {
            applications
                .into_iter()
                .map(
                    |(name, (directives, ignored, evaluation_timeout, on_timeout, in_file))| {
                        Written {
                            name,
                            directives,
                            ignored,
                            evaluation_timeout,
                            on_timeout,
                            in_file,
                        }
                    },
                )
                .collect()
        })
    }

    prop_compose! {
        fn config()(
            bind in bind(),
            log_level in prop::sample::select(&[("trace", LogLevel::Trace), ("warning", LogLevel::Warn), ("panic", LogLevel::Error)][..]),
            log_filter in prop::option::of(prop::sample::select(&["debug", "warn,foulwaf_runtime[evaluate{id=x}]=trace"][..])),
            log_format in prop::sample::select(&[("console", LogFormat::Console), ("json", LogFormat::Json)][..]),
            log_file in any::<bool>(),
            applications in applications(),
            default in any::<prop::sample::Index>(),
            has_default in any::<bool>(),
            workers in 1..512_usize,
            queue_size in 1..=MAX_IN_FLIGHT_LIMIT,
            max_in_flight in 1..65_536_usize,
            max_connections in 1..=MAX_CONNECTIONS_LIMIT,
            handshake_timeout in handshake_timeout(),
            idle_timeout in idle_timeout(),
            queue_timeout in interval(),
            evaluation_timeout in prop::option::of(interval()),
            on_timeout in on_timeout(),
            audit_log in prop::option::of(prop_oneof![
                Just("/dev/stdout".to_owned()),
                Just("/dev/stderr".to_owned()),
                "[^\0]{1,24}",
            ]),
            metrics_bind in prop::option::of(address()),
            endpoint in any::<bool>(),
            prometheus in any::<bool>(),
            reload in prop::option::of(interval()),
            tracing in prop::option::of((
                prop::sample::select(&[("http://alloy:4318", "http://alloy:4318/v1/traces"), ("http://[::1]:4318/otlp", "http://[::1]:4318/otlp")][..]),
                prop::option::of(0.0..=1.0_f64),
                prop::option::of(interval()),
            )),
        ) -> (String, Vec<(PathBuf, Vec<u8>)>, Config) {
            let mut text = String::new();
            let mut files = Vec::new();
            let mut line = |line: String| {
                text.push_str(&line);
                text.push('\n');
            };
            line(format!("bind: {}", quoted(&bind.0)));
            line(format!("log_level: {}", log_level.0));
            if let Some(filter) = log_filter {
                line(format!("log_filter: {}", quoted(filter)));
            }
            line(format!("log_format: {}", log_format.0));
            let mut ignored = Vec::new();
            if log_file {
                line("log_file: /dev/stdout".to_owned());
                ignored.push("log_file".to_owned());
            }
            let default_application = (has_default && !applications.is_empty())
                .then(|| applications[default.index(applications.len())].name.clone());
            if let Some(default) = &default_application {
                line(format!("default_application: {}", quoted(default)));
            }
            line(if applications.is_empty() { "applications: []" } else { "applications:" }.to_owned());
            let mut application_files = Vec::new();
            for (index, application) in applications.iter().enumerate() {
                if application.in_file {
                    let path = PathBuf::from(format!("/etc/foulwaf/application-{index}.yaml"));
                    let bytes = application.keys().join("\n").into_bytes();
                    files.push((path.clone(), bytes.clone()));
                    line(format!("  - file: application-{index}.yaml"));
                    for key in &application.ignored {
                        ignored.push(format!("applications.{}.{key} in {}", application.name, path.display()));
                    }
                    application_files.push(Some(ApplicationFile { path, bytes }));
                } else {
                    for (at, key) in application.keys().into_iter().enumerate() {
                        line(format!("{}{key}", if at == 0 { "  - " } else { "    " }));
                    }
                    for key in &application.ignored {
                        ignored.push(format!("applications.{}.{key}", application.name));
                    }
                    application_files.push(None);
                }
            }
            line(format!("workers: {workers}"));
            line(format!("queue_size: {queue_size}"));
            line(format!("max_in_flight: {max_in_flight}"));
            line(format!("max_connections: {max_connections}"));
            line(format!("handshake_timeout: {}", handshake_timeout.0));
            line(format!("idle_timeout: {}", idle_timeout.0));
            line(format!("queue_timeout: {}", queue_timeout.0));
            if let Some((interval, _)) = &evaluation_timeout {
                line(format!("evaluation_timeout: {interval}"));
            }
            if let Some((answer, _)) = on_timeout {
                line(format!("on_timeout: {answer}"));
            }
            if let Some(path) = &audit_log {
                line(format!("audit_log: {}", quoted(path)));
            }
            if let Some(address) = metrics_bind {
                line(format!("metrics:\n  bind: {}", quoted(&address.to_string())));
                line(format!("  rule_profile:\n    endpoint: {endpoint}\n    prometheus: {prometheus}"));
            }
            // `metrics.rule_profile` is only written, and only allowed, with `metrics.bind`.
            let rule_profiling = RuleProfiling {
                endpoint: endpoint && metrics_bind.is_some(),
                prometheus: prometheus && metrics_bind.is_some(),
            };
            if let Some((interval, _)) = &reload {
                line(format!("reload:\n  check_interval: {interval}"));
            }
            if let Some(((endpoint, _), ratio, slow)) = &tracing {
                line(format!("tracing:\n  otlp_endpoint: {endpoint}"));
                if let Some(ratio) = ratio {
                    line(format!("  sample_ratio: {ratio}"));
                }
                if let Some((interval, _)) = slow {
                    line(format!("  slow: {interval}"));
                }
            }
            let config = Config {
                bind: bind.1,
                log_level: log_level.1,
                log_filter: log_filter.map(|filter| LogFilter(filter.to_owned())),
                log_format: log_format.1,
                default_application,
                applications: applications
                    .into_iter()
                    .zip(application_files)
                    .map(|(written, file)| Application {
                        name: written.name,
                        directives: written.directives,
                        evaluation_timeout: written
                            .evaluation_timeout
                            .or_else(|| evaluation_timeout.clone())
                            .map_or(DEFAULT_EVALUATION_TIMEOUT, |(_, duration)| duration),
                        on_timeout: written.on_timeout.or(on_timeout).map_or(OnTimeout::Error, |(_, answer)| answer),
                        audit: None,
                        audit_slow_threshold: None,
                        access: Access::default(),
                        file,
                    })
                    .collect(),
                lists: Vec::new(),
                routes: Vec::new(),
                geo: Geo::default(),
                workers: NonZeroUsize::new(workers).expect("one or more"),
                queue_size: NonZeroUsize::new(queue_size).expect("one or more"),
                max_in_flight: NonZeroUsize::new(max_in_flight).expect("one or more"),
                max_connections: NonZeroUsize::new(max_connections).expect("one or more"),
                handshake_timeout: handshake_timeout.1,
                idle_timeout: idle_timeout.1,
                queue_timeout: queue_timeout.1,
                audit_log: audit_log.map(|path| match path.as_str() {
                    "/dev/stdout" => AuditTarget::Stdout,
                    "/dev/stderr" => AuditTarget::Stderr,
                    _ => AuditTarget::File(path.into()),
                }),
                metrics_bind,
                rule_profiling,
                reload_check_interval: reload.map(|(_, duration)| duration),
                audit_redact: DEFAULT_AUDIT_REDACT.map(str::to_owned).to_vec(),
                audit_redact_args: DEFAULT_AUDIT_REDACT_ARGS.map(str::to_owned).to_vec(),
                tracing: tracing.map(|((_, endpoint), ratio, slow)| Tracing {
                    otlp_endpoint: OtlpEndpoint(endpoint.to_owned()),
                    sample_ratio: ratio.map_or_else(SampleRatio::default, SampleRatio),
                    slow: slow.map_or(DEFAULT_SLOW, |(_, duration)| duration),
                }),
                ignored,
            };
            (text, files, config)
        }
    }

    proptest! {
        /// D220: whatever the directives, `env_filter()` does not panic, and reading the filter again gives it.
        /// `tracing-subscriber` 0.3.24 compares as equal two directives that select the same thing, and a build with
        /// debug assertions panics when their field values are not equal, which holds for any two it does not parse
        /// as a number or a boolean. Run in such a build.
        #[test]
        fn a_log_filter_never_panics_and_is_the_same_when_read_again(directives in prop::collection::vec(log_filter_directive(), 1..6)) {
            let filter = LogFilter::parse(&directives.join(",")).expect("every directive is valid");
            // Builds the filter: the panic of a pair of directives is here.
            let _ = filter.env_filter();
            prop_assert_eq!(LogFilter::parse(&filter.0).ok(), Some(filter));
        }

        /// Any config written as YAML parses back to itself, and warns of exactly the keys it ignores.
        #[test]
        fn a_written_config_parses_back(config in config()) {
            let (text, files, config) = config;
            let parsed = Config::from_yaml_with(&text, Path::new("/etc/foulwaf/test.yaml"), &|path| {
                files
                    .iter()
                    .find(|(known, _)| known == path)
                    .map(|(_, bytes)| bytes.clone())
                    .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such file"))
            });
            prop_assert_eq!(parsed.map_err(|error| error.to_string()), Ok(config), "{}", text);
        }

        /// An interval is its count of its unit, and is refused when that is zero or more than a `u64` of seconds.
        #[test]
        fn an_interval_is_its_count_of_its_unit(count in any::<u64>(), (unit, seconds) in prop::sample::select(&UNITS[..])) {
            let expected = match (seconds, count) {
                (_, 0) => None,
                (0, count) => Some(Duration::from_millis(count)),
                (seconds, count) => count.checked_mul(seconds).map(Duration::from_secs),
            };
            prop_assert_eq!(parse_interval(&format!("{count}{unit}")).ok(), expected);
        }
    }
}
