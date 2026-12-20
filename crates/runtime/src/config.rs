//! The YAML config (D30): a typed superset of coraza-spoa's, parsed at the boundary.
//!
//! The keys and their meaning follow `coraza-spoa v0.9.1+15:config.go:54-65`. `RawConfig` is the serde shape, with
//! `deny_unknown_fields`; [`Config`] is the checked value built from it. The runtime reads no environment variable and
//! no command-line flag: an app builds the path and the process around it (D29).

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde::de::{self, IgnoredAny};

/// The default `queue_timeout`; with `DEFAULT_EVALUATION_TIMEOUT` it fits D37's `timeout processing` (D85).
const DEFAULT_QUEUE_TIMEOUT: Duration = Duration::from_millis(50);

/// The default `evaluation_timeout` (D85).
const DEFAULT_EVALUATION_TIMEOUT: Duration = Duration::from_millis(50);

/// The default `queue_size`.
const DEFAULT_QUEUE_SIZE: NonZeroUsize = NonZeroUsize::MIN.saturating_add(1023);

/// The default `max_in_flight` (D103).
const DEFAULT_MAX_IN_FLIGHT: NonZeroUsize = NonZeroUsize::MIN.saturating_add(19);

/// The largest `max_in_flight` a file may set (D103): far over what HAProxy keeps in flight, and small enough that a
/// typo cannot turn a connection into an unbounded queue.
const MAX_IN_FLIGHT_LIMIT: usize = 65_535;

/// Why a config file could not be turned into a [`Config`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read config {}", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: io::Error,
    },
    /// The file is not valid YAML, holds an unknown key or a value of the wrong type, or breaks a rule between keys.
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

/// One application: a name the integration selects, its SecLang, and its evaluation budget.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Application {
    /// `name`: unique and not empty.
    pub name: String,
    /// `directives`: inline SecLang, which may `Include` embedded files (D30) or files on disk, relative to the
    /// config file.
    pub directives: String,
    /// `evaluation_timeout`, the application's or else the top-level one: how long an evaluation may run once a
    /// worker took it; default `DEFAULT_EVALUATION_TIMEOUT` (D85).
    pub evaluation_timeout: Duration,
    /// `on_timeout`, the application's or else the top-level one; default `error`.
    pub on_timeout: OnTimeout,
}

/// The checked config.
///
/// A key that is absent takes the default its field documents. Every field is public, so an app reads what it
/// needs; `#[non_exhaustive]` means a `Config` is only ever built by parsing (no struct literal outside the crate).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawConfig")]
#[non_exhaustive]
pub struct Config {
    /// `bind`. Required. The runtime does not listen: the app does.
    pub bind: Bind,
    /// `log_level`; default `info`.
    pub log_level: LogLevel,
    /// `log_format`; default `console`.
    pub log_format: LogFormat,
    /// `default_application`: the application a request that names no known one uses. It exists in `applications`.
    pub default_application: Option<String>,
    /// `applications`, in file order.
    pub applications: Vec<Application>,
    /// `workers`: the evaluation threads; default the available parallelism.
    pub workers: NonZeroUsize,
    /// `queue_size`: the slots of the evaluation queue and of the audit channel (D40); default 1024.
    pub queue_size: NonZeroUsize,
    /// `max_in_flight`: the requests an integration holds in flight on one connection (D103); default 20. The runtime
    /// does not read it: the app does, as `bind`.
    pub max_in_flight: NonZeroUsize,
    /// `queue_timeout`: how long a job may wait in the queue (D40); default `DEFAULT_QUEUE_TIMEOUT` (D85).
    pub queue_timeout: Duration,
    /// `audit_log`: where the audit lines go (D13); unset, there is no audit log.
    pub audit_log: Option<AuditTarget>,
    /// `metrics.bind`: the Prometheus exporter's address (D32). The app serves it.
    pub metrics_bind: Option<SocketAddr>,
    /// `reload.check_interval`: how often the runtime recomputes the content hash (D31); unset, it never does.
    pub reload_check_interval: Option<Duration>,
    ignored: Vec<String>,
}

impl Config {
    /// Parses `text`, the content of the file `path` (which the errors name).
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Parse`] for invalid YAML, an unknown key, a value of the wrong type or kind, a
    /// missing `bind`, a duplicate or empty application name, or a `default_application` that is not defined.
    pub fn from_yaml(text: &str, path: &Path) -> Result<Self, ConfigError> {
        serde_saphyr::from_str(text).map_err(|source| ConfigError::Parse {
            path: path.to_owned(),
            source: Box::new(source),
        })
    }

    /// The coraza-spoa keys the file sets that mean nothing here (D30), as `log_file` or
    /// `applications.<name>.response_check`. The runtime warns of each at load.
    #[must_use]
    pub fn ignored_keys(&self) -> &[String] {
        &self.ignored
    }

    /// The application named `name`, else the default one, else none.
    #[must_use]
    pub fn select(&self, name: Option<&str>) -> Option<&Application> {
        let find = |wanted: &str| self.applications.iter().find(|app| app.name == wanted);
        name.and_then(find)
            .or_else(|| self.default_application.as_deref().and_then(find))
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
    /// Reads and parses the file at `path`. The path is made absolute, so that a relative `Include` keeps its
    /// meaning if the process changes directory.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Read`] if the file cannot be read, [`ConfigError::Parse`] if it is not a valid
    /// config.
    pub fn read(path: &Path) -> Result<Self, ConfigError> {
        let read_error = |source| ConfigError::Read {
            path: path.to_owned(),
            source,
        };
        let path = std::path::absolute(path).map_err(read_error)?;
        let bytes = std::fs::read(&path).map_err(|source| ConfigError::Read {
            path: path.clone(),
            source,
        })?;
        Self::from_bytes(path, bytes)
    }

    /// Parses `bytes` as the content of the file at the absolute `path`.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Parse`] if the content is not a valid config.
    pub fn from_bytes(path: PathBuf, bytes: Vec<u8>) -> Result<Self, ConfigError> {
        let text = std::str::from_utf8(&bytes)
            .map_err(|error| ConfigError::Parse {
                path: path.clone(),
                source: Box::new(<serde_saphyr::Error as de::Error>::custom(error)),
            })?
            .to_owned();
        let config = Config::from_yaml(&text, &path)?;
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
        self.path.parent().unwrap_or_else(|| Path::new("/"))
    }
}

/// The serde shape of the file. Every coraza-spoa key that means nothing here is an `Option<IgnoredAny>`: present
/// means warn (D30).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    bind: String,
    #[serde(default)]
    log_level: LogLevel,
    #[serde(default)]
    log_format: LogFormat,
    log_file: Option<IgnoredAny>,
    default_application: Option<String>,
    #[serde(default)]
    applications: Vec<RawApplication>,
    workers: Option<NonZeroUsize>,
    queue_size: Option<NonZeroUsize>,
    max_in_flight: Option<NonZeroUsize>,
    queue_timeout: Option<Interval>,
    evaluation_timeout: Option<Interval>,
    on_timeout: Option<OnTimeout>,
    audit_log: Option<PathBuf>,
    metrics: Option<RawMetrics>,
    reload: Option<RawReload>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApplication {
    name: String,
    #[serde(default)]
    directives: String,
    evaluation_timeout: Option<Interval>,
    on_timeout: Option<OnTimeout>,
    response_check: Option<IgnoredAny>,
    transaction_ttl_ms: Option<IgnoredAny>,
    log_level: Option<IgnoredAny>,
    log_file: Option<IgnoredAny>,
    log_format: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMetrics {
    bind: Option<SocketAddr>,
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
    #[error("an application has an empty `name`")]
    EmptyApplicationName,
    #[error("application {0:?} is defined twice")]
    DuplicateApplication(String),
    #[error("`default_application` {0:?} is not among `applications`")]
    UnknownDefault(String),
    #[error("`audit_log` is an empty path")]
    EmptyAuditLog,
    #[error("`max_in_flight` {0} is over {MAX_IN_FLIGHT_LIMIT}")]
    MaxInFlight(usize),
}

impl TryFrom<RawConfig> for Config {
    type Error = Invalid;

    fn try_from(raw: RawConfig) -> Result<Self, Invalid> {
        let mut ignored = Vec::new();
        if raw.log_file.is_some() {
            ignored.push("log_file".to_owned());
        }
        let mut applications: Vec<Application> = Vec::with_capacity(raw.applications.len());
        for app in raw.applications {
            if app.name.is_empty() {
                return Err(Invalid::EmptyApplicationName);
            }
            if applications.iter().any(|known| known.name == app.name) {
                return Err(Invalid::DuplicateApplication(app.name));
            }
            let keys = [
                ("response_check", app.response_check.is_some()),
                ("transaction_ttl_ms", app.transaction_ttl_ms.is_some()),
                ("log_level", app.log_level.is_some()),
                ("log_file", app.log_file.is_some()),
                ("log_format", app.log_format.is_some()),
            ];
            ignored.extend(
                keys.into_iter()
                    .filter(|(_, set)| *set)
                    .map(|(key, _)| format!("applications.{}.{key}", app.name)),
            );
            applications.push(Application {
                name: app.name,
                directives: app.directives,
                evaluation_timeout: app
                    .evaluation_timeout
                    .or(raw.evaluation_timeout)
                    .map_or(DEFAULT_EVALUATION_TIMEOUT, |interval| interval.0),
                on_timeout: app.on_timeout.or(raw.on_timeout).unwrap_or_default(),
            });
        }
        if let Some(default) = &raw.default_application
            && !applications.iter().any(|app| &app.name == default)
        {
            return Err(Invalid::UnknownDefault(default.clone()));
        }
        let audit_log = raw.audit_log.map(audit_target).transpose()?;
        let max_in_flight = raw.max_in_flight.unwrap_or(DEFAULT_MAX_IN_FLIGHT);
        if max_in_flight.get() > MAX_IN_FLIGHT_LIMIT {
            return Err(Invalid::MaxInFlight(max_in_flight.get()));
        }
        Ok(Self {
            bind: parse_bind(&raw.bind)?,
            log_level: raw.log_level,
            log_format: raw.log_format,
            default_application: raw.default_application,
            applications,
            workers: raw.workers.unwrap_or_else(default_workers),
            queue_size: raw.queue_size.unwrap_or(DEFAULT_QUEUE_SIZE),
            max_in_flight,
            queue_timeout: raw
                .queue_timeout
                .map_or(DEFAULT_QUEUE_TIMEOUT, |interval| interval.0),
            audit_log,
            metrics_bind: raw.metrics.and_then(|metrics| metrics.bind),
            reload_check_interval: raw
                .reload
                .and_then(|reload| reload.check_interval)
                .map(|interval| interval.0),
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

/// A positive duration written as an integer and a unit: `250ms`, `2s`, `5m`, `1h`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Interval(Duration);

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
        assert_eq!(config.log_format, LogFormat::Console);
        assert_eq!(config.queue_size.get(), 1024);
        assert_eq!(config.max_in_flight.get(), 20);
        assert_eq!(config.queue_timeout, DEFAULT_QUEUE_TIMEOUT);
        assert!(config.workers.get() >= 1);
        assert_eq!(config.applications, Vec::new());
        assert_eq!(config.audit_log, None);
        assert_eq!(config.metrics_bind, None);
        assert_eq!(config.reload_check_interval, None);
        assert_eq!(config.ignored_keys(), Vec::<String>::new());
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
             queue_timeout: 1s\n\
             audit_log: /var/log/foulwaf/audit.jsonl\n\
             metrics:\n\x20 bind: 127.0.0.1:9100\n\
             reload:\n\x20 check_interval: 30s\n",
        )
        .unwrap();
        assert_eq!(config.workers.get(), 3);
        assert_eq!(config.queue_size.get(), 8);
        assert_eq!(config.max_in_flight.get(), 5);
        assert_eq!(config.queue_timeout, Duration::from_secs(1));
        assert_eq!(
            config.audit_log,
            Some(AuditTarget::File("/var/log/foulwaf/audit.jsonl".into()))
        );
        assert_eq!(config.metrics_bind, Some("127.0.0.1:9100".parse().unwrap()));
        assert_eq!(config.reload_check_interval, Some(Duration::from_secs(30)));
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

    #[test]
    fn select_falls_back_to_the_default() {
        let config = parse(
            "bind: 127.0.0.1:1\ndefault_application: b\napplications:\n  - name: a\n  - name: b\n",
        )
        .unwrap();
        let name = |wanted| config.select(wanted).map(|app| app.name.as_str());
        assert_eq!(name(Some("a")), Some("a"));
        assert_eq!(name(Some("zzz")), Some("b"));
        assert_eq!(name(None), Some("b"));
        let no_default = parse("bind: 127.0.0.1:1\napplications:\n  - name: a\n").unwrap();
        assert_eq!(no_default.select(Some("zzz")), None);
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
    }

    fn applications() -> impl Strategy<Value = Vec<Written>> {
        prop::collection::btree_map(
            ".{1,12}",
            (
                ".{0,40}",
                prop::sample::subsequence(&IGNORED[..], 0..=IGNORED.len()),
                prop::option::of(interval()),
                on_timeout(),
            ),
            0..4,
        )
        .prop_map(|applications| {
            applications
                .into_iter()
                .map(
                    |(name, (directives, ignored, evaluation_timeout, on_timeout))| Written {
                        name,
                        directives,
                        ignored,
                        evaluation_timeout,
                        on_timeout,
                    },
                )
                .collect()
        })
    }

    prop_compose! {
        fn config()(
            bind in bind(),
            log_level in prop::sample::select(&[("trace", LogLevel::Trace), ("warning", LogLevel::Warn), ("panic", LogLevel::Error)][..]),
            log_format in prop::sample::select(&[("console", LogFormat::Console), ("json", LogFormat::Json)][..]),
            log_file in any::<bool>(),
            applications in applications(),
            default in any::<prop::sample::Index>(),
            has_default in any::<bool>(),
            workers in 1..512_usize,
            queue_size in 1..=MAX_IN_FLIGHT_LIMIT,
            max_in_flight in 1..65_536_usize,
            queue_timeout in interval(),
            evaluation_timeout in prop::option::of(interval()),
            on_timeout in on_timeout(),
            audit_log in prop::option::of(prop_oneof![
                Just("/dev/stdout".to_owned()),
                Just("/dev/stderr".to_owned()),
                "[^\0]{1,24}",
            ]),
            metrics_bind in prop::option::of(address()),
            reload in prop::option::of(interval()),
        ) -> (String, Config) {
            let mut text = String::new();
            let mut line = |line: String| {
                text.push_str(&line);
                text.push('\n');
            };
            line(format!("bind: {}", quoted(&bind.0)));
            line(format!("log_level: {}", log_level.0));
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
            for application in &applications {
                line(format!("  - name: {}", quoted(&application.name)));
                line(format!("    directives: {}", quoted(&application.directives)));
                for key in &application.ignored {
                    line(format!("    {key}: 1"));
                    ignored.push(format!("applications.{}.{key}", application.name));
                }
                if let Some((interval, _)) = &application.evaluation_timeout {
                    line(format!("    evaluation_timeout: {interval}"));
                }
                if let Some((answer, _)) = application.on_timeout {
                    line(format!("    on_timeout: {answer}"));
                }
            }
            line(format!("workers: {workers}"));
            line(format!("queue_size: {queue_size}"));
            line(format!("max_in_flight: {max_in_flight}"));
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
            }
            if let Some((interval, _)) = &reload {
                line(format!("reload:\n  check_interval: {interval}"));
            }
            let config = Config {
                bind: bind.1,
                log_level: log_level.1,
                log_format: log_format.1,
                default_application,
                applications: applications
                    .into_iter()
                    .map(|written| Application {
                        name: written.name,
                        directives: written.directives,
                        evaluation_timeout: written
                            .evaluation_timeout
                            .or_else(|| evaluation_timeout.clone())
                            .map_or(DEFAULT_EVALUATION_TIMEOUT, |(_, duration)| duration),
                        on_timeout: written.on_timeout.or(on_timeout).map_or(OnTimeout::Error, |(_, answer)| answer),
                    })
                    .collect(),
                workers: NonZeroUsize::new(workers).expect("one or more"),
                queue_size: NonZeroUsize::new(queue_size).expect("one or more"),
                max_in_flight: NonZeroUsize::new(max_in_flight).expect("one or more"),
                queue_timeout: queue_timeout.1,
                audit_log: audit_log.map(|path| match path.as_str() {
                    "/dev/stdout" => AuditTarget::Stdout,
                    "/dev/stderr" => AuditTarget::Stderr,
                    _ => AuditTarget::File(path.into()),
                }),
                metrics_bind,
                reload_check_interval: reload.map(|(_, duration)| duration),
                ignored,
            };
            (text, config)
        }
    }

    proptest! {
        /// Any config written as YAML parses back to itself, and warns of exactly the keys it ignores.
        #[test]
        fn a_written_config_parses_back(config in config()) {
            let (text, config) = config;
            let parsed = Config::from_yaml(&text, Path::new("test.yaml"));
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
