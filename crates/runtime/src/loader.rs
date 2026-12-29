// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Compiles every application of a config into a [`Program`] and hashes what the compile read (D30, D31).

use std::cell::RefCell;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use foulwaf_engine::{CompileError, Program, Resolver, Source};
use sha2::{Digest, Sha256};

use crate::access::Access;
use crate::audit::Redaction;
use crate::config::{AuditLevel, ConfigError, ConfigFile, OnTimeout};
use crate::disk::read_regular;
use crate::embedded;
use crate::geo::GeoFault;
use crate::list::AddressSet;
use crate::route::Route;
use crate::telemetry::Meters;

/// The prefix of the source name of an application's inline directives: `config:<application>`. A relative
/// `Include` in them is read from the config file's directory.
const INLINE_PREFIX: &str = "config:";

/// The prefix of the source name of the directives of an application file: `file:<path>` and `DIRECTIVES_SUFFIX`. A
/// relative `Include` in them is read from that file's directory (D107).
const FILE_PREFIX: &str = "file:";

/// The end of that source name. The engine reports `{name}:{line}` with a line of the `directives`, which is not a
/// line of the YAML file: the suffix keeps the name from reading as a position in it (D107).
const DIRECTIVES_SUFFIX: &str = "#directives";

/// A SHA-256: of the config file and of every file the load read (D31).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ContentHash([u8; 32]);

impl ContentHash {
    /// The 32 bytes of the digest.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for ContentHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ContentHash({self})")
    }
}

/// Why a config could not be loaded.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum LoadError {
    /// The config file, or an application file it names, could not be read or parsed.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// A file of a list could not be read (D242).
    #[error("list {list:?}: cannot read {}: {source}", path.display())]
    List {
        /// The list.
        list: String,
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// The `http` or `crowdsec` source of a list cannot be used as the config has it (D243, D256).
    #[error("list {list:?}: {label:?}: {reason}")]
    ListSource {
        /// The list.
        list: String,
        /// The URL, without its query string.
        label: String,
        /// Why.
        reason: String,
    },
    /// Two `crowdsec` sources have the same URL and the same API key (D256).
    #[error(
        "lists {:?} and {:?}: the same `crowdsec` URL and API key, with which the LAPI would give each change to one of them alone: make a key for each, with `cscli bouncers add`",
        lists[0], lists[1]
    )]
    SharedApiKey {
        /// The lists.
        lists: [String; 2],
    },
    /// A database of `geo` cannot be used (D248).
    #[error("`geo.{key}`: {}: {fault}", path.display())]
    Geo {
        /// Its key in `geo`.
        key: &'static str,
        /// The file.
        path: PathBuf,
        /// Why.
        fault: GeoFault,
    },
    /// An application's directives did not compile. The error names the file and line.
    #[error("application {application:?}: {source}")]
    Compile {
        /// The application.
        application: String,
        /// The engine's error.
        source: CompileError,
    },
    /// An `Include` written in an application's directives matched no file (D91).
    #[error("application {application:?}: Include {pattern:?} matches no file")]
    IncludeMatchesNothing {
        /// The application.
        application: String,
        /// The pattern, as written.
        pattern: String,
    },
    /// An application compiled to no rule of phase 1 or 2, so it would pass every request (D82).
    #[error("application {application:?} has no rule of phase 1 or 2 and would pass every request")]
    NoRequestRules {
        /// The application.
        application: String,
    },
    /// The OS refused the thread that compiles (D213), or one that pulls bans (D256). The message holds the OS error and
    /// the variant has no source: a chain printed with `{:#}` would show it twice.
    #[error("cannot start a thread: {0}")]
    Thread(std::io::Error),
    /// The integration refuses the config (`Runtime::require`): its process cannot run it.
    #[error(transparent)]
    Refused(Refusal),
}

/// Why an integration refuses a config (`Runtime::require`).
pub type Refusal = Box<dyn std::error::Error + Send + Sync>;

/// What a load accepts and the operator should read (D83): the config loads all the same.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Warning {
    /// A coraza-spoa key that means nothing here (D30), as `log_file`.
    IgnoredKey(String),
    /// The config defines no application.
    NoApplication,
    /// An `allow` whose `country` or `asn` is `not_in` a list that does not name `unknown` (D250).
    AllowsUnknown {
        /// The application, whether the block is its own or the default.
        application: String,
        /// `country` or `asn`.
        key: &'static str,
    },
    /// A list's file with entries that the list does not hold, or that gives it none (D81, D242).
    ListSource {
        /// The list.
        list: String,
        /// The file, as the config writes it.
        file: String,
        /// The entries the list took.
        entries: u32,
        /// The entries that are no address or range.
        invalid: u32,
        /// The entries broader than `min_prefix`.
        too_broad: u32,
    },
    /// Rules an application compiles and never runs: those of phases 3 and 4 (D4).
    PhasesNotEvaluated {
        /// The application.
        application: String,
        /// The rules, in source order.
        rules: Vec<foulwaf_engine::UnevaluatedRule>,
    },
    /// The body guard of an application cannot work (D224, D227).
    BodyGuard {
        /// The application.
        application: String,
        /// Why.
        fault: foulwaf_engine::BodyGuardFault,
    },
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IgnoredKey(key) => write!(
                f,
                "`{key}` is a coraza-spoa key that means nothing here: ignored"
            ),
            Self::NoApplication => {
                f.write_str("the config defines no application: every request fails")
            }
            Self::AllowsUnknown { application, key } => write!(
                f,
                "application {application:?}: `allow` with `{key}: {{not_in: ..}}` lets an address the database does not know, and any whose lookup fails, pass uninspected: add `unknown` to the list to inspect them"
            ),
            Self::ListSource {
                list,
                file,
                entries,
                invalid,
                too_broad,
            } => write!(
                f,
                "list {list:?}: took {entries} entries of {file:?}, and skipped {invalid} that are no address or range and {too_broad} broader than `min_prefix`"
            ),
            Self::PhasesNotEvaluated { application, rules } => match rules.len() {
                1 => write!(
                    f,
                    "application {application:?}: 1 rule of phase 3 or 4 never runs: the runtime inspects requests only"
                ),
                count => write!(
                    f,
                    "application {application:?}: {count} rules of phase 3 or 4 never run: the runtime inspects requests only"
                ),
            },
            Self::BodyGuard { application, fault } => {
                write!(f, "application {application:?}: {fault}")
            }
        }
    }
}

impl Warning {
    /// Logs the warning: a line, and for each rule of [`Self::PhasesNotEvaluated`] one at debug level.
    pub(crate) fn log(&self) {
        match self {
            Self::IgnoredKey(key) => tracing::warn!(key, "ignored coraza-spoa key"),
            Self::NoApplication
            | Self::AllowsUnknown { .. }
            | Self::ListSource { .. }
            | Self::PhasesNotEvaluated { .. }
            | Self::BodyGuard { .. } => {
                tracing::warn!("{self}");
            }
        }
        if let Self::PhasesNotEvaluated { application, rules } = self {
            for rule in rules {
                tracing::debug!(%application, %rule, "rule never runs");
            }
        }
    }
}

/// The name prefix of a glob input: `glob:<dir>/<pattern>`, whose digest covers the names the glob matched.
const GLOB_PREFIX: &str = "glob:";

/// An input the load depends on: a file it read (the SHA-256 of its contents), or a glob it expanded (the
/// SHA-256 of the matched names, so that a file appearing under an `Include *` moves the hash, D31).
#[derive(Clone, Debug)]
pub(crate) struct Input {
    name: String,
    digest: [u8; 32],
}

impl Input {
    /// Whether a poll can take the digest as it stands: the embedded table never changes under a running binary.
    fn is_embedded(&self) -> bool {
        self.glob_pattern().unwrap_or(&self.name).starts_with('@')
    }

    /// The `<dir>/<pattern>` of a glob input, or `None` for a file.
    fn glob_pattern(&self) -> Option<&str> {
        self.name.strip_prefix(GLOB_PREFIX)
    }
}

/// The digest of a glob's answer: every matched name, length-prefixed, in the order the glob gives.
fn listing_digest(names: &[String]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for name in names {
        hasher.update((name.len() as u64).to_le_bytes());
        hasher.update(name.as_bytes());
    }
    hasher.finalize().into()
}

/// One compiled application, with the evaluation budget of its config entry (D85).
#[derive(Debug)]
pub(crate) struct LoadedApplication {
    pub(crate) name: Arc<str>,
    /// The handles of its metrics (D205), new with each load.
    pub(crate) meters: Arc<Meters>,
    pub(crate) program: Arc<Program>,
    pub(crate) evaluation_timeout: Duration,
    pub(crate) on_timeout: OnTimeout,
    pub(crate) audit: Option<AuditLevel>,
    pub(crate) audit_slow_threshold: Option<Duration>,
    /// Its `allow` and `deny`, on the lists of the same `Loaded` (D240).
    pub(crate) access: Access,
}

/// A route of the config, with the handles of its metrics (D205, D239).
#[derive(Debug)]
pub(crate) struct LoadedRoute {
    pub(crate) route: Route,
    /// The one it chooses.
    pub(crate) application: Arc<LoadedApplication>,
    /// Those of the application, with the route's name as `route`; new with each load.
    pub(crate) meters: Arc<Meters>,
}

/// Every program of a config, and the hash that identifies them.
#[derive(Debug)]
pub(crate) struct Loaded {
    pub(crate) hash: ContentHash,
    pub(crate) hex: Arc<str>,
    pub(crate) applications: Vec<Arc<LoadedApplication>>,
    /// The lists of the config, in its order (D81, D242).
    pub(crate) lists: Vec<AddressSet>,
    /// The routes of the config, in its order (D77, D239).
    pub(crate) routes: Vec<LoadedRoute>,
    /// What the audit records hide, from `audit_redact` and `audit_redact_args` (D79, D151).
    pub(crate) redaction: Arc<Redaction>,
    pub(crate) inputs: Vec<Input>,
    pub(crate) warnings: Vec<Warning>,
}

/// The warnings the config alone gives.
fn config_warnings(file: &ConfigFile) -> impl Iterator<Item = Warning> {
    let config = file.config();
    config
        .ignored_keys()
        .iter()
        .cloned()
        .map(Warning::IgnoredKey)
        .chain(
            config
                .applications
                .is_empty()
                .then_some(Warning::NoApplication),
        )
        .chain(config.applications.iter().flat_map(|app| {
            app.access
                .exempt_unknown_unsaid()
                .map(|key| Warning::AllowsUnknown {
                    application: app.name.clone(),
                    key,
                })
        }))
}

/// Compiles the applications of `file`, on a thread that ends with the compile (D213).
///
/// # Errors
///
/// Returns the first application that does not compile, or [`LoadError::Thread`] when the OS refuses the thread.
pub(crate) fn load(file: &ConfigFile) -> Result<Loaded, LoadError> {
    thread::scope(|scope| {
        thread::Builder::new()
            .name("foulwaf-compile".to_owned())
            .spawn_scoped(scope, || compile(file))
            .map_err(LoadError::Thread)?
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

fn compile(file: &ConfigFile) -> Result<Loaded, LoadError> {
    let resolver = DiskAndEmbedded::new(file.dir());
    let mut applications = Vec::with_capacity(file.config().applications.len());
    let mut warnings: Vec<Warning> = config_warnings(file).collect();
    // Before the applications: a list that cannot be read costs no compile.
    let lists = build_lists(file, &resolver)?;
    warnings.extend(lists.iter().flat_map(AddressSet::warnings));
    for app in &file.config().applications {
        let name = match &app.file {
            Some(app_file) => {
                let path = app_file.path.to_string_lossy();
                resolver.record(&path, &app_file.bytes);
                format!("{FILE_PREFIX}{path}{DIRECTIVES_SUFFIX}")
            }
            None => format!("{INLINE_PREFIX}{}", app.name),
        };
        let source = Source {
            name: &name,
            text: app.directives.as_bytes(),
        };
        let program =
            Program::compile(&[source], &resolver).map_err(|source| LoadError::Compile {
                application: app.name.clone(),
                source,
            })?;
        if let Some(pattern) = resolver.unmatched.take() {
            return Err(LoadError::IncludeMatchesNothing {
                application: app.name.clone(),
                pattern,
            });
        }
        if program.request_ops() == 0 {
            return Err(LoadError::NoRequestRules {
                application: app.name.clone(),
            });
        }
        warnings.extend(program_warnings(&app.name, &program));
        let application: Arc<str> = Arc::from(app.name.as_str());
        applications.push(Arc::new(LoadedApplication {
            name: Arc::clone(&application),
            meters: Arc::new(Meters::new(application)),
            program: Arc::new(program),
            evaluation_timeout: app.evaluation_timeout,
            on_timeout: app.on_timeout,
            audit: app.audit,
            audit_slow_threshold: app.audit_slow_threshold,
            access: app.access.clone(),
        }));
    }
    let routes = file
        .config()
        .routes
        .iter()
        .map(|route| {
            // `route::resolve` found the index in the applications the loop above went through, in the same order.
            let application = Arc::clone(&applications[route.application]);
            LoadedRoute {
                route: route.clone(),
                meters: Arc::new(Meters::chosen_by(
                    Arc::clone(&application.name),
                    Some(Arc::from(route.name.as_str())),
                )),
                application,
            }
        })
        .collect();
    let inputs = resolver.into_inputs();
    let hash = content_hash(
        file.path(),
        file.bytes(),
        inputs
            .iter()
            .map(|input| (input.name.as_str(), input.digest)),
    );
    Ok(Loaded {
        hash,
        hex: Arc::from(hash.to_string()),
        applications,
        lists,
        routes,
        redaction: Arc::new(Redaction::new(
            &file.config().audit_redact,
            &file.config().audit_redact_args,
        )),
        inputs,
        warnings,
    })
}

/// What the program of `application` warns of: the rules that never run, then the body guard.
fn program_warnings(application: &str, program: &Program) -> Vec<Warning> {
    let mut rules = Vec::new();
    let mut faults = Vec::new();
    for warning in program.warnings() {
        match warning {
            foulwaf_engine::Warning::NotEvaluated(rule) => rules.push(rule),
            foulwaf_engine::Warning::BodyGuard(fault) => faults.push(Warning::BodyGuard {
                application: application.to_owned(),
                fault,
            }),
        }
    }
    let deferred = (!rules.is_empty()).then(|| Warning::PhasesNotEvaluated {
        application: application.to_owned(),
        rules,
    });
    deferred.into_iter().chain(faults).collect()
}

/// Builds the lists of `file`, whose files, `ca_file` and `api_key_file` included, are inputs of the load (D81, D243).
fn build_lists(
    file: &ConfigFile,
    resolver: &DiskAndEmbedded<'_>,
) -> Result<Vec<AddressSet>, LoadError> {
    let read = |path: &Path| {
        let bytes = read_regular(path)?;
        resolver.record(&path.to_string_lossy(), &bytes);
        Ok(bytes)
    };
    let lists: Vec<AddressSet> = file
        .config()
        .lists
        .iter()
        .map(|list| list.build(file.dir(), &read))
        .collect::<Result<_, _>>()?;
    #[cfg(feature = "lists-http")]
    for feed in lists.iter().flat_map(|list| &list.feeds) {
        let download = &feed.download;
        crate::fetch::check(download).map_err(|reason| LoadError::ListSource {
            list: download.list.to_string(),
            label: download.http.url.label.to_string(),
            reason: reason.to_owned(),
        })?;
    }
    #[cfg(feature = "crowdsec")]
    crate::bans::check(&lists)?;
    Ok(lists)
}

/// The hash a load of `config` with `inputs` would give now: the config file is read again and so is every file
/// from disk; an embedded file keeps the digest it had. `None` when a file cannot be read, or is not a regular
/// file, which a reload then reports with its real error.
pub(crate) fn current_hash(config_path: &Path, inputs: &[Input]) -> Option<ContentHash> {
    let config_bytes = read_regular(config_path).ok()?;
    let mut digests = Vec::with_capacity(inputs.len());
    for input in inputs {
        let digest = if input.is_embedded() {
            input.digest
        } else if let Some(pattern) = input.glob_pattern() {
            let (dir, wanted) = pattern.rsplit_once('/')?;
            listing_digest(&glob(dir, wanted))
        } else {
            Sha256::digest(read_regular(Path::new(&input.name)).ok()?).into()
        };
        digests.push((input.name.as_str(), digest));
    }
    Some(content_hash(
        config_path,
        &config_bytes,
        digests.into_iter(),
    ))
}

/// D31's hash: the config file, then every input in load order, each as its length-prefixed name and
/// length-prefixed contents (here the contents' own digest, so that a poll hashes an embedded file never).
fn content_hash<'name>(
    config_path: &Path,
    config_bytes: &[u8],
    inputs: impl Iterator<Item = (&'name str, [u8; 32])>,
) -> ContentHash {
    let mut hasher = Sha256::new();
    let mut field = |bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_le_bytes());
        hasher.update(bytes);
    };
    field(config_path.as_os_str().as_encoded_bytes());
    field(config_bytes);
    for (name, digest) in inputs {
        field(name.as_bytes());
        field(&digest);
    }
    ContentHash(hasher.finalize().into())
}

/// Resolves `@…` names from the embedded CRS (D30) and every other name from disk, and records each file it supplies.
struct DiskAndEmbedded<'config> {
    config_dir: &'config Path,
    inputs: RefCell<Vec<Input>>,
    /// The first pattern of an application's own directives that matched no file, which fails its load (D91).
    unmatched: RefCell<Option<String>>,
}

impl<'config> DiskAndEmbedded<'config> {
    fn new(config_dir: &'config Path) -> Self {
        Self {
            config_dir,
            inputs: RefCell::new(Vec::new()),
            unmatched: RefCell::new(None),
        }
    }

    fn into_inputs(self) -> Vec<Input> {
        self.inputs.into_inner()
    }

    /// The directory a relative name in the file `from` is relative to.
    fn base(&self, from: &str) -> String {
        let (from, in_file) = match from.strip_prefix(FILE_PREFIX) {
            Some(path) => (path, true),
            None => (from, false),
        };
        if (in_file || from.starts_with('@') || from.starts_with('/'))
            && let Some((dir, _)) = from.rsplit_once('/')
        {
            return dir.to_owned();
        }
        self.config_dir.to_string_lossy().into_owned()
    }

    fn record(&self, name: &str, bytes: &[u8]) {
        self.push(name.to_owned(), Sha256::digest(bytes).into());
    }

    fn record_glob(&self, pattern: &str, found: &[String]) {
        self.push(format!("{GLOB_PREFIX}{pattern}"), listing_digest(found));
    }

    fn push(&self, name: String, digest: [u8; 32]) {
        let mut inputs = self.inputs.borrow_mut();
        if inputs.iter().all(|input| input.name != name) {
            inputs.push(Input { name, digest });
        }
    }
}

impl Resolver for DiskAndEmbedded<'_> {
    /// Joins a relative `pattern` to the directory of `from`, then expands a `*` in its last component in lexical
    /// order (the order of Go's `fs.Glob`, which Coraza uses). Only `*` is a wildcard, and only in the last
    /// component: it is all CRS and its exclusion mechanisms write.
    fn expand(&self, from: &str, pattern: &str) -> Vec<String> {
        let full = if pattern.starts_with('@') || pattern.starts_with('/') {
            pattern.to_owned()
        } else {
            format!("{}/{pattern}", self.base(from))
        };
        if !full.contains('*') {
            return vec![full];
        }
        let found = match full.rsplit_once('/') {
            Some((dir, wanted)) if !dir.contains('*') => {
                let found = glob(dir, wanted);
                self.record_glob(&full, &found);
                found
            }
            _ => Vec::new(),
        };
        if found.is_empty() {
            if from.starts_with(INLINE_PREFIX) || from.starts_with(FILE_PREFIX) {
                self.unmatched
                    .borrow_mut()
                    .get_or_insert_with(|| pattern.to_owned());
            } else {
                tracing::warn!(%pattern, %from, "an Include pattern matches no file: nothing is loaded for it");
            }
        }
        found
    }

    fn resolve(&self, name: &str) -> Option<Vec<u8>> {
        let bytes = if name.starts_with('@') {
            embedded::get(name)?.to_vec()
        } else {
            match read_regular(Path::new(name)) {
                Ok(bytes) => bytes,
                Err(error) => {
                    tracing::warn!(path = %name, %error, "cannot read an included file");
                    return None;
                }
            }
        };
        self.record(name, &bytes);
        Some(bytes)
    }
}

/// The files of `dir` whose name matches `wanted`, as `dir/name`, in byte order of the name.
fn glob(dir: &str, wanted: &str) -> Vec<String> {
    let mut names: Vec<String> = if dir.starts_with('@') {
        let prefix = format!("{dir}/");
        embedded::names_with_prefix(&prefix)
            .filter_map(|name| name.strip_prefix(&prefix))
            .filter(|rest| !rest.contains('/') && wildcard(wanted, rest))
            .map(str::to_owned)
            .collect()
    } else {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return Vec::new();
        };
        entries
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| !kind.is_dir()))
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| wildcard(wanted, name))
            .collect()
    };
    names.sort();
    names
        .into_iter()
        .map(|name| format!("{dir}/{name}"))
        .collect()
}

/// Whether `name` matches `pattern`, where `*` stands for any run of characters.
fn wildcard(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().unwrap_or_default();
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let mut middle: Vec<&str> = parts.collect();
    let Some(last) = middle.pop() else {
        return rest.is_empty();
    };
    for part in middle {
        let Some((_, after)) = rest.split_once(part) else {
            return false;
        };
        rest = after;
    }
    rest.ends_with(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testlog::capture;

    /// The text `warning.log()` writes.
    fn logged(warning: &Warning) -> String {
        let (log, _guard) = capture();
        warning.log();
        log.text()
    }

    #[test]
    fn a_warning_logs_its_line_at_warn_level() {
        let ignored = logged(&Warning::IgnoredKey("log_file".to_owned()));
        assert!(
            ignored.contains("WARN") && ignored.contains("log_file"),
            "{ignored}"
        );
        let none = logged(&Warning::NoApplication);
        assert!(
            none.contains("WARN") && none.contains("no application"),
            "{none}"
        );
        let guard = logged(&Warning::BodyGuard {
            application: "main".to_owned(),
            fault: foulwaf_engine::BodyGuardFault::Missing,
        });
        assert!(
            guard.contains("WARN")
                && guard.contains("application \"main\"")
                && guard.contains("add the body guard (D224)"),
            "{guard}"
        );
        assert_eq!(guard.lines().count(), 1, "{guard}");
    }

    #[test]
    fn wildcard_matches_like_a_glob() {
        assert!(wildcard("*.conf", "a.conf"));
        assert!(wildcard("*.conf", ".conf"));
        assert!(!wildcard("*.conf", "a.conf.bak"));
        assert!(wildcard("*-before.conf", "x-before.conf"));
        assert!(wildcard("a*b*c", "aXbYc"));
        assert!(wildcard("a*b*c", "abc"));
        assert!(!wildcard("a*b*c", "acb"));
        assert!(wildcard("exact", "exact"));
        assert!(!wildcard("exact", "exact2"));
        assert!(wildcard("*", ""));
        assert!(!wildcard("a*a", "a"));
    }

    #[test]
    fn embedded_glob_is_lexical_and_anchored() {
        let resolver = DiskAndEmbedded::new(Path::new("/etc/foulwaf"));
        let all = resolver.expand("config:app", "@owasp_crs/*.conf");
        assert!(all.len() > 20);
        assert!(all.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(all.iter().all(|name| name.starts_with("@owasp_crs/")
            && name.rsplit_once('.').is_some_and(|(_, ext)| ext == "conf")));
        // A bare name in an embedded file is relative to its directory (`@pmFromFile`).
        assert_eq!(
            resolver.expand(
                "@owasp_crs/REQUEST-913-SCANNER-DETECTION.conf",
                "unix-shell.data"
            ),
            ["@owasp_crs/unix-shell.data"]
        );
        // A glob over a directory the binary does not hold finds nothing.
        let nothing = Vec::<String>::new();
        assert_eq!(
            resolver.expand("@owasp_crs/x.conf", "plugins/*-before.conf"),
            nothing
        );
        assert_eq!(resolver.expand("config:app", "@owasp_crs/*.nope"), nothing);
    }

    #[test]
    fn disk_names_are_relative_to_the_including_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        std::fs::create_dir(dir.path().join("rules")).unwrap();
        for name in ["b.conf", "a.conf", "c.txt"] {
            std::fs::write(dir.path().join("rules").join(name), "x").unwrap();
        }
        std::fs::create_dir(dir.path().join("rules/sub.conf")).unwrap();
        let resolver = DiskAndEmbedded::new(dir.path());
        assert_eq!(
            resolver.expand("config:app", "rules/*.conf"),
            [
                format!("{root}/rules/a.conf"),
                format!("{root}/rules/b.conf")
            ]
        );
        assert_eq!(
            resolver.expand(&format!("{root}/rules/a.conf"), "b.conf"),
            [format!("{root}/rules/b.conf")]
        );
        assert_eq!(
            resolver.expand("config:app", "/abs/x.conf"),
            ["/abs/x.conf"]
        );
        assert_eq!(
            resolver.expand("config:app", "nothing/*.conf"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn resolve_records_each_file_once() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a.conf");
        std::fs::write(&file, "x").unwrap();
        let resolver = DiskAndEmbedded::new(dir.path());
        let name = file.to_str().unwrap();
        assert_eq!(resolver.resolve(name), Some(b"x".to_vec()));
        assert_eq!(resolver.resolve(name), Some(b"x".to_vec()));
        assert!(resolver.resolve("@coraza.conf-recommended").is_some());
        assert_eq!(resolver.resolve("@nope"), None);
        assert_eq!(resolver.resolve(&format!("{name}.missing")), None);
        let inputs = resolver.into_inputs();
        assert_eq!(inputs.len(), 2);
        assert!(inputs[1].is_embedded());
    }

    #[test]
    fn a_new_file_matching_a_glob_moves_the_poll_hash() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("rules")).unwrap();
        std::fs::write(dir.path().join("rules/a.conf"), "x").unwrap();
        let resolver = DiskAndEmbedded::new(dir.path());
        resolver.expand("config:app", "rules/*.conf");
        let inputs = resolver.into_inputs();
        assert_eq!(inputs.len(), 1);
        assert!(inputs[0].glob_pattern().is_some());
        let config = dir.path().join("c.yaml");
        std::fs::write(&config, "y").unwrap();
        let before = current_hash(&config, &inputs).unwrap();
        assert_eq!(current_hash(&config, &inputs), Some(before));
        std::fs::write(dir.path().join("rules/b.conf"), "x").unwrap();
        let after = current_hash(&config, &inputs).unwrap();
        assert_ne!(after, before);
    }

    #[test]
    fn a_file_that_is_not_a_regular_file_is_no_input_of_the_poll_hash() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("c.yaml");
        let included = dir.path().join("a.conf");
        std::fs::write(&config, "y").unwrap();
        std::fs::write(&included, "x").unwrap();
        let resolver = DiskAndEmbedded::new(dir.path());
        resolver.resolve(included.to_str().unwrap()).unwrap();
        let inputs = resolver.into_inputs();
        assert!(current_hash(&config, &inputs).is_some());

        // A link to a device stands for a FIFO that a test could not read without blocking on a failure.
        for path in [&included, &config] {
            std::fs::remove_file(path).unwrap();
            std::os::unix::fs::symlink("/dev/null", path).unwrap();
            assert_eq!(current_hash(&config, &inputs), None, "{path:?}");
            std::fs::remove_file(path).unwrap();
            std::fs::write(path, "z").unwrap();
        }
        assert!(current_hash(&config, &inputs).is_some());
    }

    /// D81: the file of a list is an input of the load, as an include is.
    #[test]
    fn a_file_of_a_list_moves_the_hash_and_fails_the_load_when_it_cannot_be_read() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("c.yaml");
        let listed = dir.path().join("office.txt");
        std::fs::write(
            &config,
            "bind: 127.0.0.1:1\nlists:\n  - {name: office, sources: [{file: office.txt}]}\n",
        )
        .unwrap();
        let load_now = || load(&ConfigFile::read(&config).unwrap());
        std::fs::write(&listed, "192.0.2.1\n").unwrap();
        let loaded = load_now().unwrap();
        assert_eq!(loaded.lists.len(), 1);
        assert!(loaded.lists[0].contains([192, 0, 2, 1].into()));
        assert_eq!(current_hash(&config, &loaded.inputs), Some(loaded.hash));
        assert_eq!(loaded.warnings, [Warning::NoApplication]);

        std::fs::write(&listed, "192.0.2.1\nnope\n").unwrap();
        let changed = load_now().unwrap();
        assert_ne!(changed.hash, loaded.hash);
        assert_eq!(
            current_hash(&config, &loaded.inputs),
            Some(changed.hash),
            "a poll of the old inputs sees the change"
        );
        let skipped = Warning::ListSource {
            list: "office".to_owned(),
            file: "office.txt".to_owned(),
            entries: 1,
            invalid: 1,
            too_broad: 0,
        };
        assert_eq!(changed.warnings, [Warning::NoApplication, skipped.clone()]);
        let log = logged(&skipped);
        assert!(
            log.contains("WARN") && log.contains("list \"office\": took 1 entries"),
            "{log}"
        );

        std::fs::remove_file(&listed).unwrap();
        let missing = load_now().unwrap_err().to_string();
        std::os::unix::fs::symlink("/dev/null", &listed).unwrap();
        let device = load_now().unwrap_err().to_string();
        for error in [&missing, &device] {
            assert!(
                error.contains("list \"office\"") && error.contains("office.txt"),
                "{error}"
            );
        }
        assert!(device.contains("not a regular file"), "{device}");
    }

    #[test]
    fn an_included_file_that_is_not_a_regular_file_is_not_resolved() {
        let dir = tempfile::tempdir().unwrap();
        let device = dir.path().join("a.conf");
        std::os::unix::fs::symlink("/dev/null", &device).unwrap();
        let resolver = DiskAndEmbedded::new(dir.path());
        assert_eq!(resolver.resolve(device.to_str().unwrap()), None);
        assert!(resolver.into_inputs().is_empty());
    }

    #[test]
    fn hash_is_stable_and_covers_every_input() {
        let path = Path::new("/c.yaml");
        let digest = |byte: u8| [byte; 32];
        let hash = |config: &[u8], inputs: &[(&str, u8)]| {
            content_hash(
                path,
                config,
                inputs.iter().map(|(name, byte)| (*name, digest(*byte))),
            )
        };
        let base = hash(b"a", &[("x", 1), ("y", 2)]);
        assert_eq!(base, hash(b"a", &[("x", 1), ("y", 2)]));
        assert_ne!(base, hash(b"b", &[("x", 1), ("y", 2)]));
        assert_ne!(base, hash(b"a", &[("x", 1), ("y", 3)]));
        assert_ne!(base, hash(b"a", &[("y", 2), ("x", 1)]));
        assert_ne!(base, hash(b"a", &[("x", 1)]));
        assert_eq!(base.to_string().len(), 64);
    }
}
