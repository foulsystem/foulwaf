// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `crowdsec` source of a list (D81, D256): the bans of a LAPI, which a thread for each such list keeps up to date.
//!
//! No error, log, metric or span holds the API key, nor the path of its file, which a key may have been put in the place
//! of.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwap;
use foulwaf_address::{Addresses, MinPrefix};
use foulwaf_crowdsec::{
    Changes, Client, Event, Kind, Pace, Pull, Puller, Store, Unusable, check_url,
};
use metrics::SharedString;
use tracing::Span;

use crate::config::Reader;
use crate::list::AddressSet;
use crate::loader::LoadError;
use crate::telemetry;

#[cfg(test)]
pub(crate) mod tests;

/// The default `interval` (D41).
const DEFAULT_INTERVAL: Duration = Duration::from_secs(10);

/// The bounds of `interval` (D256).
const INTERVAL_RANGE: RangeInclusive<Duration> = Duration::from_secs(1)..=Duration::from_hours(1);

/// The default `full_interval` (D254).
const DEFAULT_FULL_INTERVAL: Duration = Duration::from_hours(1);

/// The bounds of `full_interval` (D261).
const FULL_INTERVAL_RANGE: RangeInclusive<Duration> =
    Duration::from_mins(1)..=Duration::from_hours(24);

/// The values kept of each label that a LAPI chooses (D235).
const MAX_VALUES: usize = 32;

/// The source as the config writes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Source {
    /// The URL of the LAPI, as written: it can hold no secret, and is the `source` of the metrics and the logs.
    pub(crate) url: Arc<str>,
    /// The file of the API key; relative as `file` is.
    api_key_file: String,
    pace: Pace,
}

/// Why the source is refused. None quotes a value.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Fault {
    #[error(transparent)]
    Url(#[from] Unusable),
    #[error("`crowdsec` needs `api_key_file`, the path of a file that holds the API key")]
    NoKeyFile,
    #[error("`interval` of `crowdsec` is not between 1s and 1h")]
    Interval,
    #[error("`full_interval` is not between 1m and 24h")]
    FullInterval,
    #[error("`full_interval` is shorter than `interval`")]
    FullUnderInterval,
}

impl Source {
    pub(crate) fn new(
        url: String,
        api_key_file: Option<String>,
        interval: Option<Duration>,
        full_interval: Option<Duration>,
    ) -> Result<Self, Fault> {
        check_url(&url)?;
        let interval = interval.unwrap_or(DEFAULT_INTERVAL);
        if !INTERVAL_RANGE.contains(&interval) {
            return Err(Fault::Interval);
        }
        let full_interval = full_interval.unwrap_or(DEFAULT_FULL_INTERVAL);
        if !FULL_INTERVAL_RANGE.contains(&full_interval) {
            return Err(Fault::FullInterval);
        }
        if full_interval < interval {
            return Err(Fault::FullUnderInterval);
        }
        Ok(Self {
            url: url.into(),
            api_key_file: api_key_file
                .filter(|file| !file.is_empty())
                .ok_or(Fault::NoKeyFile)?,
            pace: Pace {
                interval,
                full_interval,
            },
        })
    }

    /// Reads the key, whose file may end with a line break, and makes the client. Nothing is pulled.
    pub(crate) fn load(
        &self,
        min_prefix: MinPrefix,
        dir: &Path,
        read: &Reader<'_>,
    ) -> Result<Lapi, String> {
        let content = read(&dir.join(&self.api_key_file))
            .map_err(|error| format!("cannot read `api_key_file`: {error}"))?;
        // A key that is not UTF-8 is refused as an empty one is.
        let key = std::str::from_utf8(&content).unwrap_or_default().trim();
        let client =
            Client::new(&self.url, key, min_prefix).map_err(|unusable| unusable.to_string())?;
        Ok(Lapi {
            source: self.clone(),
            min_prefix,
            client,
            bans: Arc::default(),
        })
    }
}

/// The source as a load makes it.
#[derive(Debug)]
pub(crate) struct Lapi {
    pub(crate) source: Source,
    min_prefix: MinPrefix,
    client: Client,
    /// Those of the list, whatever LAPI gave them: a reload that changes the rest keeps them.
    pub(crate) bans: Arc<Bans>,
}

impl Lapi {
    /// Whether the thread that follows `self` has nothing to change for `other`.
    fn is_same(&self, other: &Self) -> bool {
        self.source.url == other.source.url
            && self.source.pace == other.source.pace
            && self.min_prefix == other.min_prefix
            && self.client.shares_cursor(&other.client)
    }
}

/// Refuses two sources that would take each other's changes (D254).
pub(crate) fn check(lists: &[AddressSet]) -> Result<(), LoadError> {
    let mut before: Vec<(&AddressSet, &Lapi)> = Vec::new();
    for list in lists {
        let Some(lapi) = &list.lapi else { continue };
        if let Some((other, _)) = before
            .iter()
            .find(|(_, other)| other.client.shares_cursor(&lapi.client))
        {
            return Err(LoadError::SharedApiKey {
                lists: [other.name.to_string(), list.name.to_string()],
            });
        }
        before.push((list, lapi));
    }
    Ok(())
}

/// The bans of a list, and how its pulls go.
#[derive(Debug, Default)]
pub(crate) struct Bans {
    held: ArcSwap<Held>,
    /// When a pull last succeeded, in Unix seconds; 0 before the first.
    pub(crate) last_success: AtomicU64,
    /// Whether the last pull succeeded, of the source as it is now.
    pub(crate) synced: AtomicBool,
    /// The failures in a row.
    pub(crate) failures: AtomicU32,
}

#[derive(Debug, Default)]
struct Held {
    addresses: Addresses,
    /// How many bans each origin has, by its label.
    origins: BTreeMap<SharedString, u32>,
}

impl Bans {
    pub(crate) fn contains(&self, address: IpAddr) -> bool {
        self.held.load().addresses.contains(address)
    }

    /// How many bans each origin has.
    pub(crate) fn origins(&self) -> BTreeMap<SharedString, u32> {
        self.held.load().origins.clone()
    }
}

/// The values of a label, less those past the first [`MAX_VALUES`].
#[derive(Debug, Default)]
struct Values(Mutex<BTreeSet<Arc<str>>>);

impl Values {
    fn label(&self, value: &str) -> SharedString {
        let mut known = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(value) = known.get(value) {
            return Arc::clone(value).into();
        }
        if known.len() >= MAX_VALUES {
            return SharedString::const_str("other");
        }
        let value: Arc<str> = value.into();
        known.insert(Arc::clone(&value));
        value.into()
    }
}

/// The labels that the LAPIs choose, over the life of the runtime.
#[derive(Debug, Default)]
struct Labels {
    types: Values,
    scopes: Values,
    origins: Values,
}

/// Makes what the thread of a list tells into its bans, its metrics, its logs and its spans (D235).
struct Listener {
    list: Arc<str>,
    source: Arc<str>,
    bans: Arc<Bans>,
    labels: Arc<Labels>,
    /// Whether a pull has begun.
    begun: bool,
    /// The span of the pull that runs.
    fetch: Span,
    /// What the pull that runs changed.
    changes: Option<Changes>,
}

impl Listener {
    fn new(list: &Arc<str>, lapi: &Lapi, labels: &Arc<Labels>) -> Self {
        Self {
            list: Arc::clone(list),
            source: Arc::clone(&lapi.source.url),
            bans: Arc::clone(&lapi.bans),
            labels: Arc::clone(labels),
            begun: false,
            fetch: Span::none(),
            changes: None,
        }
    }

    fn hear(&mut self, event: Event<'_>) {
        let (list, source) = (&self.list, &self.source);
        match event {
            Event::Pulling => {
                if !self.begun {
                    // Again, after the reload: a pull of the source as it was may still have ended since.
                    self.bans.synced.store(false, Ordering::Relaxed);
                    self.begun = true;
                }
                self.changes = None;
                self.fetch = tracing::debug_span!("list_fetch", %list, %source, error = tracing::field::Empty);
            }
            Event::Changed { changes, bans } => {
                self.hold(bans);
                telemetry::crowdsec_changed(list, changes);
                self.changes = Some(changes);
            }
            Event::Pulled {
                pull,
                ignored,
                bans,
                failures,
            } => {
                let fetch = std::mem::replace(&mut self.fetch, Span::none());
                let _entered = fetch.enter();
                self.ended(pull, "ok");
                for ((kind, scope), count) in ignored {
                    let kind = self.labels.types.label(kind);
                    let scope = self.labels.scopes.label(scope);
                    telemetry::crowdsec_ignored(list, kind, scope, *count);
                }
                let unix = SystemTime::now().duration_since(UNIX_EPOCH);
                self.bans
                    .last_success
                    .store(unix.unwrap_or_default().as_secs(), Ordering::Relaxed);
                self.bans.failures.store(0, Ordering::Relaxed);
                self.bans.synced.store(true, Ordering::Relaxed);
                if failures > 0 {
                    tracing::info!(%list, %source, failures, "the bans of a list are pulled again");
                }
                match (pull.kind, self.changes) {
                    (Kind::Startup, _) => tracing::info!(
                        %list,
                        %source,
                        bans = bans.origins().map(|(_, count)| count).sum::<usize>(),
                        ignored = ignored.values().sum::<u64>(),
                        bytes = pull.bytes,
                        took = ?pull.took,
                        "all the bans of a list were pulled"
                    ),
                    (Kind::Delta, Some(changes)) => {
                        tracing::debug!(%list, %source, ?changes, "the bans of a list changed");
                    }
                    (Kind::Delta, None) => {}
                }
            }
            Event::Failed {
                pull,
                failure,
                failures,
                retry_in,
            } => {
                let fetch = std::mem::replace(&mut self.fetch, Span::none());
                let _entered = fetch.enter();
                fetch.record("error", tracing::field::display(&failure));
                if let Some(pull) = pull {
                    self.ended(pull, failure.label());
                }
                self.bans.failures.store(failures, Ordering::Relaxed);
                self.bans.synced.store(false, Ordering::Relaxed);
                tracing::warn!(
                    %list,
                    %source,
                    reason = %failure,
                    failures,
                    ?retry_in,
                    "cannot pull the bans of a list: it keeps what it holds"
                );
            }
        }
    }

    /// Puts `bans` in the list.
    fn hold(&self, bans: &Store) {
        // The bans that end between two pulls are of no fetch, and get no trace.
        let build = if self.fetch.is_none() {
            Span::none()
        } else {
            tracing::debug_span!(parent: &self.fetch, "list_build")
        };
        let started = Instant::now();
        let addresses = build.in_scope(|| bans.addresses());
        let mut origins = BTreeMap::new();
        for (origin, count) in bans.origins() {
            let sum: &mut u32 = origins
                .entry(self.labels.origins.label(origin))
                .or_default();
            *sum = sum.saturating_add(u32::try_from(count).unwrap_or(u32::MAX));
        }
        self.bans.held.store(Arc::new(Held { addresses, origins }));
        telemetry::list_built(&self.list, started.elapsed(), &[]);
    }

    /// Counts a pull that ended with `result`.
    fn ended(&self, pull: Pull, result: &'static str) {
        telemetry::list_downloaded(&self.list, &self.source, pull.bytes);
        telemetry::list_fetched(&self.list, &self.source, result, pull.took);
        if pull.kind == Kind::Startup {
            telemetry::crowdsec_startup_pull(&self.list);
        }
    }
}

/// The threads, by the name of their list.
type Threads = BTreeMap<Arc<str>, Puller>;

/// Keeps the bans of the lists up to date, from one thread for each `crowdsec` source.
#[derive(Debug)]
pub(crate) struct Pullers {
    /// `None` once stopped.
    threads: Mutex<Option<Threads>>,
    labels: Arc<Labels>,
}

impl Pullers {
    /// Starts and follows the sources of `lists`.
    pub(crate) fn start(lists: &mut [AddressSet]) -> io::Result<Self> {
        let pullers = Self {
            threads: Mutex::new(Some(Threads::new())),
            labels: Arc::default(),
        };
        pullers.prepare(lists)?;
        pullers.follow(lists, &[]);
        Ok(pullers)
    }

    fn threads(&self) -> MutexGuard<'_, Option<Threads>> {
        self.threads.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts the threads that `lists` need and that do not run yet, before anything is changed for `lists`: this can
    /// fail, and [`Pullers::follow`] cannot. They do nothing until then.
    pub(crate) fn prepare(&self, lists: &[AddressSet]) -> io::Result<()> {
        if let Some(threads) = &mut *self.threads() {
            for list in lists.iter().filter(|list| list.lapi.is_some()) {
                if !threads.contains_key(&list.name) {
                    threads.insert(Arc::clone(&list.name), foulwaf_crowdsec::start()?);
                }
            }
        }
        Ok(())
    }

    /// Follows the sources of `lists`, which take the place of `active`, once [`Pullers::prepare`] has. The source of a
    /// list of the same name keeps its bans and its thread, which goes on as it is unless something of the source
    /// changed.
    pub(crate) fn follow(&self, lists: &mut [AddressSet], active: &[AddressSet]) {
        let mut threads = self.threads();
        let Some(threads) = &mut *threads else { return };
        // First: a list that has a new name may have the key of one that is gone.
        threads.retain(|name, _| {
            lists
                .iter()
                .any(|list| list.name == *name && list.lapi.is_some())
        });
        for list in lists {
            let Some(lapi) = &mut list.lapi else { continue };
            let known = active
                .iter()
                .find(|known| known.name == list.name)
                .and_then(|known| known.lapi.as_ref());
            if let Some(known) = known {
                lapi.bans = Arc::clone(&known.bans);
                if lapi.is_same(known) {
                    continue;
                }
            }
            // Now, as the first pull may have to wait for one that runs.
            lapi.bans.synced.store(false, Ordering::Relaxed);
            if let Some(thread) = threads.get(&list.name) {
                let mut listener = Listener::new(&list.name, lapi, &self.labels);
                thread.follow(lapi.client.clone(), lapi.source.pace, move |event| {
                    listener.hear(event);
                });
            }
        }
    }

    /// Ends the threads, without waiting for a pull that runs, for good.
    pub(crate) fn stop(&self) {
        *self.threads() = None;
    }
}
