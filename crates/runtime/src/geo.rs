// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! GeoIP: the `geo` of the config, the databases a load reads from it (D234, D248), and the reload of one whose file
//! changed (D252).

use std::cell::OnceCell;
use std::fs::Metadata;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use foulwaf_geoip::{Country, Database, FormatError, OpenError};
use serde::{Deserialize, Deserializer, de};

use crate::config::interval;
use crate::disk::read_with_metadata;
use crate::loader::LoadError;
use crate::telemetry::{self, Lookups};

mod condition;

pub(crate) use condition::{Fault, GeoMatch, RawCondition, RawNumber, Value, written};

#[cfg(test)]
pub(crate) mod tests;

/// `geo` as the config writes it: the MaxMind DB files that locate a client. A relative path is relative to the
/// directory of the config file. With neither, no request is located.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Geo {
    #[serde(deserialize_with = "path")]
    country: Option<PathBuf>,
    #[serde(deserialize_with = "path")]
    asn: Option<PathBuf>,
    /// How often the files are checked for a change (D252).
    #[serde(deserialize_with = "interval")]
    check_interval: Duration,
}

impl Default for Geo {
    fn default() -> Self {
        Self {
            country: None,
            asn: None,
            check_interval: Duration::from_mins(1),
        }
    }
}

/// Reads the path of a key that is present: one without a value, or with an empty one, is an error.
fn path<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<PathBuf>, D::Error> {
    Option::<PathBuf>::deserialize(deserializer)?
        .filter(|path| !path.as_os_str().is_empty())
        .map(Some)
        .ok_or_else(|| de::Error::custom("a database of `geo` has an empty path"))
}

/// Why a database of `geo` is refused.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum GeoFault {
    /// The file could not be read, or is not a regular file.
    #[error("cannot read the file: {0}")]
    Read(io::Error),
    /// The file is not a database.
    #[error("not a MaxMind DB file: {0}")]
    Open(OpenError),
    /// The database is of another kind than its key asks for.
    #[error("its type is {found:?}, which does not contain {wanted:?}")]
    Type {
        /// Its `database_type`.
        found: String,
        /// What the type of a database under this key contains.
        wanted: &'static str,
    },
}

/// The databases of a config. A clone shares them.
#[derive(Clone, Debug, Default)]
pub(crate) struct Databases {
    country: Option<Arc<Held>>,
    asn: Option<Arc<Held>>,
}

/// An open database, whose type is the one its key asks for.
#[derive(Debug)]
pub(crate) struct Held {
    /// Its key in `geo`: the `database` of the metrics.
    pub(crate) key: &'static str,
    /// What its type contains.
    wanted: &'static str,
    path: PathBuf,
    identity: Identity,
    pub(crate) database: Database,
    /// The size of its file, which is what it takes in memory.
    pub(crate) bytes: usize,
    lookups: Lookups,
    /// The last failure to replace it that was logged as a warning, and when; none once the file is its own again.
    warned: Mutex<Option<(String, Instant)>>,
}

/// What tells a file from the one that replaces it, or from itself once written to (D234).
#[derive(Debug, PartialEq, Eq)]
struct Identity {
    size: u64,
    /// Seconds and nanoseconds.
    modified: (i64, i64),
    inode: u64,
}

impl Identity {
    fn of(file: &Metadata) -> Self {
        Self {
            size: file.size(),
            modified: (file.mtime(), file.mtime_nsec()),
            inode: file.ino(),
        }
    }
}

/// What the databases of `geo` say of a client; the default when they say nothing. It is owned: a request keeps it
/// while a reload replaces the databases.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Location {
    /// The codes of the Country database.
    pub country: Country,
    /// The number of the autonomous system.
    pub asn: Option<u32>,
    /// The organisation of the AS, whole: who writes it cuts it. The audit record and the integration share it.
    pub organisation: Option<Arc<str>>,
}

/// The client of a request, looked up when its location is first asked for, and once at most.
#[derive(Debug)]
pub(crate) struct Client<'databases> {
    address: IpAddr,
    databases: &'databases Databases,
    location: OnceCell<Location>,
}

impl<'databases> Client<'databases> {
    pub(crate) fn new(address: IpAddr, databases: &'databases Databases) -> Self {
        Self {
            address,
            databases,
            location: OnceCell::new(),
        }
    }

    pub(crate) fn address(&self) -> IpAddr {
        self.address
    }

    pub(crate) fn location(&self) -> &Location {
        self.location
            .get_or_init(|| self.databases.locate(self.address))
    }

    /// What the lookup found; nothing when there was none, or when it panicked.
    pub(crate) fn into_location(self) -> Location {
        self.location.into_inner().unwrap_or_default()
    }
}

impl Geo {
    /// How often the files are checked; `None` without one.
    pub(crate) fn check_interval(&self) -> Option<Duration> {
        (self.country.is_some() || self.asn.is_some()).then_some(self.check_interval)
    }

    /// Reads and opens the databases, but for those `in_use` that are of the same file, unchanged, which it shares;
    /// `dir` is the directory of the config file. They are no input of the content hash (D234).
    ///
    /// # Errors
    ///
    /// Returns [`LoadError::Geo`] for the first database that is refused.
    pub(crate) fn load(&self, dir: &Path, in_use: &Databases) -> Result<Databases, LoadError> {
        let open = |key, wanted, path: Option<&PathBuf>, in_use: Option<&Arc<Held>>| {
            path.map(|path| {
                let path = dir.join(path);
                match in_use.filter(|held| held.path == path && held.is_current()) {
                    Some(held) => Ok(Arc::clone(held)),
                    None => Held::open(key, wanted, &path)
                        .map(Arc::new)
                        .map_err(|fault| LoadError::Geo { key, path, fault }),
                }
            })
            .transpose()
        };
        Ok(Databases {
            country: open(
                "country",
                "Country",
                self.country.as_ref(),
                in_use.country.as_ref(),
            )?,
            asn: open("asn", "ASN", self.asn.as_ref(), in_use.asn.as_ref())?,
        })
    }
}

impl Held {
    fn open(key: &'static str, wanted: &'static str, path: &Path) -> Result<Self, GeoFault> {
        let (file, metadata) = read_with_metadata(path).map_err(GeoFault::Read)?;
        let bytes = file.len();
        let database = Database::open(file).map_err(GeoFault::Open)?;
        if !database.database_type().contains(wanted) {
            return Err(GeoFault::Type {
                found: database.database_type().to_owned(),
                wanted,
            });
        }
        Ok(Self {
            key,
            wanted,
            path: path.to_owned(),
            identity: Identity::of(&metadata),
            database,
            bytes,
            lookups: Lookups::default(),
            warned: Mutex::default(),
        })
    }

    /// Whether its path, links followed, still leads to the file it was read from, unchanged.
    fn is_current(&self) -> bool {
        std::fs::metadata(&self.path).is_ok_and(|file| Identity::of(&file) == self.identity)
    }

    /// The database now at its path, if that is another file, or the same one changed, and a good one. A failure is
    /// counted, and logged as [`Databases::refreshed`] says.
    fn refreshed(&self, repeat: Duration) -> Option<Arc<Self>> {
        let mut warned = self.warned.lock().unwrap_or_else(PoisonError::into_inner);
        let (database, path) = (self.key, self.path.display());
        if self.is_current() {
            if warned.take().is_some() {
                tracing::info!(database, %path, "the file of a database of `geo` is the one in use again");
            }
            return None;
        }
        let opened = Self::open(self.key, self.wanted, &self.path);
        telemetry::geo_reloaded(database, opened.is_ok());
        match opened {
            Ok(held) => {
                let build_epoch = held.database.build_epoch();
                tracing::info!(database, %path, build_epoch, "a database of `geo` changed and is loaded again");
                Some(Arc::new(held))
            }
            Err(fault) => {
                let reason = fault.to_string();
                let said = warned.as_ref().is_some_and(|(last, at)| {
                    *last == reason && at.elapsed().checked_sub(repeat).is_none()
                });
                if !said {
                    tracing::warn!(database, %path, %reason, "cannot load a database of `geo` again: the one in use stays");
                    *warned = Some((reason, Instant::now()));
                }
                None
            }
        }
    }

    /// What `read` finds in the database, counted; a lookup that fails finds nothing.
    fn look_up<'held, T>(
        &'held self,
        read: impl FnOnce(&'held Database) -> Result<Option<T>, FormatError>,
    ) -> Option<T> {
        let result = read(&self.database);
        self.lookups.count(self.key, &result);
        result.ok().flatten()
    }
}

impl Databases {
    /// Those the config names.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Held> {
        self.country.iter().chain(&self.asn).map(Arc::as_ref)
    }

    /// These, with each one whose file changed loaded again; `None` when none was. One that cannot be loaded stays, and
    /// the same failure is not logged again for `repeat`.
    pub(crate) fn refreshed(&self, repeat: Duration) -> Option<Self> {
        let refreshed = |held: &Option<Arc<Held>>| held.as_ref()?.refreshed(repeat);
        let (country, asn) = (refreshed(&self.country), refreshed(&self.asn));
        (country.is_some() || asn.is_some()).then(|| Self {
            country: country.or_else(|| self.country.clone()),
            asn: asn.or_else(|| self.asn.clone()),
        })
    }

    /// Looks `client` up in each database.
    fn locate(&self, client: IpAddr) -> Location {
        let country = self
            .country
            .as_ref()
            .and_then(|held| held.look_up(|database| database.country(client)));
        let system = self
            .asn
            .as_ref()
            .and_then(|held| held.look_up(|database| database.autonomous_system(client)));
        Location {
            country: country.unwrap_or_default(),
            asn: system.and_then(|system| system.number),
            organisation: system.and_then(|system| system.organisation).map(Arc::from),
        }
    }
}
