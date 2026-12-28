//! GeoIP: the `geo` of the config, and the databases a load reads from it (D234, D248).

use std::cell::OnceCell;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use foulwaf_geoip::{Country, Database, FormatError, OpenError};
use serde::{Deserialize, Deserializer, de};

use crate::disk::read_regular;
use crate::loader::LoadError;
use crate::telemetry::Lookups;

mod condition;

pub(crate) use condition::{Fault, GeoMatch, RawCondition, RawNumber, Value, written};

#[cfg(test)]
pub(crate) mod tests;

/// `geo` as the config writes it: the MaxMind DB files that locate a client. A relative path is relative to the
/// directory of the config file. With neither, no request is located.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Geo {
    #[serde(default, deserialize_with = "path")]
    country: Option<PathBuf>,
    #[serde(default, deserialize_with = "path")]
    asn: Option<PathBuf>,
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

/// The databases of a config.
#[derive(Debug)]
pub(crate) struct Databases {
    country: Option<Held>,
    asn: Option<Held>,
}

/// An open database, whose type is the one its key asks for.
#[derive(Debug)]
pub(crate) struct Held {
    /// Its key in `geo`: the `database` of the metrics.
    pub(crate) key: &'static str,
    pub(crate) database: Database,
    /// The size of its file, which is what it takes in memory.
    pub(crate) bytes: usize,
    lookups: Lookups,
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
    /// Reads and opens the databases; `dir` is the directory of the config file. They are no input of the content
    /// hash (D234).
    ///
    /// # Errors
    ///
    /// Returns [`LoadError::Geo`] for the first database that is refused.
    pub(crate) fn load(&self, dir: &Path) -> Result<Databases, LoadError> {
        let open = |key, wanted, path: Option<&PathBuf>| {
            path.map(|path| {
                let path = dir.join(path);
                Held::open(key, wanted, &path).map_err(|fault| LoadError::Geo { key, path, fault })
            })
            .transpose()
        };
        Ok(Databases {
            country: open("country", "Country", self.country.as_ref())?,
            asn: open("asn", "ASN", self.asn.as_ref())?,
        })
    }
}

impl Held {
    fn open(key: &'static str, wanted: &'static str, path: &Path) -> Result<Self, GeoFault> {
        let file = read_regular(path).map_err(GeoFault::Read)?;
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
            database,
            bytes,
            lookups: Lookups::default(),
        })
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
        self.country.iter().chain(&self.asn)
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
