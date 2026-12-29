// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The runtime: what every out-of-process integration shares (D29): configuration, loading and reload of programs,
//! the evaluation pool, the audit log, the verdict summary and the metrics.
//!
//! The runtime drives the engine and owns the I/O the engine must not do. It knows no proxy: an integration
//! translates its wire contract into runtime calls.

mod access;
mod audit;
#[cfg(feature = "crowdsec")]
mod bans;
mod config;
mod disk;
mod embedded;
#[cfg(feature = "lists-http")]
mod fetch;
mod geo;
mod lanes;
mod list;
mod loader;
mod pool;
mod profile;
mod request;
mod route;
mod runtime;
mod sync;
mod telemetry;
#[cfg(test)]
mod testlog;
#[cfg(test)]
mod testmetrics;

pub use config::{
    Application, AuditLevel, AuditTarget, Bind, Config, ConfigError, ConfigFile, LogFilter,
    LogFormat, LogLevel, OnTimeout, OtlpEndpoint, RuleProfiling, SampleRatio, Tracing,
};
/// The type of `Request::connection`, so that an integration builds a request without depending on the engine (D29).
pub use foulwaf_engine::Connection;
/// The types of `Location::country`, for the same reason.
pub use foulwaf_geoip::{Code, Country};
pub use geo::{Geo, GeoFault, Location};
pub use list::{AddressSet, List};
pub use loader::{ContentHash, LoadError, Refusal, Warning};
pub use pool::{Reply, Submitted};
pub use profile::RuleCosts;
pub use request::{Denial, Failure, Request, Summary};
pub use route::Route;
pub use runtime::{Gauges, ReloadOutcome, Runtime, StartError};
pub use telemetry::{ANOMALY_SCORE_BUCKETS, Stats};
