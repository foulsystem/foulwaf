//! The runtime: what every out-of-process integration shares (D29): configuration, loading and reload of programs,
//! the evaluation pool, the audit log, the verdict summary and the metrics.
//!
//! The runtime drives the engine and owns the I/O the engine must not do. It knows no proxy: an integration
//! translates its wire contract into runtime calls.
