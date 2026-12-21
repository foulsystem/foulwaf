//! The agent's own logs (D32): `tracing-subscriber` on stderr, at `log_level`, as text or JSON per `log_format`, the JSON flat
//! (`level`, `message` and the fields side by side, as zerolog writes them). stderr, because `audit_log: /dev/stdout` is a stream of its own (D13).

use std::io;

use foulwaf_runtime::{LogFormat, LogLevel};
use tracing::Level;

const fn level(level: LogLevel) -> Level {
    match level {
        LogLevel::Trace => Level::TRACE,
        LogLevel::Debug => Level::DEBUG,
        LogLevel::Info => Level::INFO,
        LogLevel::Warn => Level::WARN,
        LogLevel::Error => Level::ERROR,
    }
}

/// Installs the global subscriber.
///
/// # Errors
///
/// A subscriber is already installed.
pub(crate) fn init(log_level: LogLevel, format: LogFormat) -> anyhow::Result<()> {
    let builder = tracing_subscriber::fmt()
        .with_max_level(level(log_level))
        .with_writer(io::stderr);
    let installed = match format {
        LogFormat::Console => builder.try_init(),
        LogFormat::Json => builder.json().flatten_event(true).try_init(),
    };
    installed.map_err(|error| anyhow::anyhow!("cannot install the log subscriber: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_log_level_maps_to_the_tracing_level_of_its_name() {
        assert_eq!(level(LogLevel::Trace), Level::TRACE);
        assert_eq!(level(LogLevel::Debug), Level::DEBUG);
        assert_eq!(level(LogLevel::Info), Level::INFO);
        assert_eq!(level(LogLevel::Warn), Level::WARN);
        assert_eq!(level(LogLevel::Error), Level::ERROR);
    }
}
