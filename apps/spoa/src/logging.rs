// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The agent's own logs (D32): `tracing-subscriber` on stderr, as text or JSON per `log_format`, the JSON flat
//! (`level`, `message` and the fields side by side, as zerolog writes them). stderr, because `audit_log: /dev/stdout` is a stream of its own (D13).
//!
//! What they keep is `log_filter`, or `log_level` without it, and a reload applies a new one live (D170). A span is
//! no line of its own, only the context of its events: a directive on a span's fields enables the span whatever its
//! fields, and a line at its close would show every request.
//!
//! With `tracing` set, the spans of the requests are also exported, whatever the filter (D171).

use std::io;

use foulwaf_runtime::{Config, LogFormat, LogLevel};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::Layered;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, Registry, reload};

use crate::otlp::{self, Otlp};

/// The subscriber the log layer sits on: the registry and the OTLP export, when there is one.
type Base = Layered<Option<Otlp>, Registry>;

const fn level(level: LogLevel) -> LevelFilter {
    match level {
        LogLevel::Trace => LevelFilter::TRACE,
        LogLevel::Debug => LevelFilter::DEBUG,
        LogLevel::Info => LevelFilter::INFO,
        LogLevel::Warn => LevelFilter::WARN,
        LogLevel::Error => LevelFilter::ERROR,
    }
}

/// What `config` keeps: `log_filter`, or `log_level` without it.
fn filter(config: &Config) -> EnvFilter {
    config.log_filter.as_ref().map_or_else(
        || EnvFilter::default().add_directive(level(config.log_level).into()),
        foulwaf_runtime::LogFilter::env_filter,
    )
}

/// The handle that swaps the filter of the installed subscriber.
#[derive(Clone)]
pub(crate) struct Filter(reload::Handle<EnvFilter, Base>);

impl Filter {
    /// Keeps what `config` says from now on.
    pub(crate) fn apply(&self, config: &Config) {
        // The subscriber lives as long as the process: the swap cannot fail.
        let _ = self.0.reload(filter(config));
    }
}

/// The subscriber `config` asks for, writing to `writer` and exporting through `otlp`, and the handle of its filter.
fn subscriber<W>(
    config: &Config,
    writer: W,
    otlp: Option<Otlp>,
) -> (impl tracing::Subscriber + Send + Sync, Filter)
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    let (filter, handle) = reload::Layer::new(filter(config));
    let layer = tracing_subscriber::fmt::layer().with_writer(writer);
    let layer = match config.log_format {
        LogFormat::Console => layer.boxed(),
        LogFormat::Json => layer.json().flatten_event(true).boxed(),
    };
    (
        tracing_subscriber::registry()
            .with(otlp)
            .with(layer.with_filter(filter)),
        Filter(handle),
    )
}

/// Installs the global subscriber, on stderr, and starts the OTLP export when `tracing` is set.
///
/// # Errors
///
/// The OTLP export does not start, or a subscriber is already installed.
pub(crate) fn init(config: &Config) -> anyhow::Result<Filter> {
    let otlp = config.tracing.as_ref().map(otlp::layer).transpose()?;
    let (subscriber, filter) = subscriber(config, io::stderr, otlp);
    subscriber
        .try_init()
        .map_err(|error| anyhow::anyhow!("cannot install the log subscriber: {error}"))?;
    Ok(filter)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use foulwaf_runtime::ConfigFile;

    use super::*;
    use crate::testlog::Log;

    fn config(keys: &str) -> Config {
        ConfigFile::from_bytes(
            PathBuf::from("/nonexistent/foulwaf.yaml"),
            format!("bind: 127.0.0.1:1\n{keys}").into_bytes(),
        )
        .expect("the test config is valid")
        .config()
        .clone()
    }

    /// D170: `log_filter` takes the place of `log_level`, and a new config's filter applies at once.
    #[test]
    fn the_filter_follows_the_config() {
        let log = Log::default();
        let (subscriber, filter) = subscriber(&config("log_level: warn\n"), log.clone(), None);
        let _guard = tracing::subscriber::set_default(subscriber);
        let said = |text: &str| log.text().contains(text);

        tracing::info!("at warn");
        filter.apply(&config(
            "log_level: warn\nlog_filter: \"warn,foulwaf_spoa=debug\"\n",
        ));
        tracing::debug!("at debug");
        tracing::trace!("at trace");
        filter.apply(&config("log_level: trace\nlog_filter: error\n"));
        tracing::warn!("at error");
        filter.apply(&config("log_level: info\n"));
        tracing::info!("back at info");

        assert!(!said("at warn"));
        assert!(said("at debug"));
        assert!(!said("at trace"));
        assert!(!said("at error"));
        assert!(said("back at info"));
    }

    /// The lines that `foulwaf_spoa` events at debug and trace and an `other` event at info write under `filter`.
    fn lines_under(filter: &str) -> usize {
        let log = Log::default();
        let keys = format!("log_filter: {filter:?}\n");
        let (subscriber, _filter) = subscriber(&config(&keys), log.clone(), None);
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "foulwaf_spoa", "at debug");
            tracing::trace!(target: "foulwaf_spoa", "at trace");
            tracing::info!(target: "other", "other at info");
        });
        log.text().lines().count()
    }

    /// D220: a directive after a comma and white space filters as the same one without it. Untrimmed,
    /// `tracing-subscriber` 0.3.24 slices ` foulwaf_spoa=debug` at shifted offsets and refuses it.
    #[test]
    fn white_space_around_a_directive_changes_nothing() {
        for spaced in ["warn, foulwaf_spoa=debug", " warn ,\tfoulwaf_spoa=debug "] {
            assert_eq!(lines_under(spaced), 1, "{spaced:?}");
        }
    }

    /// D220: untrimmed, `tracing-subscriber` 0.3.24 reads ` foulwaf_spoa` as a target with a space in it, which no
    /// event has: the directive is taken and filters nothing.
    #[test]
    fn a_target_after_white_space_filters_as_without() {
        assert_eq!(lines_under("warn,foulwaf_spoa"), 2);
        assert_eq!(lines_under("warn,  foulwaf_spoa"), 2);
    }

    /// D220: of two directives with the same selector the last filters, as in a release build of
    /// `tracing-subscriber` 0.3.24, which a build with debug assertions panics on when they have a field value.
    #[test]
    fn the_last_of_two_directives_with_the_same_selector_filters() {
        assert_eq!(lines_under("warn,foulwaf_spoa=debug,foulwaf_spoa=info"), 0);
        assert_eq!(lines_under("warn,foulwaf_spoa=info,foulwaf_spoa=debug"), 1);
        for (keys, kept) in [
            ("warn,[notify{id=b}]=info,[notify{id=b}]=trace", 1),
            ("warn,[notify{id=b}]=trace,[notify{id=b}]=info", 0),
        ] {
            let log = Log::default();
            let keys = format!("log_filter: {keys:?}\n");
            let (subscriber, _filter) = subscriber(&config(&keys), log.clone(), None);
            tracing::subscriber::with_default(subscriber, || {
                tracing::debug_span!("notify", id = %"b").in_scope(|| tracing::trace!("evaluated"));
            });
            assert_eq!(log.text().lines().count(), kept, "{keys}");
        }
    }

    /// D170: a directive on a span's field keeps the events of that span alone, and a span is no line of its own.
    #[test]
    fn a_directive_on_a_field_keeps_that_span_alone() {
        let log = Log::default();
        let keys = "log_filter: \"warn,[notify{id=b}]=trace\"\n";
        let (subscriber, _filter) = subscriber(&config(keys), log.clone(), None);
        tracing::subscriber::with_default(subscriber, || {
            for id in ["a", "b"] {
                tracing::debug_span!("notify", id = %id).in_scope(|| tracing::trace!("evaluated"));
            }
        });
        let text = log.text();
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.contains("notify{id=b}: "), "{text}");
        assert!(text.contains("evaluated"), "{text}");
    }

    /// D170, `docs/TODECIDE.md`: without regular expressions, `tracing-subscriber` 0.3.24 matches a field value by
    /// comparing what it writes with the start of the directive's value, and never checks that all of it was written
    /// (`tracing-subscriber-0.3.24:tracing-subscriber/src/filter/env/field.rs:361-405`), so an id that is a prefix of
    /// the directive's matches too. Pinned: a fix upstream fails this test.
    #[test]
    fn a_directive_on_a_field_also_keeps_the_values_that_start_it() {
        let log = Log::default();
        let keys = "log_filter: \"warn,[notify{id=7-1-10}]=trace\"\n";
        let (subscriber, _filter) = subscriber(&config(keys), log.clone(), None);
        tracing::subscriber::with_default(subscriber, || {
            for id in ["7-1-10", "7-1-1", "7-1-100", "7-1-2", "7", ""] {
                // The span created with its id, as `connection::handle` creates it.
                tracing::debug_span!("notify", %id).in_scope(|| tracing::trace!("evaluated"));
            }
        });
        let text = log.text();
        let kept: Vec<&str> = text
            .lines()
            .filter_map(|line| line.split_once("notify{id=")?.1.split_once('}'))
            .map(|(id, _)| id)
            .collect();
        assert_eq!(kept, ["7-1-10", "7-1-1", "7", ""], "{text}");
    }
}
