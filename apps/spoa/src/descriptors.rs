// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The open files `max_connections` takes, against the limit of the process (D223).
//!
//! Each SPOP connection is a file descriptor. Past the limit, `accept` fails with `EMFILE` on both ports and the
//! config and rule files of a reload cannot be opened: a `max_connections` that does not fit is refused at the start,
//! by `--check` and by a reload, before a peer finds it out.

use std::num::NonZeroUsize;

use foulwaf_spoa::ops;

/// The descriptors the agent needs besides its SPOP connections: the ops port's connections and 64 for the rest.
///
/// The rest, counted on Linux, is 22 at most, and the margin is what is left of the 64:
/// - 3: the standard streams, the log on one of them;
/// - 6: the executor's epoll and its clone, its waker's eventfd, the signal pipe's two ends and the clone of one
///   (tokio 1.54.2, `src/runtime/io/driver.rs:126`, `src/signal/unix.rs:68`, `src/runtime/signal/mod.rs:72`);
/// - 2: the SPOP listener and the ops listener;
/// - 2: on each port, the connection past the cap, which is accepted before it is closed;
/// - 1: the audit log, when it is a file;
/// - 3: a post to the trace collector, its name resolved first;
/// - 3: a reload, which reads the config, a directory of rule files and one file at a time;
/// - 2: a scrape, which reads `/proc` for the process metrics.
pub(crate) const RESERVED: usize = ops::MAX_CONNECTIONS + 64;

/// `max_connections` and [`RESERVED`] do not fit under the limit on open files.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "`max_connections` {max_connections} needs {needed} open files, {RESERVED} of them for the rest of the agent, and \
     the limit is {limit}: lower `max_connections` (the limit leaves it {room}) or raise the limit (`ulimit -n`, \
     `LimitNOFILE`) to {needed}"
)]
pub(crate) struct OverLimit {
    max_connections: NonZeroUsize,
    needed: usize,
    limit: usize,
    /// What the limit leaves to `max_connections`: 0 when it does not cover [`RESERVED`].
    room: usize,
}

/// Whether `max_connections` and [`RESERVED`] fit under `soft`, the soft limit on open files of the process, `None`
/// when it has none (`RLIM_INFINITY`).
pub(crate) fn fit(soft: Option<u64>, max_connections: NonZeroUsize) -> Result<(), OverLimit> {
    let Some(soft) = soft else {
        return Ok(());
    };
    // A limit past `usize` is past anything `max_connections` can ask for.
    let limit = usize::try_from(soft).unwrap_or(usize::MAX);
    let needed = max_connections.get().saturating_add(RESERVED);
    if needed <= limit {
        return Ok(());
    }
    Err(OverLimit {
        max_connections,
        needed,
        limit,
        room: limit.saturating_sub(RESERVED),
    })
}

/// The soft limit on open files of the process (`RLIMIT_NOFILE`), `None` when it has none.
///
/// The agent reads it and does not raise it to the hard limit: the limit is the operator's (D223).
pub(crate) fn soft_limit() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Nofile).current
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use foulwaf_runtime::ConfigFile;

    use super::{OverLimit, RESERVED, fit, soft_limit};

    fn connections(count: usize) -> NonZeroUsize {
        NonZeroUsize::new(count).unwrap()
    }

    /// The reserve is the ops port's 128 connections (D106) and 64: a change of either is a change of D223.
    #[test]
    fn the_reserve_is_the_ops_connections_and_64() {
        assert_eq!(RESERVED, 192);
    }

    #[test]
    fn max_connections_fits_up_to_the_limit_less_the_reserve() {
        assert_eq!(fit(Some(1024), connections(832)), Ok(()));
        assert_eq!(
            fit(Some(1024), connections(833)),
            Err(OverLimit {
                max_connections: connections(833),
                needed: 1025,
                limit: 1024,
                room: 832,
            })
        );
        assert_eq!(fit(Some(193), connections(1)), Ok(()));
        assert!(fit(Some(192), connections(1)).is_err());
    }

    /// The default config starts under the usual soft limit, 1,024, which the image and the examples leave as it is.
    #[test]
    fn the_default_max_connections_fits_a_limit_of_1024() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("foulwaf.yaml");
        std::fs::write(
            &path,
            "bind: 127.0.0.1:9000\ndefault_application: main\napplications:\n  - name: main\n    directives: ''\n",
        )
        .unwrap();
        let file = ConfigFile::read(&path).unwrap();
        assert_eq!(fit(Some(1024), file.config().max_connections), Ok(()));
    }

    #[test]
    fn no_limit_fits_any_max_connections() {
        assert_eq!(fit(None, connections(usize::MAX)), Ok(()));
    }

    /// A count the reserve overflows is over every limit, not wrapped under one; a limit of `u64::MAX`, which is not
    /// `RLIM_INFINITY` everywhere, is one `max_connections` at its own maximum fits.
    #[test]
    fn the_sum_and_the_limit_saturate() {
        let error = fit(Some(1024), connections(usize::MAX)).unwrap_err();
        assert_eq!(error.needed, usize::MAX);
        assert_eq!(fit(Some(u64::MAX), connections(65_535)), Ok(()));
        assert_eq!(
            fit(Some(u64::MAX), connections(usize::MAX - RESERVED)),
            Ok(())
        );
    }

    #[test]
    fn the_error_names_both_numbers_and_both_remedies() {
        assert_eq!(
            fit(Some(1024), connections(900)).unwrap_err().to_string(),
            "`max_connections` 900 needs 1092 open files, 192 of them for the rest of the agent, and the limit is \
             1024: lower `max_connections` (the limit leaves it 832) or raise the limit (`ulimit -n`, `LimitNOFILE`) \
             to 1092"
        );
    }

    /// A limit under the reserve leaves `max_connections` nothing: the message says 0, not a wrapped number.
    #[test]
    fn a_limit_under_the_reserve_leaves_no_room() {
        let error = fit(Some(64), connections(1)).unwrap_err();
        assert_eq!((error.needed, error.limit, error.room), (193, 64, 0));
    }

    /// The process that runs the tests has a limit, or none, and three standard streams under it.
    #[test]
    fn the_soft_limit_of_this_process_is_read() {
        assert!(soft_limit().is_none_or(|limit| limit >= 3));
    }
}
