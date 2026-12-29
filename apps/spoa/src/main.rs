// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The binary of the HAProxy SPOA integration; the contract's code is in the library (D29).
//!
//! Exit status: 0 on success or a closed stdout, 1 when a check or a run fails, 2 on a usage error (D83, D106).

use std::io::{self, Write};
use std::process::ExitCode;

use crate::cli::Command;

mod app;
mod cli;
mod descriptors;
mod logging;
mod otlp;
// With the allocator whose option it sets (D202).
#[cfg(target_env = "musl")]
mod purge;
#[cfg(test)]
mod scraped;
// The runtime's log capture, compiled here: it is private to the runtime's tests.
#[cfg(test)]
#[path = "../../../crates/runtime/src/testlog.rs"]
mod testlog;

/// The allocator of the musl release build (D47); other targets keep the system one.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOC: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Keeps transparent huge pages off for the process (D47) unless `MIMALLOC_ALLOW_THP` is in `vars`, the environment.
///
/// Ported from speculaire `apps/speculaire/src/main.rs` at 397c06bd (D24). Best effort: a kernel without the
/// `prctl` option leaves the default, which only costs memory.
#[cfg(target_os = "linux")]
fn huge_pages_off(mut vars: impl Iterator<Item = (std::ffi::OsString, std::ffi::OsString)>) {
    let allowed = vars.any(|(name, _)| name.eq_ignore_ascii_case("MIMALLOC_ALLOW_THP"));
    if !allowed {
        let _ = rustix::thread::disable_transparent_huge_pages(true);
    }
}

fn main() -> ExitCode {
    #[cfg(target_env = "musl")]
    #[expect(
        unsafe_code,
        reason = "the one call of `purge_at_once`, whose contract is below (D202)"
    )]
    {
        // SAFETY: this is the first statement of `main`. The process has one thread: the runtime of the OS has none,
        // no other constructor of the binary starts one, and the agent's threads (tokio, the evaluation pool, the
        // logs) start after the command line is parsed.
        unsafe { purge::purge_at_once() };
    }
    #[cfg(target_os = "linux")]
    huge_pages_off(std::env::vars_os());
    match cli::parse(std::env::args_os().skip(1)) {
        Ok(command) => finish(execute(command)),
        Err(error) => {
            eprintln!("error: {error}\n\n{}", cli::USAGE);
            ExitCode::from(2)
        }
    }
}

/// Runs what the command line asked for. `writeln!` returns a broken pipe where `println!` would panic.
fn execute(command: Command) -> anyhow::Result<()> {
    match command {
        Command::Help => Ok(io::stdout().lock().write_all(cli::USAGE.as_bytes())?),
        Command::Version => Ok(writeln!(
            io::stdout().lock(),
            "{} {}",
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION")
        )?),
        Command::Check { config } => {
            app::check(&config, &mut io::stdout().lock(), &mut io::stderr().lock())
        }
        Command::Run { config } => app::run(&config),
    }
}

/// The exit status of `result`: 0, or 1 with the error and its causes on stderr.
fn finish(result: anyhow::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // Rust ignores SIGPIPE, so `foulwaf-spoa --help | head` surfaces as an error: exit quietly, as C tools do.
        Err(error) if is_broken_pipe(&error) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn is_broken_pipe(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|error| error.kind() == io::ErrorKind::BrokenPipe)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::ffi::OsString;

    use rustix::thread::{disable_transparent_huge_pages, transparent_huge_pages_are_disabled};

    use super::huge_pages_off;

    /// D47: the flag is the process's, so both cases run in one test, each from the flag cleared.
    #[test]
    fn huge_pages_are_off_unless_mimalloc_allow_thp_is_set() {
        disable_transparent_huge_pages(false).expect("clear the flag");
        huge_pages_off(std::iter::empty());
        assert!(transparent_huge_pages_are_disabled().expect("read the flag"));

        disable_transparent_huge_pages(false).expect("clear the flag");
        let allowed = (OsString::from("mimalloc_allow_thp"), OsString::new());
        huge_pages_off(std::iter::once(allowed));
        assert!(!transparent_huge_pages_are_disabled().expect("read the flag"));
    }
}

#[cfg(test)]
mod finish_tests {
    use std::io;
    use std::process::ExitCode;

    use super::{finish, is_broken_pipe};

    fn failure() -> anyhow::Error {
        anyhow::anyhow!("a failure")
    }

    #[test]
    fn a_broken_pipe_is_found_through_the_context_around_it() {
        let broken = anyhow::Error::from(io::Error::from(io::ErrorKind::BrokenPipe));
        assert!(is_broken_pipe(&broken));
        assert!(is_broken_pipe(&broken.context("writing the usage")));
    }

    #[test]
    fn any_other_error_is_not_a_broken_pipe() {
        assert!(!is_broken_pipe(
            &io::Error::from(io::ErrorKind::NotFound).into()
        ));
        assert!(!is_broken_pipe(&failure()));
    }

    #[test]
    fn finish_exits_0_on_success_and_on_a_broken_pipe_and_1_otherwise() {
        // `ExitCode` has no `PartialEq`: its `Debug` carries the status.
        let status = |result| format!("{:?}", finish(result));
        let broken = io::Error::from(io::ErrorKind::BrokenPipe).into();
        assert_eq!(status(Ok(())), format!("{:?}", ExitCode::SUCCESS));
        assert_eq!(status(Err(broken)), format!("{:?}", ExitCode::SUCCESS));
        assert_eq!(status(Err(failure())), format!("{:?}", ExitCode::FAILURE));
    }
}
