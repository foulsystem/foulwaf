//! The HAProxy SPOA integration: translates the coraza-spoa wire contract (D15) into runtime calls.
//!
//! It holds no runtime logic (D29); this stub prints its version and exits: 0 on success or a closed stdout, 2 on
//! any other error.

use std::io::{self, Write};
use std::process::ExitCode;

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
    #[cfg(target_os = "linux")]
    huge_pages_off(std::env::vars_os());
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        // Rust ignores SIGPIPE, so `foulwaf-spoa | head` surfaces as an error: exit quietly, as C tools do.
        Err(err) if err.kind() == io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(2)
        }
    }
}

/// Prints the version. `writeln!` returns a broken pipe where `println!` would panic.
fn run() -> io::Result<()> {
    writeln!(
        io::stdout().lock(),
        "{} {}",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION")
    )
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
