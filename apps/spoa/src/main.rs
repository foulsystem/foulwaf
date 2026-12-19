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

/// Keeps transparent huge pages off for the process (D47) unless `MIMALLOC_ALLOW_THP` is in the environment.
///
/// Ported from speculaire `apps/speculaire/src/main.rs` at 397c06bd (D24). Best effort: a kernel without the
/// `prctl` option leaves the default, which only costs memory.
#[cfg(target_os = "linux")]
fn huge_pages_off() {
    let allowed =
        std::env::vars_os().any(|(name, _)| name.eq_ignore_ascii_case("MIMALLOC_ALLOW_THP"));
    if !allowed {
        let _ = rustix::thread::disable_transparent_huge_pages(true);
    }
}

fn main() -> ExitCode {
    #[cfg(target_os = "linux")]
    huge_pages_off();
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
