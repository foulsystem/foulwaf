//! The conformance runner: runs the CRS regression tests through the engine in process and applies the skip list (D21).
//!
//! This stub prints its version and exits: 0 on success or a closed stdout, 2 on any other error.

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        // Rust ignores SIGPIPE, so `foulwaf-conformance | head` surfaces as an error: exit quietly, as C tools do.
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
