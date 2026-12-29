// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! mimalloc's purge delay (D202): the agent hands freed memory back to the kernel at once, where mimalloc waits 1000 ms.
//!
//! mimalloc reads `MIMALLOC_PURGE_DELAY` before `main` and `libmimalloc-sys` has no build-time default for it, so the
//! default is set at the start of `main`. D202 holds the reasons, the measurements and the other routes.

use libmimalloc_sys::{mi_option_set_default, mi_option_t};

/// `mi_option_purge_delay`, in mimalloc's `include/mimalloc.h`, after `mi_option_deprecated_eager_commit_delay` (14).
/// `libmimalloc-sys` 0.1.49 exports no constant for it in its v3 build; the tests read the option back, so a bump of
/// the crate that moves it fails them.
const PURGE_DELAY: mi_option_t = 15;

/// Sets mimalloc's default purge delay to 0, which a valid `MIMALLOC_PURGE_DELAY` in the environment overrides.
///
/// # Safety
///
/// No other thread may run while this does: `mi_option_set_default` writes one entry of mimalloc's option table
/// without a lock, and the threads of the process read it when they allocate. Call it first in `main`, before the
/// agent starts a thread.
#[expect(
    unsafe_code,
    reason = "mimalloc's option API is C, and the crate has no safe wrapper (D202)"
)]
pub(crate) unsafe fn purge_at_once() {
    // SAFETY: the caller has the process to itself. The option table was initialised before `main`, and the function
    // leaves an option alone that the environment set, and does nothing for an index out of its range.
    unsafe { mi_option_set_default(PURGE_DELAY, 0) };
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use libmimalloc_sys::mi_option_get;

    use super::{PURGE_DELAY, purge_at_once};

    /// The test the others run again in a process of its own, with the environment they choose: mimalloc reads it
    /// before `main`, and a test cannot set it (`set_var` is `unsafe`).
    #[test]
    #[ignore = "run by the tests below, in a process with the environment they set"]
    #[expect(
        unsafe_code,
        reason = "calls and reads mimalloc's option API, to show what `purge_at_once` left (D202)"
    )]
    fn print_the_purge_delay() {
        // SAFETY: the process runs this one test. libtest's main thread only waits for the test's thread, which
        // allocates alone, so nothing reads or writes the option table meanwhile.
        unsafe { purge_at_once() };
        // SAFETY: `mi_option_get` reads one entry of the table, and no thread writes it.
        let delay = unsafe { mi_option_get(PURGE_DELAY) };
        println!("purge_delay={delay}");
    }

    /// The `purge_delay` that `print_the_purge_delay` prints in a process whose `MIMALLOC_PURGE_DELAY` is `env`.
    fn purge_delay_with(env: Option<&str>) -> String {
        let mut command =
            Command::new(std::env::current_exe().expect("the path of the test binary"));
        command
            .args([
                "--ignored",
                "--exact",
                "--nocapture",
                "purge::tests::print_the_purge_delay",
            ])
            .env_remove("MIMALLOC_PURGE_DELAY");
        if let Some(value) = env {
            command.env("MIMALLOC_PURGE_DELAY", value);
        }
        let output = command.output().expect("run the test binary");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .find_map(|line| line.strip_prefix("purge_delay="))
            .expect("the delay in the output")
            .to_owned()
    }

    #[test]
    fn the_purge_delay_is_0_without_an_environment_variable() {
        assert_eq!(purge_delay_with(None), "0");
    }

    #[test]
    fn the_environment_variable_wins_over_the_default() {
        assert_eq!(purge_delay_with(Some("1000")), "1000");
        assert_eq!(purge_delay_with(Some("777")), "777");
    }
}
