// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The oracle process: building, spawning and talking to it.

use crate::protocol::{
    BodyOutcome, BodyRequest, ErrorKind, ErrorReply, InjectionAnswers, IpMatchReply, Score,
    ScoreRequest, TransformReply, b64,
};
use serde_json::Value;
use std::env;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

/// The environment variable naming a prebuilt oracle binary, which skips `go build`.
pub const ORACLE_BIN_ENV: &str = "FOULWAF_ORACLE_BIN";

/// The environment variable naming the CRS directory score mode loads (`oracle/README.md`).
pub const CRS_DIR_ENV: &str = "FOULWAF_CRS_DIR";

/// What went wrong talking to the oracle.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `go build` of the oracle failed.
    #[error("go build of the oracle failed ({status}): {stderr}")]
    Build {
        /// The exit status of `go build`.
        status: std::process::ExitStatus,
        /// What `go build` printed on stderr.
        stderr: String,
    },
    /// There is no way to get an oracle where one is required.
    #[error("{0}")]
    Unavailable(String),
    /// The pipe to the oracle process failed.
    #[error("oracle I/O: {0}")]
    Io(#[from] io::Error),
    /// The oracle closed its output without answering.
    #[error("the oracle exited without answering")]
    Closed,
    /// A reply line is not what the protocol says.
    #[error("malformed oracle reply {line:?}: {source}")]
    Reply {
        /// The reply line.
        line: String,
        /// Why it does not parse.
        source: serde_json::Error,
    },
    /// The oracle answered with an error.
    #[error("oracle error ({kind:?}): {message}")]
    Oracle {
        /// The class of the error.
        kind: ErrorKind,
        /// The oracle's message.
        message: String,
    },
}

/// A running oracle process, speaking the protocol in lockstep: one request line, one reply line.
#[derive(Debug)]
pub struct Oracle {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    crs: bool,
}

impl Oracle {
    fn spawn(binary: &Path, crs_dir: Option<&Path>) -> Result<Self, io::Error> {
        let mut command = Command::new(binary);
        command.env_remove(CRS_DIR_ENV);
        if let Some(dir) = crs_dir {
            command.env(CRS_DIR_ENV, dir);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(io::Error::other("the oracle's pipes are missing"));
        };
        Ok(Self {
            child,
            stdin: BufWriter::new(stdin),
            stdout: BufReader::new(stdout),
            crs: crs_dir.is_some(),
        })
    }

    /// Whether `score` has a CRS directory to load.
    #[must_use]
    pub fn has_crs(&self) -> bool {
        self.crs
    }

    /// Coraza's transformation `name` applied to `input`.
    ///
    /// # Errors
    ///
    /// When the oracle fails or rejects the request, for instance an unknown transformation.
    pub fn transform(&mut self, name: &str, input: &[u8]) -> Result<Vec<u8>, Error> {
        let reply = self.round_trip(
            &serde_json::json!({ "op": "transform", "name": name, "input": b64(input) }),
        )?;
        Ok(parse::<TransformReply>(&reply)?.output)
    }

    /// Coraza's score of `request` under the CRS.
    ///
    /// # Errors
    ///
    /// When the oracle fails or rejects the request. [`ErrorKind::Excluded`] marks a request left out of the
    /// comparison by design (D35); [`ErrorKind::NotConfigured`] means [`Oracle::has_crs`] is false.
    pub fn score(&mut self, request: &ScoreRequest) -> Result<Score, Error> {
        let reply = self.round_trip(&request.to_value())?;
        parse(&reply)
    }

    /// What Coraza's body intake and processors make of `request`, without CRS.
    ///
    /// # Errors
    ///
    /// When the oracle fails or rejects the request.
    pub fn body(&mut self, request: &BodyRequest) -> Result<BodyOutcome, Error> {
        let reply = self.round_trip(&request.to_value())?;
        parse(&reply)
    }

    /// What Coraza's `@detectSQLi` and `@detectXSS`, and C libinjection, say of each of `inputs`.
    ///
    /// # Errors
    ///
    /// When the oracle fails or rejects the request.
    pub fn injection<T: AsRef<[u8]>>(&mut self, inputs: &[T]) -> Result<InjectionAnswers, Error> {
        let inputs: Vec<String> = inputs.iter().map(|input| b64(input.as_ref())).collect();
        let reply = self.round_trip(&serde_json::json!({ "op": "injection", "inputs": inputs }))?;
        parse(&reply)
    }

    /// Whether Coraza's `SecRule ARGS_GET:x "[!]@ipMatch <argument>"` matches each of `inputs`.
    ///
    /// The argument is what follows the operator name, exactly as a rule has it, so it holds no quote, backslash or
    /// line break (`bad_request` otherwise).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Load`] when Coraza refuses the argument; otherwise when the oracle fails or rejects the request.
    pub fn ip_match<T: AsRef<[u8]>>(
        &mut self,
        argument: &[u8],
        negated: bool,
        inputs: &[T],
    ) -> Result<Vec<bool>, Error> {
        let inputs: Vec<String> = inputs.iter().map(|input| b64(input.as_ref())).collect();
        let reply = self.round_trip(&serde_json::json!({
            "op": "ipmatch", "argument": b64(argument), "negated": negated, "inputs": inputs,
        }))?;
        Ok(parse::<IpMatchReply>(&reply)?.matches)
    }

    /// Sends one request line and reads its reply line, turning an error reply into [`Error::Oracle`].
    fn round_trip(&mut self, request: &Value) -> Result<String, Error> {
        serde_json::to_writer(&mut self.stdin, request).map_err(io::Error::from)?;
        self.stdin.write_all(b"\n")?;
        self.stdin.flush()?;
        let mut line = String::new();
        if self.stdout.read_line(&mut line)? == 0 {
            return Err(Error::Closed);
        }
        if let Ok(ErrorReply { error, kind }) = serde_json::from_str(&line) {
            return Err(Error::Oracle {
                kind,
                message: error,
            });
        }
        Ok(line)
    }
}

impl Drop for Oracle {
    fn drop(&mut self) {
        // Best effort: the process may have exited already.
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

fn parse<T: serde::de::DeserializeOwned>(line: &str) -> Result<T, Error> {
    serde_json::from_str(line).map_err(|source| Error::Reply {
        line: line.trim_end().to_owned(),
        source,
    })
}

/// Whether the `CI` environment variable is set: a missing oracle, or a missing corpus, then fails instead of
/// skipping.
#[must_use]
pub fn in_ci() -> bool {
    env::var_os("CI").is_some_and(|value| !value.is_empty())
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn go_available() -> bool {
    Command::new("go")
        .arg("version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

/// The CRS directory: `FOULWAF_CRS_DIR`, else `third_party/coreruleset` when it holds a CRS.
fn crs_dir() -> Option<PathBuf> {
    let holds_crs = |dir: &Path| dir.join("crs-setup.conf.example").is_file();
    if let Some(dir) = env::var_os(CRS_DIR_ENV).filter(|dir| !dir.is_empty()) {
        return Some(PathBuf::from(dir));
    }
    Some(workspace_root().join("third_party/coreruleset")).filter(|dir| holds_crs(dir))
}

/// Builds the oracle into `<target dir>/oracle/` and spawns it.
///
/// The binary stays where it is: a macOS process whose executable is deleted can be killed when it pages in code.
fn build_and_spawn(crs: Option<&Path>) -> Result<Oracle, Error> {
    // A relative CARGO_TARGET_DIR (`just careful`'s `target/careful`) is the workspace root's, where cargo runs; `join`
    // keeps an absolute one as it is.
    let target = workspace_root().join(
        env::var_os("CARGO_TARGET_DIR")
            .filter(|dir| !dir.is_empty())
            .map_or_else(|| PathBuf::from("target"), PathBuf::from),
    );
    let dir = target.join("oracle");
    std::fs::create_dir_all(&dir)?;
    let binary = dir.join("oracle");
    let output = Command::new("go")
        .args(["build", "-o"])
        .arg(&binary)
        .arg(".")
        .current_dir(workspace_root().join("oracle"))
        .output()?;
    if !output.status.success() {
        return Err(Error::Build {
            status: output.status,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        });
    }
    Ok(Oracle::spawn(&binary, crs)?)
}

/// `None` when Go and a prebuilt binary are both absent outside CI.
fn start() -> Result<Option<Mutex<Oracle>>, Error> {
    let crs = crs_dir();
    if let Some(binary) = env::var_os(ORACLE_BIN_ENV).filter(|binary| !binary.is_empty()) {
        return Ok(Some(Mutex::new(Oracle::spawn(
            Path::new(&binary),
            crs.as_deref(),
        )?)));
    }
    if !go_available() {
        if in_ci() {
            return Err(Error::Unavailable(format!(
                "Go is not installed and CI is set: the oracle is required (or set {ORACLE_BIN_ENV})"
            )));
        }
        return Ok(None);
    }
    Ok(Some(Mutex::new(build_and_spawn(crs.as_deref())?)))
}

static SHARED: LazyLock<Result<Option<Mutex<Oracle>>, Error>> = LazyLock::new(start);

/// The oracle of this test process, built and spawned on first use; tests serialise on it.
///
/// Returns `None`, after a message on stderr, when Go is not installed and `CI` is not set: the caller skips.
///
/// # Panics
///
/// When the oracle cannot be built or started, or when it is absent in CI.
pub fn shared() -> Option<MutexGuard<'static, Oracle>> {
    match &*SHARED {
        Ok(Some(oracle)) => Some(oracle.lock().unwrap_or_else(PoisonError::into_inner)),
        Ok(None) => {
            eprintln!("skipped: Go is not installed (set {ORACLE_BIN_ENV} to a prebuilt oracle)");
            None
        }
        Err(error) => crate::fail(&format!("the oracle is unavailable: {error}")),
    }
}
