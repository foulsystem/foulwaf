// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The command line (D83, D106): `--config <file>`, `--check`, `--version`, `--help`. Hand-rolled, as the whole
//! surface is four flags; coraza-spoa's own are seven (`381ab07 main.go:43-49`), of which this binary takes
//! `--config` alone (D106).

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use thiserror::Error;

/// The usage text, printed by `--help` and after a usage error.
pub(crate) const USAGE: &str = "\
Usage: foulwaf-spoa --config <file> [--check]
       foulwaf-spoa --version | --help

  --config <file>  the YAML config file (required to run or to check)
  --check          load and compile the config, print its warnings and errors, exit 0 or 1; serve nothing
  --version, -V    print the version
  --help, -h       print this text
";

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    /// Serve until SIGTERM or SIGINT.
    Run { config: PathBuf },
    /// `--check`: validate the config and exit.
    Check { config: PathBuf },
    /// `--version`.
    Version,
    /// `--help`.
    Help,
}

/// A command line that asks for nothing the binary does.
#[derive(Debug, Error, PartialEq, Eq)]
pub(crate) enum UsageError {
    /// An argument that is not one of the flags.
    #[error("unknown argument `{0}`")]
    Unknown(String),
    /// `--config` is the last argument, or `--config=` is empty.
    #[error("`--config` needs a file")]
    MissingValue,
    /// `--config` given more than once.
    #[error("`--config` given twice")]
    Repeated,
    /// Neither `--config` nor a flag that needs none.
    #[error("`--config <file>` is required")]
    NoConfig,
}

/// Reads `args`, the arguments after the program's name. `--version` and `--help` win over everything else, as
/// they do in most tools, so that `foulwaf-spoa --help --bogus` still helps: the first usage error is kept until the
/// whole line has been read.
///
/// # Errors
///
/// The first [`UsageError`], for anything the four flags do not allow.
pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, UsageError> {
    let mut config: Option<PathBuf> = None;
    let (mut check, mut version, mut help) = (false, false, false);
    let mut first_error = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let read = match arg.to_str() {
            Some("--check") => {
                check = true;
                Ok(())
            }
            Some("--version" | "-V") => {
                version = true;
                Ok(())
            }
            Some("--help" | "-h") => {
                help = true;
                Ok(())
            }
            Some("--config") => args
                .next()
                .ok_or(UsageError::MissingValue)
                .and_then(|value| set_config(&mut config, value)),
            _ => match arg.as_bytes().strip_prefix(b"--config=") {
                Some(value) => set_config(&mut config, OsStr::from_bytes(value).to_owned()),
                None => Err(UsageError::Unknown(arg.to_string_lossy().into_owned())),
            },
        };
        if let Err(error) = read {
            first_error.get_or_insert(error);
        }
    }
    if help {
        return Ok(Command::Help);
    }
    if version {
        return Ok(Command::Version);
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    let config = config.ok_or(UsageError::NoConfig)?;
    Ok(if check {
        Command::Check { config }
    } else {
        Command::Run { config }
    })
}

fn set_config(config: &mut Option<PathBuf>, value: OsString) -> Result<(), UsageError> {
    if value.is_empty() {
        return Err(UsageError::MissingValue);
    }
    if config.replace(PathBuf::from(value)).is_some() {
        return Err(UsageError::Repeated);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
