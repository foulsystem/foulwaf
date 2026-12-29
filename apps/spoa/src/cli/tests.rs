// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The command line's grammar.

use super::*;

fn parse_all(args: &[&str]) -> Result<Command, UsageError> {
    parse(args.iter().map(OsString::from))
}

fn config(path: &str) -> PathBuf {
    PathBuf::from(path)
}

#[test]
fn config_alone_runs() {
    assert_eq!(
        parse_all(&["--config", "a.yaml"]),
        Ok(Command::Run {
            config: config("a.yaml")
        })
    );
}

#[test]
fn config_with_an_equals_sign_is_the_same_as_with_a_space() {
    assert_eq!(
        parse_all(&["--config=a.yaml"]),
        parse_all(&["--config", "a.yaml"])
    );
}

#[test]
fn check_with_config_checks_in_either_order() {
    let checked = Ok(Command::Check {
        config: config("a.yaml"),
    });
    assert_eq!(parse_all(&["--check", "--config", "a.yaml"]), checked);
    assert_eq!(parse_all(&["--config", "a.yaml", "--check"]), checked);
}

#[test]
fn version_and_help_need_no_config_and_help_wins() {
    assert_eq!(parse_all(&["--version"]), Ok(Command::Version));
    assert_eq!(parse_all(&["-V"]), Ok(Command::Version));
    assert_eq!(parse_all(&["--help"]), Ok(Command::Help));
    assert_eq!(parse_all(&["-h"]), Ok(Command::Help));
    assert_eq!(parse_all(&["--version", "--help"]), Ok(Command::Help));
    assert_eq!(parse_all(&["--help", "--version"]), Ok(Command::Help));
    assert_eq!(
        parse_all(&["--config", "a.yaml", "--version"]),
        Ok(Command::Version)
    );
}

#[test]
fn no_config_is_an_error_even_with_check() {
    assert_eq!(parse_all(&[]), Err(UsageError::NoConfig));
    assert_eq!(parse_all(&["--check"]), Err(UsageError::NoConfig));
}

#[test]
fn config_without_a_file_is_an_error() {
    assert_eq!(parse_all(&["--config"]), Err(UsageError::MissingValue));
    assert_eq!(parse_all(&["--config="]), Err(UsageError::MissingValue));
    assert_eq!(parse_all(&["--config", ""]), Err(UsageError::MissingValue));
}

#[test]
fn config_given_twice_is_an_error() {
    assert_eq!(
        parse_all(&["--config", "a.yaml", "--config=b.yaml"]),
        Err(UsageError::Repeated)
    );
}

#[test]
fn an_unknown_argument_is_an_error_that_names_it() {
    let error = parse_all(&["--config", "a.yaml", "--bogus"]).expect_err("unknown");
    assert_eq!(error, UsageError::Unknown("--bogus".to_owned()));
    assert!(error.to_string().contains("--bogus"));
    assert_eq!(
        parse_all(&["a.yaml"]),
        Err(UsageError::Unknown("a.yaml".to_owned()))
    );
}

#[cfg(unix)]
#[test]
fn an_argument_that_is_not_utf8_is_unknown_not_a_panic() {
    use std::os::unix::ffi::OsStringExt;
    let bad = OsString::from_vec(vec![0x66, 0xff]);
    assert!(matches!(parse([bad]), Err(UsageError::Unknown(_))));
}

#[test]
fn the_usage_names_every_flag() {
    for flag in ["--config", "--check", "--version", "--help"] {
        assert!(USAGE.contains(flag), "{flag}");
    }
}

#[test]
fn help_and_version_win_over_a_usage_error_anywhere_on_the_line() {
    assert_eq!(parse_all(&["--help", "--bogus"]), Ok(Command::Help));
    assert_eq!(parse_all(&["--bogus", "--help"]), Ok(Command::Help));
    assert_eq!(parse_all(&["--version", "--config"]), Ok(Command::Version));
    assert_eq!(
        parse_all(&["--config", "a", "--config", "b", "-V"]),
        Ok(Command::Version)
    );
}

#[test]
fn the_first_usage_error_is_the_one_reported() {
    assert_eq!(
        parse_all(&["--bogus", "--config", "a", "--config", "b"]),
        Err(UsageError::Unknown("--bogus".to_owned()))
    );
    assert_eq!(
        parse_all(&["--config", "a", "--config", "b", "--bogus"]),
        Err(UsageError::Repeated)
    );
}

#[test]
fn the_equals_prefix_is_stripped_once() {
    assert_eq!(
        parse_all(&["--config=--config=x"]),
        Ok(Command::Run {
            config: config("--config=x")
        })
    );
}

#[test]
fn a_config_path_that_is_not_utf8_is_taken_with_an_equals_sign_as_with_a_space() {
    use std::os::unix::ffi::OsStringExt;
    let path = vec![0x61, 0xff];
    let mut joined = b"--config=".to_vec();
    joined.extend(&path);
    let expected = Ok(Command::Run {
        config: PathBuf::from(OsString::from_vec(path.clone())),
    });
    assert_eq!(parse([OsString::from_vec(joined)]), expected);
    assert_eq!(
        parse([OsString::from("--config"), OsString::from_vec(path)]),
        expected
    );
}
