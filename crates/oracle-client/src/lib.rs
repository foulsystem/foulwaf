// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Test support: a client of the Go oracle (`oracle/`) for the differential tests (D21, D22).
//!
//! The oracle wraps Coraza and the CRS behind a newline-delimited JSON protocol (`oracle/README.md`). This crate
//! builds the oracle with `go build`, or takes a prebuilt binary from [`ORACLE_BIN_ENV`], spawns it once per test
//! process and offers [`assert_transform_parity`] and [`assert_score_parity`].
//!
//! It is a dev-dependency only: the engine never depends on it (D25).
//!
//! Without Go, the helpers skip with a message on stderr. When the `CI` environment variable is set, a missing
//! oracle fails instead (plan M0.9: degrade locally, never skip in CI).

#![forbid(unsafe_code)]

mod oracle;
mod protocol;

pub use oracle::{CRS_DIR_ENV, Error, ORACLE_BIN_ENV, Oracle, in_ci, shared};
pub use protocol::{
    BodyOutcome, BodyRequest, ErrorKind, Injection, InjectionAnswers, Interruption, LimitAction,
    Score, ScoreRequest,
};

/// Panics with `message`: the one way a failed parity check fails a test.
#[expect(
    clippy::panic,
    reason = "a failed check must fail the test that called it"
)]
fn fail(message: &str) -> ! {
    panic!("{message}")
}

/// Asserts that `ours`, the output of our transformation `name` on `input`, is Coraza's output.
///
/// Skips when the oracle is unavailable locally.
///
/// # Panics
///
/// When the outputs differ, when Coraza has no transformation `name`, or when the oracle is unavailable in CI.
pub fn assert_transform_parity(name: &str, input: &[u8], ours: &[u8]) {
    let Some(mut oracle) = shared() else { return };
    let theirs = match oracle.transform(name, input) {
        Ok(theirs) => theirs,
        Err(error) => fail(&format!("oracle transform {name:?} on {input:?}: {error}")),
    };
    drop(oracle);
    assert_eq!(
        ours,
        theirs.as_slice(),
        "transformation {name:?} on {input:?} differs from Coraza"
    );
}

/// Asserts that `ours`, our score of `request`, is Coraza's score under the CRS.
///
/// Skips when the oracle or the CRS is unavailable locally, and when the oracle leaves the request out of the
/// comparison (a truncated JSON body, D35).
///
/// # Panics
///
/// When the scores differ, or when the oracle or the CRS is unavailable in CI.
pub fn assert_score_parity(request: &ScoreRequest, ours: &Score) {
    let Some(mut oracle) = shared() else { return };
    if !oracle.has_crs() {
        if in_ci() {
            fail("no CRS directory: set FOULWAF_CRS_DIR or add third_party/coreruleset");
        }
        eprintln!("skipped: no CRS directory (set FOULWAF_CRS_DIR)");
        return;
    }
    let theirs = match oracle.score(request) {
        Ok(theirs) => theirs,
        Err(Error::Oracle {
            kind: ErrorKind::Excluded,
            message,
        }) => {
            eprintln!("skipped: {message}");
            return;
        }
        Err(error) => fail(&format!("oracle score of {request:?}: {error}")),
    };
    drop(oracle);
    assert_eq!(
        ours, &theirs,
        "score of {request:?} differs from Coraza (left: ours)"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lowercase_parity_end_to_end() {
        // Coraza lowercases the ASCII letters only and keeps every other byte, invalid UTF-8 included.
        let input = b"AbC-\xC3\x89\xFF";
        assert_transform_parity("lowercase", input, &input.to_ascii_lowercase());
    }

    #[test]
    fn every_byte_round_trips_through_none() {
        let Some(mut oracle) = shared() else { return };
        let all: Vec<u8> = (0..=u8::MAX).collect();
        assert_eq!(oracle.transform("none", &all).unwrap_or_default(), all);
    }

    #[test]
    fn unknown_transformation_is_reported() {
        let Some(mut oracle) = shared() else { return };
        let error = oracle.transform("nosuchtransformation", b"x").err();
        assert!(
            matches!(
                error,
                Some(Error::Oracle {
                    kind: ErrorKind::UnknownTransformation,
                    ..
                })
            ),
            "{error:?}"
        );
    }

    #[test]
    fn truncated_json_is_excluded() {
        let Some(mut oracle) = shared() else { return };
        let request = ScoreRequest {
            method: b"POST".to_vec(),
            uri: b"/".to_vec(),
            headers: vec![(b"Content-Type".to_vec(), b"application/json".to_vec())],
            body: br#"{"a":"#.to_vec(),
            truncated: true,
            ..ScoreRequest::default()
        };
        let error = oracle.score(&request).err();
        assert!(
            matches!(
                error,
                Some(Error::Oracle {
                    kind: ErrorKind::Excluded,
                    ..
                })
            ),
            "{error:?}"
        );
    }

    #[test]
    fn score_of_a_sqli_request_with_raw_header_bytes() {
        let Some(mut oracle) = shared() else { return };
        if !oracle.has_crs() {
            if in_ci() {
                fail("no CRS directory: set FOULWAF_CRS_DIR or add third_party/coreruleset");
            }
            eprintln!("skipped: no CRS directory");
            return;
        }
        let request = ScoreRequest {
            method: b"GET".to_vec(),
            uri: b"/?q=1%27%20or%20%271%27%3D%271".to_vec(),
            headers: vec![
                (b"Host".to_vec(), b"localhost".to_vec()),
                (b"X-Raw".to_vec(), b"\xff\xfe".to_vec()),
            ],
            body: Vec::new(),
            truncated: false,
            ..ScoreRequest::default()
        };
        let score = match oracle.score(&request) {
            Ok(score) => score,
            Err(error) => fail(&format!("oracle score of {request:?}: {error}")),
        };
        assert!(score.inbound_score > 0, "{score:?}");
    }
}
