// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! CRS sampling on the request's id (D228).
//!
//! Rule 901410 hashes `UNIQUE_ID` (`t:sha1,t:hexEncode`) and keeps the first two decimal digits of the hash as
//! `TX:sampling_rnd100`; rule 901450 removes every CRS rule from a request whose number is not under
//! `tx.sampling_percentage` (`coreruleset v4.32.0:rules/REQUEST-901-INITIALIZATION.conf:586-619`). Coraza sets
//! `UNIQUE_ID` to the transaction's id (`coraza v3.9.0:internal/corazawaf/waf.go:309`), which coraza-spoa takes from
//! HAProxy (`coraza-spoa v0.9.1+15:internal/application.go:169`); the engine takes it from its caller.
//!
//! The ids are the ones the agent makes when HAProxy sends none, `connection-stream-frame` (D100).

use std::sync::OnceLock;

use foulwaf_engine::{Program, UniqueId};
use foulwaf_oracle_client::ScoreRequest;

use super::place::Request;
use super::{OVERRIDES, answer, ask, compile, ours, program, ready};

const PERCENTAGE: u8 = 50;

/// Rule 900400 of `crs-setup.conf.example`, at [`PERCENTAGE`]: what `oracle/harness/score.go` adds for a request
/// that names a percentage.
const SAMPLING: &str =
    "SecAction \"id:900400,phase:1,pass,nolog,setvar:tx.sampling_percentage=50\"\n";

/// The rule that says a request was left out, and removes the CRS from it.
const LEFT_OUT: u32 = 901_450;

/// `7-1-0` to `7-1-999`: the frames of one stream of one connection.
fn ids() -> impl Iterator<Item = String> {
    (0..1000).map(|frame| format!("7-1-{frame}"))
}

/// How many of [`ids`] hash to a number under 50. The SHA-1 of an id is fixed, so this is exact:
///
/// ```sh
/// for i in $(seq 0 999); do printf '7-1-%s' "$i" | shasum | tr -d 'a-f' | cut -c1-2; done | awk '$1 < 50' | wc -l
/// ```
const INSPECTED: usize = 500;

/// The oracle's profile with `tx.sampling_percentage` at [`PERCENTAGE`], compiled once.
fn sampled() -> &'static Program {
    static PROGRAM: OnceLock<Program> = OnceLock::new();
    PROGRAM.get_or_init(|| compile(&format!("{OVERRIDES}{SAMPLING}")))
}

/// `1' OR '1'='1` in the query: the CRS denies it when it inspects it.
fn attack() -> Request {
    let header = |name: &str, value: &str| (name.as_bytes().to_vec(), value.as_bytes().to_vec());
    Request {
        method: b"GET".to_vec(),
        uri: b"/?q=1%27%20OR%20%271%27%3D%271".to_vec(),
        headers: vec![
            header("Host", "localhost"),
            header("User-Agent", "OWASP CRS test agent"),
            header("Accept", "*/*"),
        ],
        body: Vec::new(),
    }
}

/// At 50 percent, exactly [`INSPECTED`] of the thousand ids are inspected, and the attack is denied for them; for
/// the others the only rule that logs is 901450 and nothing scores. The count cannot flake: the ids are fixed and
/// the number a request draws is a function of its id alone.
#[test]
fn half_of_a_thousand_ids_are_inspected_at_50_percent() {
    let request = attack();
    let mut inspected = 0;
    for id in ids() {
        let answer = answer(sampled(), &request, UniqueId::Of(id.as_bytes()));
        if answer.matched == [LEFT_OUT] {
            assert_eq!((answer.score, answer.interruption), (0, None), "{id}");
        } else {
            assert!(!answer.matched.contains(&LEFT_OUT), "{id}: {answer:?}");
            assert_eq!(answer.interruption, Some((949_110, 403)), "{id}");
            inspected += 1;
        }
    }
    assert_eq!(inspected, INSPECTED);
}

/// Coraza, given the same id and the same percentage, inspects and leaves out the same requests.
#[test]
fn sampling_inspects_the_ids_coraza_inspects() {
    if !ready() {
        return;
    }
    let request = attack();
    for id in ids() {
        let asked = ScoreRequest {
            method: request.method.clone(),
            uri: request.uri.clone(),
            headers: request.headers.clone(),
            id: id.clone().into_bytes(),
            sampling_percentage: Some(PERCENTAGE),
            ..ScoreRequest::default()
        };
        let theirs = ask(&asked)
            .expect("the oracle answers")
            .expect("the oracle compares the request");
        let ours = answer(sampled(), &request, UniqueId::Of(id.as_bytes()));
        assert_eq!(ours, theirs, "{id}");
    }
}

/// At the default, 100, rule 901400 skips the sampling rules: every id is inspected, with the answer of a transaction
/// that has no id. And a transaction without an id draws 39 (the SHA-1 of nothing starts `da39`): inspected at 50.
#[test]
fn the_default_percentage_inspects_every_id() {
    let request = attack();
    let without = ours(&request);
    assert_eq!(without.interruption, Some((949_110, 403)));
    for id in ids().take(100) {
        let with = answer(program(), &request, UniqueId::Of(id.as_bytes()));
        assert_eq!(with, without, "{id}");
    }
    assert_eq!(answer(sampled(), &request, UniqueId::Absent), without);
}
