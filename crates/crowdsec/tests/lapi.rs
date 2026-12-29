// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the thread holds against what a real LAPI says is active, after each step of a script of `cscli` (D28, D257).
//! `just crowdsec-diff` starts the LAPI and gives its URL, the API key and its container in the environment.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a test helper fails its test by panicking"
)]

use std::env;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use foulwaf_address::{Addresses, Cidr, Entries, MinPrefix};
use foulwaf_crowdsec::{Client, Event, Kind, Pace, Puller, start};
use serde_json::Value;

/// How long a wait lasts before the test calls it a hang.
const DEADLINE: Duration = Duration::from_secs(60);

/// Broader than the default `min_prefix` by a bit: the LAPI has them active, and the list refuses them.
const TOO_BROAD: [&str; 2] = ["64.0.0.0/7", "2a00::/28"];

const IMPORTED: usize = 5_000;

/// The bans, and the addresses they hold: two bans of one address are one address.
#[derive(Debug, PartialEq, Eq)]
struct Bans {
    count: usize,
    addresses: Addresses,
}

fn variable(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} is not set: run `just crowdsec-diff`"))
}

/// Runs `cscli` in the LAPI's container, and gives what it prints.
fn cscli(arguments: &[&str], input: &str) -> String {
    let mut child = Command::new("docker")
        .args(["exec", "-i", &variable("LAPI_CONTAINER"), "cscli"])
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("docker runs");
    let mut stdin = child.stdin.take().expect("a pipe");
    stdin
        .write_all(input.as_bytes())
        .expect("cscli reads its input");
    drop(stdin);
    let output = child.wait_with_output().expect("cscli ends");
    assert!(output.status.success(), "cscli {arguments:?} failed");
    String::from_utf8(output.stdout).expect("cscli prints UTF-8")
}

/// The active decisions of the LAPI, of every type and scope.
///
/// `cscli decisions list` shows one decision a value, in JSON too, and stops at 100 alerts
/// (`v1.8.1:cmd/crowdsec-cli/clidecision/decisions.go:35-58`, `:260`). `cscli alerts list` shows every decision, those
/// that ended with no time left.
fn active() -> Vec<Value> {
    let alerts = cscli(&["alerts", "list", "-o", "json", "--limit", "0"], "");
    let alerts: Value = serde_json::from_str(&alerts).expect("cscli prints JSON");
    let mut decisions = Vec::new();
    for alert in alerts.as_array().expect("a list of alerts") {
        decisions.extend(alert["decisions"].as_array().into_iter().flatten().cloned());
    }
    decisions.retain(|decision| {
        let left = decision["duration"].as_str().expect("a duration");
        left != "0s" && !left.starts_with('-')
    });
    decisions
}

/// The bans the list must hold.
fn expected() -> Bans {
    let mut count = 0;
    let mut entries = Entries::default();
    for decision in active() {
        let value = decision["value"].as_str().expect("a value");
        let scope = decision["scope"].as_str().expect("a scope");
        let is_ban = decision["type"] == "ban" && ["Ip", "Range"].contains(&scope);
        if is_ban && !TOO_BROAD.contains(&value) {
            entries.push(Cidr::parse(value).expect("an address or a range"));
            count += 1;
        }
    }
    let addresses = entries.merged();
    Bans { count, addresses }
}

/// The crate's thread, which waits for the test before each pull: a v1.7 LAPI can leave a decision written during a
/// pull out of every delta (`docs/research/crowdsec.md` § The cursor).
struct Follower {
    _puller: Puller,
    go: Sender<()>,
    answers: Receiver<Result<(Kind, Bans), String>>,
}

impl Follower {
    fn new() -> Self {
        let (url, key) = (variable("LAPI_URL"), variable("LAPI_KEY"));
        let client = Client::new(&url, &key, MinPrefix::default()).expect("a client");
        let (go, may_pull) = mpsc::channel();
        let (sender, answers) = mpsc::channel();
        let puller = start().expect("a thread");
        let pace = Pace {
            interval: Duration::from_secs(1),
            full_interval: Duration::from_hours(1),
        };
        puller.follow(client, pace, move |event| {
            // Both channels fail once the test has ended.
            let _ = match event {
                Event::Pulling => return may_pull.recv().unwrap_or_default(),
                Event::Changed { .. } => return,
                Event::Pulled { pull, bans, .. } => {
                    let count = bans.origins().map(|(_, count)| count).sum();
                    let addresses = bans.addresses();
                    sender.send(Ok((pull.kind, Bans { count, addresses })))
                }
                Event::Failed { failure, .. } => sender.send(Err(failure.to_string())),
            };
        });
        Self {
            _puller: puller,
            go,
            answers,
        }
    }

    /// Lets the thread pull once, which must be a pull of `kind`, and gives what it holds then.
    fn pull(&self, kind: Kind) -> Bans {
        self.go.send(()).expect("the thread runs");
        let answer = self.answers.recv_timeout(DEADLINE);
        let (got, bans) = answer.expect("a pull in time").expect("the LAPI answers");
        assert_eq!(got, kind, "the kind of the pull");
        bans
    }
}

#[test]
#[ignore = "needs a LAPI: `just crowdsec-diff`"]
fn the_bans_held_are_those_active_in_the_lapi() {
    let follower = Follower::new();
    let bans = follower.pull(Kind::Startup);
    assert_eq!((bans.count, &bans), (0, &expected()), "no decision");

    // Each step is applied by deltas alone. The count says that `cscli` did what the step is for.
    let check = |step: &str, count: usize| {
        let held = follower.pull(Kind::Delta);
        let expected = expected();
        assert_eq!(held.count, count, "{step}: how many bans are held");
        assert_eq!(expected.count, count, "{step}: how many are active");
        assert!(
            held == expected,
            "{step}: the addresses held are not the active ones"
        );
        println!("ok    {step}: {count} bans");
        held
    };
    let add = |target: [&str; 2], duration: &str, more: &[&str]| {
        let mut arguments = vec!["decisions", "add", "--duration", duration];
        arguments.extend(target);
        arguments.extend(more);
        cscli(&arguments, "");
    };

    add(["--ip", "192.0.2.1"], "4h", &[]);
    check("an address", 1);
    add(["--range", "198.51.100.0/24"], "4h", &[]);
    check("a range", 2);
    add(["--ip", "2001:db8::1"], "4h", &[]);
    add(["--range", "2001:db8:1::/48"], "4h", &[]);
    check("an address and a range of IPv6", 4);

    for range in ["100.0.0.0/8", "2a10::/29"].into_iter().chain(TOO_BROAD) {
        add(["--range", range], "4h", &[]);
    }
    check("two ranges as broad as is taken, and two broader ones", 6);

    add(["--ip", "192.0.2.2"], "1h", &["--reason", "short"]);
    add(["--ip", "192.0.2.2"], "8h", &["--reason", "long"]);
    check("an address twice", 8);
    let twice = "192.0.2.2".parse().expect("an address");
    for (reason, count) in [("long", 7), ("short", 6)] {
        let decisions = active();
        let ended = decisions.iter().find(|one| one["scenario"] == reason);
        let id = ended.expect("the decision")["id"].to_string();
        cscli(&["decisions", "delete", "--id", &id], "");
        let held = check(&format!("the {reason} one of the two deleted"), count);
        assert_eq!(held.addresses.contains(twice), reason == "long");
    }

    cscli(&["decisions", "delete", "--ip", "192.0.2.1"], "");
    check("a deletion", 5);

    add(["--ip", "192.0.2.3"], "10s", &["--reason", "brief"]);
    let brief = "192.0.2.3".parse().expect("an address");
    assert!(follower.pull(Kind::Delta).addresses.contains(brief));
    let end = Instant::now() + DEADLINE;
    while active().iter().any(|one| one["scenario"] == "brief") {
        assert!(Instant::now() < end, "the ban of 10 seconds never ended");
    }
    // The LAPI rounds the time left: at `0s`, up to half a second is left, and a delta can still come before the end.
    let end = Instant::now() + Duration::from_secs(5);
    while follower.pull(Kind::Delta).addresses.contains(brief) {
        assert!(Instant::now() < end, "the list holds a ban that ended");
    }
    check("a ban that ended by itself", 5);

    add(["--ip", "192.0.2.4"], "4h", &["--type", "captcha"]);
    add(["--scope", "Country"], "4h", &["--value", "FR"]);
    assert_eq!(active().len(), 9, "the five, the two too broad and these");
    check("a captcha and a country", 5);

    let addresses: Vec<String> = (0..IMPORTED)
        .map(|n| format!("10.0.{}.{}", n / 256, n % 256))
        .collect();
    let import = ["decisions", "import", "-i", "-", "--format", "values"];
    cscli(
        &[&import[..], &["--duration", "4h"]].concat(),
        &addresses.join("\n"),
    );
    check("an import", 5 + IMPORTED);

    assert!(
        Follower::new().pull(Kind::Startup) == expected(),
        "the deltas and a whole pull differ"
    );
    cscli(&["decisions", "delete", "--all"], "");
    check("everything deleted", 0);
}
