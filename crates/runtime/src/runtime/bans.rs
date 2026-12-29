// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `crowdsec` source of a running agent: what a start, a reload and a stop do to it (D81, D256).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Weak;

use metrics::with_local_recorder;

use super::routes::{WAIT, application, denied, eventually, start, write};
use super::*;
use crate::bans::Bans;
use crate::bans::tests::{Reply, Server, body};
use crate::testmetrics::Recorded;

const KEY: &str = "s3cret-key";

/// A config in `dir` of the application `a`, of `rules` rules, that denies the list `l` of `sources`, with `keys`.
fn text(rules: usize, keys: &str, sources: &str) -> String {
    format!(
        "bind: 127.0.0.1:9000\nlists:\n  - name: l\n    {keys}\n    sources: [{sources}]\ndeny: {{lists: l}}\napplications:\n{}",
        application("a", rules)
    )
}

/// The source of the LAPI at `url`, pulled once an hour.
fn source(url: &str) -> String {
    format!("{{crowdsec: '{url}', api_key_file: key, interval: 1h}}")
}

/// Writes the config, a key and a file of 203.0.113.1, and starts. The last one is for the evaluator to tell.
fn started(dir: &Path, text: &str) -> (PathBuf, Runtime, mpsc::Receiver<usize>) {
    write(&dir.join("key"), &format!("{KEY}\n"));
    write(&dir.join("file"), "203.0.113.1\n");
    let path = dir.join("foulwaf.yaml");
    write(&path, text);
    let (runtime, rules) = start(ConfigFile::read(&path).unwrap());
    (path, runtime, rules)
}

/// The gauges of the list `l`, without the name of the list.
fn gauges(runtime: &Runtime) -> BTreeMap<String, f64> {
    let recorded = Recorded::default();
    with_local_recorder(&recorded, || runtime.gauges().publish());
    let all = recorded.0.lock().unwrap().clone();
    all.into_iter()
        .filter(|(series, _)| series.contains("list=l"))
        .map(|(series, value)| (series.replace("list=l,", "").replace("{list=l}", ""), value))
        .collect()
}

fn gauge(runtime: &Runtime, series: &str) -> Option<f64> {
    gauges(runtime).get(series).copied()
}

/// The bans of the list `l`, which its thread holds too.
fn bans(runtime: &Runtime) -> Weak<Bans> {
    let active = runtime.state.active.load();
    let lapi = active.loaded.lists[0].lapi.as_ref().unwrap();
    Arc::downgrade(&lapi.bans)
}

fn gated(body: String) -> (mpsc::Sender<()>, Reply) {
    let (open, gate) = mpsc::channel();
    (open, Reply::Gated(gate, body))
}

#[test]
fn a_start_waits_for_no_lapi_whose_bans_then_deny_until_they_are_deleted() {
    let dir = tempfile::tempdir().unwrap();
    let new = [(1, "192.0.2.1", "4h"), (2, "198.51.100.0/24", "4h")];
    let (open, first) = gated(body(&new, &[]));
    let (open_second, second) = gated(body(&[(3, "192.0.2.3", "4h")], &[1]));
    let server = Server::start(vec![first, second]);
    let sources = source(&server.url).replace("1h", "1s");
    let (_, runtime, _rules) = started(
        dir.path(),
        &text(1, "", &format!("{sources}, {{file: file}}")),
    );
    let request = server.requests.recv_timeout(WAIT).unwrap();
    assert!(request.contains("startup=true"), "{request}");
    assert!(request.contains(&format!("x-api-key: {KEY}\r\n")));
    assert!(!denied(&runtime, "192.0.2.1"));
    assert!(denied(&runtime, "203.0.113.1"), "the file is there");
    assert_eq!(gauge(&runtime, "foulwaf_crowdsec_synced"), Some(0.0));

    open.send(()).unwrap();
    eventually("the ban denies", || denied(&runtime, "192.0.2.1"));
    assert!(denied(&runtime, "::ffff:198.51.100.7") && !denied(&runtime, "192.0.2.3"));

    open_second.send(()).unwrap();
    eventually("the deletion frees", || !denied(&runtime, "192.0.2.1"));
    assert!(denied(&runtime, "198.51.100.7") && denied(&runtime, "192.0.2.3"));
}

#[test]
fn the_gauges_are_those_of_the_source_and_end_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let new = [(1, "192.0.2.1", "4h"), (2, "192.0.2.1", "4h")];
    let server = Server::start(vec![Reply::Answer(body(&new, &[]))]);
    let (path, runtime, _rules) = started(dir.path(), &text(1, "", &source(&server.url)));
    eventually("the pull is told", || {
        gauge(&runtime, "foulwaf_crowdsec_synced") == Some(1.0)
    });
    let of = |name: &str, url: &str| format!("foulwaf_list_{name}{{source={url}}}");
    let last_success = |url: &str| of("last_success_timestamp_seconds", url);
    let mut all = gauges(&runtime);
    let since = all.remove(&last_success(&server.url)).unwrap();
    assert!(since > 1_700_000_000.0);
    let expected = |url: &str, synced: f64, failures: f64| {
        BTreeMap::from([
            (
                "foulwaf_crowdsec_decisions{type=ban,origin=cscli}".to_owned(),
                2.0,
            ),
            ("foulwaf_crowdsec_synced".to_owned(), synced),
            ("foulwaf_crowdsec_consecutive_failures".to_owned(), failures),
            (of("entries", url), 2.0),
        ])
    };
    assert_eq!(all, expected(&server.url, 1.0, 0.0));

    // Nothing listens there any more: the bans stay, under the URL of the config in force.
    let gone = Server::start(Vec::new()).url;
    write(&path, &text(1, "", &source(&gone)));
    assert!(runtime.reload().unwrap().changed);
    eventually("the failure is told", || {
        gauge(&runtime, "foulwaf_crowdsec_consecutive_failures") == Some(1.0)
    });
    let mut all = gauges(&runtime);
    assert_eq!(all.remove(&last_success(&gone)), Some(since));
    assert_eq!(all, expected(&gone, 0.0, 1.0));

    write(&path, &text(1, "", "{file: file}"));
    assert!(runtime.reload().unwrap().changed);
    assert_eq!(
        gauges(&runtime),
        BTreeMap::from([("foulwaf_list_entries{source=file}".to_owned(), 1.0)])
    );
}

#[test]
fn a_lapi_that_is_down_keeps_the_bans_which_end_at_their_time() {
    // Down from the second pull on; or down for the source that a reload brings.
    for reloaded in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let new = [(1, "192.0.2.1", "3s"), (2, "192.0.2.2", "4h")];
        let server = Server::start(vec![Reply::Answer(body(&new, &[]))]);
        let sources = if reloaded {
            source(&server.url)
        } else {
            source(&server.url).replace("1h", "1s")
        };
        let (path, runtime, _rules) = started(dir.path(), &text(1, "", &sources));
        eventually("the bans deny", || denied(&runtime, "192.0.2.2"));
        if reloaded {
            let gone = Server::start(Vec::new()).url;
            write(&path, &text(1, "", &source(&gone)));
            assert!(runtime.reload().unwrap().changed);
        }
        eventually("a failure", || {
            gauge(&runtime, "foulwaf_crowdsec_consecutive_failures") > Some(0.0)
        });
        assert_eq!(server.requests.try_iter().count(), 1);
        eventually("the first ban ends", || !denied(&runtime, "192.0.2.1"));
        assert!(denied(&runtime, "192.0.2.2"), "reloaded: {reloaded}");
    }
}

/// A deny list must not open for a change of its LAPI, its key, its intervals or its `min_prefix`.
#[test]
fn a_reload_that_changes_the_source_keeps_the_bans_until_the_first_answer() {
    for (change, empty) in [
        ("url", false),
        ("url", true),
        ("key", false),
        ("interval", false),
        ("full_interval", false),
        ("min_prefix", false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let old = body(&[(1, "192.0.2.0/24", "4h")], &[]);
        let next = if empty {
            body(&[], &[])
        } else {
            body(&[(1, "192.0.2.0/24", "4h"), (2, "198.51.100.1", "4h")], &[])
        };
        let (open, gate) = gated(next);
        let mut replies = vec![Reply::Answer(old), gate];
        let second = (change == "url").then(|| Server::start(replies.split_off(1)));
        let first = Server::start(replies);
        let (path, runtime, _rules) = started(dir.path(), &text(1, "", &source(&first.url)));
        eventually("the ban denies", || denied(&runtime, "192.0.2.1"));
        first.requests.recv_timeout(WAIT).unwrap();

        let next = second.as_ref().unwrap_or(&first);
        match change {
            "key" => write(&dir.path().join("key"), "another"),
            "interval" => write(
                &path,
                &text(1, "", &source(&first.url).replace("1h", "59m")),
            ),
            "full_interval" => write(
                &path,
                &text(
                    1,
                    "",
                    &source(&first.url).replace("1h", "1h, full_interval: 2h"),
                ),
            ),
            "min_prefix" => write(
                &path,
                &text(1, "min_prefix: {ipv4: 25}", &source(&first.url)),
            ),
            _ => write(&path, &text(1, "", &source(&next.url))),
        }
        assert!(runtime.poll().unwrap().changed, "{change}");
        // At once, and whole.
        let request = next.requests.recv_timeout(WAIT).unwrap();
        assert!(request.contains("startup=true"), "{change}: {request}");
        let key = if change == "key" { "another" } else { KEY };
        assert!(request.contains(&format!("x-api-key: {key}\r\n")));
        assert!(denied(&runtime, "192.0.2.1"), "{change}");

        open.send(()).unwrap();
        eventually("the answer is told", || {
            gauge(&runtime, "foulwaf_crowdsec_synced") == Some(1.0)
        });
        assert_eq!(denied(&runtime, "198.51.100.1"), !empty, "{change}");
        let kept = !empty && change != "min_prefix";
        assert_eq!(denied(&runtime, "192.0.2.1"), kept, "{change}");
    }
}

#[test]
fn a_reload_keeps_a_source_that_is_the_same_and_ends_one_that_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(vec![
        Reply::Answer(body(&[(1, "192.0.2.1", "4h")], &[])),
        Reply::Answer(body(&[(2, "192.0.2.2", "4h")], &[])),
    ]);
    let (path, runtime, _rules) = started(dir.path(), &text(1, "", &source(&server.url)));
    eventually("the ban denies", || denied(&runtime, "192.0.2.1"));
    let held = bans(&runtime);

    // The application changes, and a file comes beside the source, which is the same.
    let both = format!("{}, {{file: file}}", source(&server.url));
    write(&path, &text(2, "", &both));
    assert!(runtime.reload().unwrap().changed);
    assert!(denied(&runtime, "192.0.2.1") && denied(&runtime, "203.0.113.1"));

    // A refused reload changes nothing, whatever it says of the source.
    let other = Server::start(vec![Reply::Answer(body(&[], &[]))]);
    let refused = text(2, "", &source(&other.url)).replace("id:1,", "id:nope,");
    write(&path, &refused);
    runtime.reload().unwrap_err();
    std::fs::remove_file(dir.path().join("key")).unwrap();
    write(&path, &text(2, "", &both));
    runtime.reload().unwrap_err();
    assert!(denied(&runtime, "192.0.2.1"));
    assert!(held.ptr_eq(&bans(&runtime)));

    write(&path, &text(2, "", "{file: file}"));
    assert!(runtime.reload().unwrap().changed);
    assert!(!denied(&runtime, "192.0.2.1") && denied(&runtime, "203.0.113.1"));
    // The thread held them too.
    eventually("the thread ends", || held.upgrade().is_none());
    // No reload made a pull.
    assert_eq!(server.requests.try_iter().count(), 1);
    assert_eq!(other.requests.try_iter().count(), 0);

    // It comes back empty, under another name too, and is pulled at once.
    write(&dir.path().join("key"), KEY);
    let renamed = text(2, "", &source(&server.url)).replace("name: l", "name: m");
    write(&path, &renamed.replace("lists: l", "lists: m"));
    assert!(runtime.reload().unwrap().changed);
    eventually("the new list denies", || denied(&runtime, "192.0.2.2"));
    assert!(!denied(&runtime, "192.0.2.1"));
}

#[test]
fn a_pull_that_ends_after_a_reload_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let (open, first) = gated(body(&[(1, "192.0.2.1", "4h")], &[]));
    let old = Server::start(vec![first]);
    let (open_next, next) = gated(body(&[(2, "192.0.2.2", "4h")], &[]));
    let new = Server::start(vec![next]);
    let (path, runtime, _rules) = started(dir.path(), &text(1, "", &source(&old.url)));
    old.requests.recv_timeout(WAIT).unwrap();
    write(&path, &text(1, "", &source(&new.url)));
    // The reload does not wait for the pull, which its next one does.
    assert!(runtime.reload().unwrap().changed);
    assert!(new.requests.try_recv().is_err());
    open.send(()).unwrap();
    new.requests.recv_timeout(WAIT).unwrap();
    assert!(!denied(&runtime, "192.0.2.1"));
    open_next.send(()).unwrap();
    eventually("the new source denies", || denied(&runtime, "192.0.2.2"));
    assert!(!denied(&runtime, "192.0.2.1"));
}

/// The new source waits for the pull that runs, and an alert on the gauge must not.
#[test]
fn a_source_that_a_reload_changes_is_not_synced_from_then_on() {
    let dir = tempfile::tempdir().unwrap();
    let (_open, second) = gated(body(&[], &[]));
    let server = Server::start(vec![Reply::Answer(body(&[], &[])), second]);
    let sources = source(&server.url).replace("1h", "1s");
    let (path, runtime, _rules) = started(dir.path(), &text(1, "", &sources));
    for _ in 0..2 {
        server.requests.recv_timeout(WAIT).unwrap();
    }
    assert_eq!(gauge(&runtime, "foulwaf_crowdsec_synced"), Some(1.0));
    write(&path, &text(1, "", &source(&server.url)));
    assert!(runtime.reload().unwrap().changed);
    assert_eq!(gauge(&runtime, "foulwaf_crowdsec_synced"), Some(0.0));
}

#[test]
fn a_stop_waits_for_no_pull_and_ends_the_thread() {
    let dir = tempfile::tempdir().unwrap();
    let (open, reply) = gated(body(&[], &[]));
    let server = Server::start(vec![reply]);
    let (_, runtime, _rules) = started(dir.path(), &text(1, "", &source(&server.url)));
    server.requests.recv_timeout(WAIT).unwrap();
    // They outlive the runtime, and hold what it held.
    let gauges = runtime.gauges();
    let held = bans(&runtime);
    let stopped = Instant::now();
    drop(runtime);
    assert!(stopped.elapsed() < Duration::from_secs(2));
    assert_eq!(held.strong_count(), 2, "the pull runs");
    open.send(()).unwrap();
    eventually("the thread ends", || held.strong_count() == 1);
    drop(gauges);
}

#[test]
fn a_check_reads_the_key_and_pulls_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(vec![Reply::Answer(body(&[], &[]))]);
    let path = dir.path().join("foulwaf.yaml");
    write(&path, &text(1, "", &source(&server.url)));
    let check = || {
        let checked = Runtime::check(&ConfigFile::read(&path).unwrap());
        checked.map_err(|error| format!("{error} {error:?}"))
    };
    let of_list = |said: &str| format!("list \"l\": \"{}\": {said}", server.url);
    let missing = check().unwrap_err();
    assert!(missing.starts_with(&of_list("cannot read `api_key_file`: ")));
    assert!(!missing.contains("/key"), "{missing}");
    for key in ["", " \n", "s3cret\nkey"] {
        write(&dir.path().join("key"), key);
        let refused = check().unwrap_err();
        let said = of_list("the API key is empty, is over 1024 bytes or has a character");
        assert!(refused.starts_with(&said), "{refused}");
        assert!(!refused.contains("s3cret"), "{refused}");
    }
    std::fs::write(dir.path().join("key"), b"s3cret\xff").unwrap();
    assert!(check().unwrap_err().contains("the API key is empty, is"));
    write(&dir.path().join("key"), &format!("{KEY}\r\n"));
    assert_eq!(check(), Ok(Vec::new()));

    // The last slash apart, the lists have one URL; the keys are two files of one content.
    write(&dir.path().join("same"), KEY);
    write(&dir.path().join("other"), "another");
    let shared = |key: &str| {
        let second =
            source(&format!("{}/", server.url)).replace("file: key", &format!("file: {key}"));
        text(1, "", &source(&server.url)).replace(
            "deny:",
            &format!("  - {{name: m, sources: [{{file: same}}]}}\n  - {{name: n, sources: [{second}]}}\ndeny:"),
        )
    };
    write(&path, &shared("same"));
    let refused = check().unwrap_err();
    assert!(
        refused.starts_with("lists \"l\" and \"n\": the same"),
        "{refused}"
    );
    assert!(!refused.contains("s3cret"), "{refused}");
    write(&path, &shared("other"));
    assert_eq!(check().map(|_| ()), Ok(()));
    assert!(server.requests.try_recv().is_err());
}
