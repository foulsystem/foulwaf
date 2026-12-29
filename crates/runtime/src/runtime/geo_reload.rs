// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reload of a database of `geo` whose file changed (D252).

use std::fs::{File, FileTimes, Metadata};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU32;
use std::time::SystemTime;

use metrics::with_local_recorder;
use serde_json::json;

use super::access::Broken;
use super::geo::{BOTH, Setup, copy, from};
use super::routes::WAIT;
use super::*;
use crate::geo::tests::LINKOPING;
use crate::testlog::capture;
use crate::testmetrics::Recorded;

/// An interval no test reaches: only what the test calls checks the databases.
const NEVER: &str = "check_interval: 1h";

fn country(setup: &Setup) -> PathBuf {
    setup.dir.path().join("country.mmdb")
}

/// Puts another file at `path` by a rename, as `geoipupdate` does.
fn put(path: &Path, bytes: &[u8]) {
    let new = path.with_extension("new");
    std::fs::write(&new, bytes).unwrap();
    std::fs::rename(new, path).unwrap();
}

/// The Country test database where `LINKOPING` is in `code`, of the size of the original, where it is in `SE`.
fn moved_to(code: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("country.mmdb");
    copy("GeoLite2-Country-Test.mmdb", &path);
    patched(&path, "BSE", &format!("B{code}"))
}

/// The bytes of `path` with its only `old` replaced by `new`, as long.
fn patched(path: &Path, old: &str, new: &str) -> Vec<u8> {
    assert_eq!(old.len(), new.len());
    let mut bytes = std::fs::read(path).unwrap();
    let mut found = bytes
        .windows(old.len())
        .enumerate()
        .filter_map(|(at, part)| (part == old.as_bytes()).then_some(at));
    let (at, again) = (found.next().unwrap(), found.next());
    assert_eq!(again, None);
    bytes[at..][..new.len()].copy_from_slice(new.as_bytes());
    bytes
}

fn metadata(path: &Path) -> Metadata {
    std::fs::metadata(path).unwrap()
}

fn set_modified(path: &Path, modified: SystemTime) {
    let file = File::options().write(true).open(path).unwrap();
    file.set_times(FileTimes::new().set_modified(modified))
        .unwrap();
}

/// Writes over the file `path`, as long, what is no database, and gives it back its modification time.
fn spoil_unseen(path: &Path) {
    let (before, inode) = (metadata(path).modified().unwrap(), inode(path));
    let size = std::fs::read(path).unwrap().len();
    std::fs::write(path, vec![b'x'; size]).unwrap();
    set_modified(path, before);
    assert_eq!(self::inode(path), inode);
}

fn inode(path: &Path) -> u64 {
    std::os::unix::fs::MetadataExt::ino(&metadata(path))
}

/// Where the reply to a request of `LINKOPING` says it is from.
fn located(runtime: &Runtime) -> Option<String> {
    let submitted = runtime.submit(from(LINKOPING, "/"));
    let _ = submitted.reply.recv_timeout(WAIT).unwrap();
    let country = submitted.location.country.country?;
    Some(country.as_str().to_owned())
}

/// The successes and the errors that `recorded` counts for `database`.
fn reloads(recorded: &Recorded, database: &str) -> (f64, f64) {
    let of = |result: &str| {
        let series = format!("foulwaf_geo_reload_total{{database={database},result={result}}}");
        recorded.get(&series).unwrap_or_default()
    };
    (of("success"), of("error"))
}

/// Waits until `LINKOPING` is in `code`.
fn becomes(runtime: &Runtime, code: &str) {
    let deadline = Instant::now() + WAIT;
    while located(runtime).as_deref() != Some(code) {
        assert!(Instant::now() < deadline, "the poller loads no {code}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// D234: neither the programs nor the `sha256` move.
#[test]
fn all_a_request_does_moves_to_the_database_that_replaced_another() {
    let setup = Setup::new();
    let runtime = setup.start(&format!(
        "audit: all\n{BOTH}deny: {{country: {{in: FR}}}}\nroutes: [{{name: france, application: a, match: {{country: {{in: FR}}}}}}]\n"
    ));
    let (sha256, programs) = runtime.state.programs();
    let submit = || {
        let submitted = runtime.submit(from(LINKOPING, "/"));
        let answer = submitted.reply.recv_timeout(WAIT).unwrap().unwrap();
        (submitted.location.country.country, answer.denial.is_some())
    };
    let code = |text: &str| Some(foulwaf_geoip::Code::new(text.as_bytes()).unwrap());
    assert_eq!(submit(), (code("SE"), false));

    let mut bytes = moved_to("FR");
    bytes.push(0); // nothing reads what follows the metadata, and the size is a gauge
    put(&country(&setup), &bytes);
    // Not before a check.
    assert_eq!(submit(), (code("SE"), false));
    let recorded = Recorded::default();
    let (log, guard) = capture();
    with_local_recorder(&recorded, || {
        runtime.state.check_databases();
        runtime.gauges().publish();
    });
    drop(guard);
    assert_eq!(submit(), (code("FR"), true));
    assert_eq!(reloads(&recorded, "country"), (1.0, 0.0));
    let size = f64::from(u32::try_from(bytes.len()).unwrap());
    let gauge = recorded.get("foulwaf_geo_database_bytes{database=country}");
    assert_eq!(gauge, Some(size));
    assert!(log.text().contains("INFO"), "{}", log.text());
    assert!(log.text().contains("is loaded again"), "{}", log.text());

    let (sha256_after, programs_after) = runtime.state.programs();
    assert_eq!(sha256_after, sha256);
    assert!(Arc::ptr_eq(&programs_after[0].1, &programs[0].1));
    let records = setup.records(runtime);
    let of = |at: usize| {
        let record = &records[at];
        let client = &record["request"]["client"]["geo"];
        [&record["sha256"], &record["route"], &client["country"]]
    };
    assert_eq!(records.len(), 3);
    assert_eq!(of(1)[2], "SE");
    assert_eq!(of(2), [of(0)[0], &json!("france"), &json!("FR")]);
}

#[test]
fn a_replacement_that_is_refused_keeps_the_database_in_use_until_a_good_one_comes() {
    let of_another_type = |path: &Path| {
        let other = path.with_extension("other");
        copy("GeoLite2-ASN-Test.mmdb", &other);
        std::fs::rename(other, path).unwrap();
    };
    let of_no_type = |path: &Path| put(path, b"no database");
    let none = |path: &Path| std::fs::remove_file(path).unwrap();
    for (replace, said) in [
        (of_no_type as fn(&Path), "not a MaxMind DB file"),
        (of_another_type, "its type is"),
        (none, "cannot read"),
    ] {
        let setup = Setup::new();
        let runtime = setup.start(BOTH);
        replace(&country(&setup));
        let recorded = Recorded::default();
        let (log, _guard) = capture();
        with_local_recorder(&recorded, || {
            // Each check tries again, and counts; the log says it once.
            for errors in [1.0, 2.0] {
                runtime.state.check_databases();
                assert_eq!(reloads(&recorded, "country"), (0.0, errors), "{said}");
                assert_eq!(located(&runtime).as_deref(), Some("SE"), "{said}");
            }
            assert_eq!(log.text().matches("WARN").count(), 1, "{}", log.text());
            assert!(log.text().contains(said), "{said}: {}", log.text());
            // SIGHUP, whose operator reads the log, has it said again.
            assert!(!runtime.reload().unwrap().changed);
            assert_eq!(log.text().matches("WARN").count(), 2, "{}", log.text());
            assert_eq!(reloads(&recorded, "asn"), (0.0, 0.0));

            put(&country(&setup), &moved_to("FR"));
            runtime.state.check_databases();
            assert_eq!(reloads(&recorded, "country"), (1.0, 3.0), "{said}");
        });
        assert_eq!(located(&runtime).as_deref(), Some("FR"), "{said}");
    }
}

/// The reason counts, and so does a file that was good in between.
#[test]
fn a_failure_that_is_not_the_last_one_is_logged() {
    let setup = Setup::new();
    let runtime = setup.start(BOTH);
    let (path, good) = (country(&setup), setup.dir.path().join("good"));
    std::fs::rename(&path, &good).unwrap();
    let (log, _guard) = capture();
    let warnings = || {
        runtime.state.check_databases();
        log.text().matches("WARN").count()
    };
    assert_eq!([warnings(), warnings()], [1, 1]);
    std::fs::write(&path, "no database").unwrap();
    assert_eq!([warnings(), warnings()], [2, 2]);
    // The very file in use is back, then gone again.
    std::fs::rename(&good, &path).unwrap();
    assert_eq!([warnings(), warnings()], [2, 2]);
    assert_eq!(log.text().matches("in use again").count(), 1);
    std::fs::write(setup.dir.path().join("new"), "no database").unwrap();
    std::fs::rename(setup.dir.path().join("new"), &path).unwrap();
    assert_eq!([warnings(), warnings()], [3, 3]);
}

/// A read of either file would fail: neither is a database any more.
#[test]
fn a_file_that_did_not_change_is_not_read() {
    let setup = Setup::new();
    let runtime = setup.start(BOTH);
    spoil_unseen(&country(&setup));
    spoil_unseen(&setup.dir.path().join("asn.mmdb"));
    let recorded = Recorded::default();
    with_local_recorder(&recorded, || {
        runtime.state.check_databases();
        assert!(!runtime.reload().unwrap().changed);
        // Nor by a reload of the config, which shares what is in use.
        setup.write(&format!("audit: all\n{BOTH}"));
        assert!(runtime.reload().unwrap().changed);
        assert_eq!(located(&runtime).as_deref(), Some("SE"));
        for database in ["country", "asn"] {
            assert_eq!(reloads(&recorded, database), (0.0, 0.0));
        }
        // The time alone makes it another file.
        set_modified(&country(&setup), SystemTime::UNIX_EPOCH);
        runtime.state.check_databases();
    });
    assert_eq!(reloads(&recorded, "country"), (0.0, 1.0));
    assert_eq!(reloads(&recorded, "asn"), (0.0, 0.0));
}

#[test]
fn a_size_a_time_or_an_inode_that_differs_is_a_change() {
    for (what, longer, later, renamed) in [
        ("size", true, false, false),
        ("time", false, true, false),
        ("inode", false, false, true),
    ] {
        let setup = Setup::new();
        let runtime = setup.start(BOTH);
        let path = country(&setup);
        let (before, inode_before) = (metadata(&path), inode(&path));
        let mut bytes = moved_to("FR");
        bytes.extend(longer.then_some(0));
        if renamed {
            put(&path, &bytes);
        } else {
            std::fs::write(&path, &bytes).unwrap();
        }
        let modified = before.modified().unwrap();
        let later = Duration::from_secs(u64::from(later));
        set_modified(&path, modified + later);
        assert_eq!(metadata(&path).len() != before.len(), longer);
        assert_eq!(inode(&path) != inode_before, renamed);
        runtime.state.check_databases();
        assert_eq!(located(&runtime).as_deref(), Some("FR"), "{what}");
    }
}

#[test]
fn only_the_database_that_changed_is_loaded() {
    let setup = Setup::new();
    let runtime = setup.start(BOTH);
    let asn = setup.dir.path().join("asn.mmdb");
    put(&asn, &patched(&asn, "Bredband2 AB", "Bredband3 AB"));
    let recorded = Recorded::default();
    with_local_recorder(&recorded, || runtime.state.check_databases());
    assert_eq!(reloads(&recorded, "asn"), (1.0, 0.0));
    assert_eq!(reloads(&recorded, "country"), (0.0, 0.0));
    let location = runtime.submit(from(LINKOPING, "/")).location;
    assert_eq!(location.organisation.as_deref(), Some("Bredband3 AB"));
    assert_eq!(location.country.country.unwrap().as_str(), "SE");
}

/// SIGHUP calls `reload`: the databases follow their files whatever becomes of the config.
#[test]
fn a_reload_checks_the_databases_whatever_becomes_of_the_config() {
    let setup = Setup::new();
    let runtime = setup.start(&format!("geo: {{country: country.mmdb, {NEVER}}}\n"));
    let sha256 = runtime.sha256();
    put(&country(&setup), &moved_to("FR"));
    let outcome = runtime.reload().unwrap();
    assert!(!outcome.changed);
    assert_eq!(outcome.sha256, sha256);
    assert_eq!(located(&runtime).as_deref(), Some("FR"));

    put(&country(&setup), &moved_to("DK"));
    setup.write("no_such_key: 1\n");
    assert!(matches!(runtime.reload(), Err(LoadError::Config(_))));
    assert_eq!(located(&runtime).as_deref(), Some("DK"));
    assert_eq!(runtime.sha256(), sha256);
    let stats = runtime.stats();
    assert_eq!((stats.reload_unchanged, stats.reload_failed), (1, 1));
}

/// D248: a config that would not start is refused, and none of its databases is used.
#[test]
fn a_config_that_names_a_database_it_cannot_load_is_refused_whole() {
    let setup = Setup::new();
    let runtime = setup.start(BOTH);
    let sha256 = runtime.sha256();
    let (observed, configs) = mpsc::channel();
    runtime.on_config(move |_| observed.send(()).unwrap());
    let refused = || {
        let error = runtime.reload().unwrap_err();
        assert!(matches!(error, LoadError::Geo { .. }), "{error}");
        assert_eq!(runtime.sha256(), sha256);
        assert_eq!(located(&runtime).as_deref(), Some("SE"));
    };
    // The first is good, the second missing.
    std::fs::write(setup.dir.path().join("b.mmdb"), moved_to("FR")).unwrap();
    setup.write("geo: {country: b.mmdb, asn: absent}\n");
    refused();
    // Only something else changed, and the database in use has lost its file.
    setup.write(&format!("audit: all\n{BOTH}"));
    std::fs::remove_file(country(&setup)).unwrap();
    refused();
    assert_eq!(configs.try_iter().count(), 1, "no hook but the first call");
}

/// A check that did not wait for the reload would make the new database active with the old config, which the reload
/// would then replace by the new config with the old database.
#[test]
fn a_check_during_a_reload_of_the_config_loses_neither() {
    let setup = Setup::new();
    let runtime = setup.start(BOTH);
    let (path, bytes, state) = (country(&setup), moved_to("FR"), Arc::clone(&runtime.state));
    let (done, checked) = mpsc::channel();
    let checked = Mutex::new(checked);
    runtime.on_config(move |config| {
        if config.max_connections.get() != 7 {
            return;
        }
        // The databases of the new config are loaded by now.
        put(&path, &bytes);
        let (state, done) = (Arc::clone(&state), done.clone());
        std::thread::spawn(move || {
            state.check_databases();
            done.send(()).unwrap();
        });
        // Long enough for a check that does not wait.
        let _ = checked
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_millis(200));
    });
    setup.write(&format!("max_connections: 7\n{BOTH}"));
    let outcome = runtime.reload().unwrap();
    assert!(outcome.changed);
    becomes(&runtime, "FR");
    assert_eq!(runtime.sha256(), outcome.sha256);
}

#[test]
fn reloads_of_the_config_and_checks_at_once_end_with_the_last_of_both() {
    let setup = Setup::new();
    let runtime = setup.start(BOTH);
    let databases = [moved_to("FR"), moved_to("DK")];
    let last = std::thread::scope(|scope| {
        scope.spawn(|| {
            for bytes in databases.iter().cycle().take(40) {
                put(&country(&setup), bytes);
                runtime.state.check_databases();
            }
        });
        let configs = scope.spawn(|| {
            let reload = |size: usize| {
                setup.write(&format!("max_connections: {size}\n{BOTH}"));
                runtime.reload().unwrap().sha256
            };
            (1..=40).map(reload).next_back()
        });
        configs.join().unwrap()
    });
    assert_eq!(Some(runtime.sha256()), last);
    assert_eq!(runtime.config().config().max_connections.get(), 40);
    assert_eq!(located(&runtime).as_deref(), Some("DK"));
}

/// The thread runs whatever the start had, and reads the interval of the config in use.
#[test]
fn the_checks_follow_the_geo_of_the_config_in_use() {
    let setup = Setup::new();
    let often = "geo: {country: country.mmdb, check_interval: 10ms}\n";
    let rarely = format!("geo: {{country: country.mmdb, {NEVER}}}\n");
    let runtime = setup.start("");
    let reload = |geo: &str| {
        setup.write(geo);
        assert!(runtime.reload().unwrap().changed);
    };
    assert_eq!(located(&runtime), None);
    for (between, code) in [(None, "FR"), (Some(&*rarely), "DK"), (Some(""), "NO")] {
        if let Some(geo) = between {
            reload(geo);
        }
        reload(often);
        put(&country(&setup), &moved_to(code));
        becomes(&runtime, code);
    }
    reload("");
    assert_eq!(located(&runtime), None);
}

#[test]
fn the_config_and_its_databases_are_each_followed_at_their_interval() {
    let setup = Setup::new();
    let every =
        "geo: {country: country.mmdb, check_interval: 5ms}\nreload: {check_interval: 5ms}\n";
    let runtime = setup.start(every);
    put(&country(&setup), &moved_to("FR"));
    becomes(&runtime, "FR");
    let sha256 = runtime.sha256();
    setup.write(&format!("max_connections: 7\n{every}"));
    let deadline = Instant::now() + WAIT;
    while runtime.sha256() == sha256 {
        assert!(Instant::now() < deadline, "the poller reloads no config");
        std::thread::sleep(Duration::from_millis(5));
    }
    put(&country(&setup), &moved_to("DK"));
    becomes(&runtime, "DK");
}

/// D40.
#[test]
fn a_panic_in_a_check_does_not_end_the_checks() {
    static TRIES: AtomicU32 = AtomicU32::new(0);
    let setup = Setup::new();
    let interval = Duration::from_millis(50);
    let runtime = setup.start("geo: {country: country.mmdb, check_interval: 50ms}\n");
    // The thread of this test, whose recorder panics, takes the place of the runtime's.
    runtime.state.wake.send(Wake::Stop).unwrap();
    let (stop, woken) = mpsc::channel();
    let state = Arc::clone(&runtime.state);
    let started = Instant::now();
    let poller = std::thread::spawn(move || {
        let broken = Broken {
            breaks: |key| {
                key.labels().any(|label| label.value() == "error")
                    && TRIES.fetch_add(1, Ordering::Relaxed) < 2
            },
            broke: std::cell::Cell::new(false),
        };
        with_local_recorder(&broken, || poll(&state, &woken));
    });
    put(&country(&setup), b"no database");
    let deadline = Instant::now() + WAIT;
    while TRIES.load(Ordering::Relaxed) < 3 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(TRIES.load(Ordering::Relaxed) >= 3, "the checks ended");
    assert!(started.elapsed() >= 3 * interval, "the checks do not wait");
    put(&country(&setup), &moved_to("FR"));
    becomes(&runtime, "FR");
    stop.send(Wake::Stop).unwrap();
    poller.join().unwrap();
}

/// A Kubernetes volume: the file is a link through `..data`, which is replaced as a whole.
#[test]
fn a_link_that_leads_elsewhere_is_a_change() {
    let setup = Setup::new();
    let dir = setup.dir.path();
    let link = |to: &str, name: &str| {
        let new = dir.join("new");
        std::os::unix::fs::symlink(to, &new).unwrap();
        std::fs::rename(new, dir.join(name)).unwrap();
    };
    for (version, code) in [("v1", "SE"), ("v2", "FR")] {
        std::fs::create_dir(dir.join(version)).unwrap();
        std::fs::write(dir.join(version).join("country.mmdb"), moved_to(code)).unwrap();
    }
    link("v1", "..data");
    link("..data/country.mmdb", "country.mmdb");
    let runtime = setup.start(BOTH);
    let recorded = Recorded::default();
    with_local_recorder(&recorded, || {
        runtime.state.check_databases();
        assert_eq!(reloads(&recorded, "country"), (0.0, 0.0));
        link("v2", "..data");
        runtime.state.check_databases();
        runtime.state.check_databases();
    });
    assert_eq!(reloads(&recorded, "country"), (1.0, 0.0));
    assert_eq!(located(&runtime).as_deref(), Some("FR"));
}

/// The poller is held as a file system that hangs would hold it.
#[test]
fn a_check_that_hangs_does_not_hold_the_stop_or_the_requests() {
    let setup = Setup::new();
    let runtime = setup.start("geo: {country: country.mmdb, check_interval: 1ms}\n");
    let state = Arc::clone(&runtime.state);
    let held = state.reloading.lock().unwrap();
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(located(&runtime).as_deref(), Some("SE"));
    let (stopped, stop) = mpsc::channel();
    std::thread::spawn(move || {
        drop(runtime);
        stopped.send(()).unwrap();
    });
    stop.recv_timeout(WAIT).unwrap();
    drop(held);
}

/// The stop does not wait for the poller, which then ends without a word to the hooks, whatever it was at.
#[test]
fn a_reload_that_the_stop_overtakes_changes_nothing() {
    let setup = Setup::new();
    let polled = "reload: {check_interval: 5ms}\n";
    let runtime = setup.start(polled);
    let (reached, reload) = mpsc::channel();
    let (release, released) = mpsc::channel::<()>();
    let released = Mutex::new(released);
    runtime.require(move |config| {
        if config.max_connections.get() == 7 {
            reached.send(()).unwrap();
            released.lock().unwrap().recv().unwrap();
        }
        Ok(())
    });
    let (observed, configs) = mpsc::channel();
    runtime.on_config(move |config| observed.send(config.max_connections.get()).unwrap());
    let state = Arc::downgrade(&runtime.state);
    setup.write(&format!("max_connections: 7\n{polled}"));
    reload.recv_timeout(WAIT).unwrap();
    drop(runtime);
    release.send(()).unwrap();
    let deadline = Instant::now() + WAIT;
    while state.strong_count() > 0 {
        assert!(Instant::now() < deadline, "the poller goes on");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(configs.iter().all(|size| size != 7));
}
