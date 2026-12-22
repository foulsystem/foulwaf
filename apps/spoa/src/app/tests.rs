//! `--check` and the bind refusal, in process. The serving is the end-to-end test's (`tests/e2e.rs`).

use std::path::PathBuf;

use super::*;

const RULE: &str = r#"SecRuleEngine On
SecRule ARGS:x "@streq bad" "id:1,phase:2,deny,status:403""#;

/// A config file in `dir`, with `extra` lines of top-level keys.
fn write_config(dir: &tempfile::TempDir, extra: &str, applications: &str) -> PathBuf {
    let path = dir.path().join("foulwaf.yaml");
    std::fs::write(
        &path,
        format!("bind: 127.0.0.1:9000\n{extra}{applications}"),
    )
    .expect("writes");
    path
}

fn one_application() -> String {
    format!("default_application: main\napplications:\n  - name: main\n    directives: {RULE:?}\n")
}

fn run_check(path: &Path) -> (anyhow::Result<()>, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let result = check(path, &mut out, &mut err);
    (
        result,
        String::from_utf8(out).expect("UTF-8"),
        String::from_utf8(err).expect("UTF-8"),
    )
}

#[test]
fn check_of_a_valid_config_says_ok_and_warns_of_nothing() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = write_config(&dir, "", &one_application());
    let (result, out, err) = run_check(&path);
    result.expect("a valid config");
    assert_eq!(out, format!("{}: ok\n", path.display()));
    assert_eq!(err, "");
}

#[test]
fn check_prints_each_warning_and_still_succeeds() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = write_config(&dir, "log_file: /tmp/x\n", &one_application());
    let (result, out, err) = run_check(&path);
    result.expect("warnings do not fail a check");
    assert!(out.ends_with(": ok\n"), "{out}");
    assert!(err.starts_with("warning: "), "{err}");
    assert!(err.contains("log_file"), "{err}");
    assert_eq!(err.lines().count(), 1, "{err}");
}

#[test]
fn check_of_a_config_that_does_not_compile_fails_with_the_cause_and_says_no_ok() {
    let dir = tempfile::tempdir().expect("a directory");
    let broken = "default_application: main\napplications:\n  - name: main\n    directives: \"SecRule ARGS @bogus x\"\n";
    let path = write_config(&dir, "", broken);
    let (result, out, _) = run_check(&path);
    let error = result.expect_err("an invalid config");
    assert!(format!("{error:#}").contains("main"), "{error:#}");
    assert_eq!(out, "");
}

#[test]
fn check_of_a_config_that_does_not_parse_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("foulwaf.yaml");
    std::fs::write(&path, "bind: 127.0.0.1:9000\nbogus_key: 1\n").expect("writes");
    let (result, out, _) = run_check(&path);
    let error = result.expect_err("an unknown key");
    assert!(format!("{error:#}").contains("bogus_key"), "{error:#}");
    assert_eq!(out, "");
}

#[test]
fn check_of_a_file_that_is_not_there_fails() {
    let dir = tempfile::tempdir().expect("a directory");
    let (result, out, _) = run_check(&dir.path().join("absent.yaml"));
    assert!(result.is_err());
    assert_eq!(out, "");
}

#[test]
fn a_tcp_bind_is_its_address() {
    let addr: SocketAddr = "127.0.0.1:9000".parse().expect("an address");
    assert_eq!(tcp_addr(&Bind::Tcp(addr)).expect("TCP"), addr);
}

#[test]
fn a_unix_bind_is_refused_with_the_path_and_the_way_out() {
    let error = tcp_addr(&Bind::Unix(PathBuf::from("/run/foulwaf.sock"))).expect_err("unix");
    let message = error.to_string();
    assert!(message.contains("/run/foulwaf.sock"), "{message}");
    assert!(message.contains("TCP"), "{message}");
}

#[test]
fn check_of_a_unix_bind_fails_as_a_start_does() {
    let dir = tempfile::tempdir().expect("a directory");
    let path = dir.path().join("foulwaf.yaml");
    let config = format!("bind: unix:///run/foulwaf.sock\n{}", one_application());
    std::fs::write(&path, config).expect("writes");
    let (result, out, _) = run_check(&path);
    let error = result.expect_err("unix");
    assert!(
        format!("{error:#}").contains("/run/foulwaf.sock"),
        "{error:#}"
    );
    assert_eq!(out, "");
}

#[tokio::test]
async fn a_reload_requested_while_one_runs_is_owed_once_whatever_the_number_of_requests() {
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let job = |runs: &Arc<std::sync::atomic::AtomicUsize>| {
        let runs = Arc::clone(runs);
        move || {
            runs.fetch_add(1, Ordering::SeqCst);
        }
    };
    let mut reloads = Reloads::new();
    let counted = Arc::clone(&runs);
    assert!(reloads.request(move || {
        counted.fetch_add(1, Ordering::SeqCst);
        wait.recv().expect("released");
    }));
    assert!(!reloads.request(job(&runs)));
    assert!(!reloads.request(job(&runs)));
    assert!(!reloads.request(job(&runs)));
    release.send(()).expect("sent");
    reloads
        .running
        .join_next()
        .await
        .expect("one ran")
        .expect("no panic");

    assert!(reloads.take_owed(), "one reload is owed");
    assert!(!reloads.take_owed(), "once");
    assert!(reloads.request(job(&runs)));
    reloads
        .running
        .join_next()
        .await
        .expect("one ran")
        .expect("no panic");
    assert_eq!(
        runs.load(Ordering::SeqCst),
        2,
        "the burst made one more run, not three"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_reload_that_panics_is_logged_and_the_next_can_start() {
    let (log, _guard) = crate::testlog::capture();
    let mut reloads = Reloads::new();
    assert!(reloads.request(|| panic!("the reload panicked")));
    assert_eq!(reloads.next_done().await, Some(()));
    assert!(
        log.text().contains("a reload task failed"),
        "{}",
        log.text()
    );
    assert!(reloads.request(|| {}), "the panic left no reload running");
}
