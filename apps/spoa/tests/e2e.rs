// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The built binary, end to end (D28, D106): `--check`'s exit status, and an agent that serves HAProxy's frames,
//! the three endpoints, a SIGHUP that changes a verdict, a SIGTERM that drains and a second one that does not wait.
//!
//! Frames are the spec's (`src/spec.rs`, included as it is: its own tests run here too). Nothing waits a fixed time:
//! every wait polls, up to a deadline that only a hang reaches.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a test fails by panicking, and `spec.rs`, included whole, is test code"
)]

#[path = "../src/scraped.rs"]
#[expect(dead_code, reason = "the e2e reads part of what the decoder offers")]
mod scraped;

#[path = "../src/spec.rs"]
#[expect(dead_code, reason = "the e2e uses part of the spec's encoders")]
mod spec;

use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use foulwaf_spoa::exposition;
use spec::{Data, Message, Value};

/// How long a wait lasts before the test calls it a hang.
const DEADLINE: Duration = Duration::from_secs(30);

/// How long one HTTP answer is waited for: the endpoint answers at once or not at all.
const ANSWER: Duration = Duration::from_secs(5);

/// The gap between two polls.
const POLL: Duration = Duration::from_millis(10);

const EXAMPLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/foulwaf.example.yaml");

/// Calls `probe` until it returns `Some`, and panics at the deadline saying `what` never happened.
fn eventually<T>(what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
    let end = Instant::now() + DEADLINE;
    loop {
        if let Some(found) = probe() {
            return found;
        }
        assert!(Instant::now() < end, "timed out waiting for {what}");
        sleep(POLL);
    }
}

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_foulwaf-spoa"))
}

/// The soft limit on open files of [`binary_under_1024`]: the usual one, under which the default config must start.
const OPEN_FILES: usize = 1024;

/// The most `max_connections` that fits under [`OPEN_FILES`]: the agent keeps 192 for the rest (D223).
const FITS: usize = OPEN_FILES - 192;

/// The binary under a soft limit on open files of [`OPEN_FILES`] (D223): `sh` sets the limit and then becomes the
/// binary, so the process a test signals is the agent.
fn binary_under_1024() -> Command {
    let mut command = Command::new("sh");
    command
        .arg("-c")
        .arg(format!(r#"ulimit -S -n {OPEN_FILES} && exec "$0" "$@""#))
        .arg(env!("CARGO_BIN_EXE_foulwaf-spoa"));
    command
}

/// A loopback port nobody listens on, for the config. Another process can take it before the agent binds it, as
/// another test's `free_addr` can return it once it is released: [`Agent::start`] then starts again on other ports.
fn free_addr() -> SocketAddr {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .and_then(|listener| listener.local_addr())
        .expect("a free port")
}

// ---------------------------------------------------------------------------------------------- `--check`

struct Output {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

fn check(config: &Path) -> Output {
    check_with(config, &[])
}

fn check_with(config: &Path, env: &[(&str, &str)]) -> Output {
    check_from(binary(), config, env)
}

fn check_from(mut binary: Command, config: &Path, env: &[(&str, &str)]) -> Output {
    let output = binary
        .arg("--check")
        .arg("--config")
        .arg(config)
        .envs(env.iter().copied())
        .output()
        .expect("runs the binary");
    Output {
        status: output.status,
        stdout: String::from_utf8(output.stdout).expect("UTF-8"),
        stderr: String::from_utf8(output.stderr).expect("UTF-8"),
    }
}

fn config_in(dir: &tempfile::TempDir, text: &str) -> PathBuf {
    let path = dir.path().join("foulwaf.yaml");
    fs::write(&path, text).expect("writes the config");
    path
}

fn application(directives: &str) -> String {
    format!(
        "default_application: main\napplications:\n  - name: main\n    directives: {directives:?}\n"
    )
}

#[test]
fn check_exits_0_and_says_ok_on_the_example_config() {
    let result = check(Path::new(EXAMPLE));
    assert_eq!(result.status.code(), Some(0), "{}", result.stderr);
    assert_eq!(result.stdout, format!("{EXAMPLE}: ok\n"));
    // Rule 200012 of `coraza.conf-recommended` is of phase 4 (D4, D131). Both applications have the body guard: no
    // warning of D227.
    let warning = |application: &str| {
        format!(
            "warning: application \"{application}\": 1 rule of phase 3 or 4 never runs: the runtime inspects requests only\n"
        )
    };
    assert_eq!(result.stderr, warning("main") + &warning("api"));
}

#[test]
fn check_exits_1_and_names_the_rule_on_a_config_that_does_not_compile() {
    let dir = tempfile::tempdir().expect("a directory");
    let config = config_in(
        &dir,
        &format!(
            "bind: 127.0.0.1:9000\n{}",
            application("SecRule ARGS @bogus x")
        ),
    );
    let result = check(&config);
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(result.stdout, "");
    assert!(result.stderr.starts_with("error: "), "{}", result.stderr);
    assert!(result.stderr.contains("main"), "{}", result.stderr);
}

/// D248: `--check` opens the databases of `geo` as a start does, whose error it prints.
#[test]
fn check_exits_1_on_a_database_that_a_start_refuses() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/geoip/tests/fixtures/test-data")
        .canonicalize()
        .expect("the test databases are there");
    let dir = tempfile::tempdir().expect("a directory");
    fs::write(dir.path().join("text"), "not a database\n").expect("writes the file");
    fs::create_dir(dir.path().join("directory")).expect("makes the directory");
    std::os::unix::fs::symlink("/dev/zero", dir.path().join("device")).expect("makes the link");
    let config = |key: &str, path: &Path| {
        let geo = format!("geo: {{{key}: {path:?}}}\n");
        let deny = application(&format!("SecRuleEngine On\n{DENY}"));
        config_in(&dir, &format!("bind: 127.0.0.1:9000\n{geo}{deny}"))
    };
    for (key, path, said) in [
        ("country", "absent".into(), "cannot read the file"),
        ("country", "text".into(), "not a MaxMind DB file"),
        ("asn", "directory".into(), "not a regular file"),
        ("asn", "device".into(), "not a regular file"),
        (
            "country",
            data.join("GeoLite2-ASN-Test.mmdb"),
            "GeoLite2-ASN",
        ),
        (
            "asn",
            data.join("GeoLite2-Country-Test.mmdb"),
            "GeoLite2-Country",
        ),
        (
            "country",
            data.join("GeoLite2-City-Test.mmdb"),
            "GeoLite2-City",
        ),
        ("asn", data.join("GeoLite2-City-Test.mmdb"), "GeoLite2-City"),
    ] {
        let config = config(key, &path);
        let result = check(&config);
        assert_eq!(result.status.code(), Some(1), "{path:?}");
        assert_eq!(result.stdout, "");
        let named = format!("error: `geo.{key}`: {}: ", dir.path().join(&path).display());
        assert!(result.stderr.starts_with(&named), "{}", result.stderr);
        assert!(result.stderr.contains(said), "{}", result.stderr);
        let started = binary()
            .arg("--config")
            .arg(&config)
            .output()
            .expect("runs the binary");
        assert_eq!(started.status.code(), Some(1), "{path:?}");
        let stderr = String::from_utf8(started.stderr).expect("UTF-8");
        assert!(stderr.ends_with(&result.stderr), "{stderr}");
    }
    let good = config("country", &data.join("GeoLite2-Country-Test.mmdb"));
    assert_eq!(check(&good).status.code(), Some(0));
}

#[test]
fn check_exits_1_on_a_config_that_does_not_parse() {
    let dir = tempfile::tempdir().expect("a directory");
    let result = check(&config_in(&dir, "bind: 127.0.0.1:9000\nbogus_key: 1\n"));
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stderr.contains("bogus_key"), "{}", result.stderr);
}

#[test]
fn check_exits_1_on_a_config_file_that_is_not_there() {
    let dir = tempfile::tempdir().expect("a directory");
    assert_eq!(
        check(&dir.path().join("absent.yaml")).status.code(),
        Some(1)
    );
}

#[test]
fn check_prints_the_warnings_and_exits_0() {
    let dir = tempfile::tempdir().expect("a directory");
    let text = format!(
        "bind: 127.0.0.1:9000\nlog_file: /tmp/x\n{}",
        application(&format!("SecRuleEngine On\n{DENY}"))
    );
    let result = check(&config_in(&dir, &text));
    assert_eq!(result.status.code(), Some(0), "{}", result.stderr);
    assert!(result.stderr.starts_with("warning: "), "{}", result.stderr);
    assert!(result.stderr.contains("log_file"), "{}", result.stderr);
    assert!(result.stdout.ends_with(": ok\n"), "{}", result.stdout);
}

/// D227: an application that reads bodies and has no rule on `INBOUND_DATA_ERROR` loads, with one warning more.
#[test]
fn check_warns_of_a_missing_body_guard_and_exits_0() {
    let dir = tempfile::tempdir().expect("a directory");
    let unguarded = format!("SecRuleEngine On\nSecRequestBodyAccess On\n{DENY}");
    let text = format!("bind: 127.0.0.1:9000\n{}", application(&unguarded));
    let result = check(&config_in(&dir, &text));
    assert_eq!(result.status.code(), Some(0), "{}", result.stderr);
    assert_eq!(
        result.stderr,
        "warning: application \"main\": SecRequestBodyAccess is On and no rule of phase 2 reads \
         INBOUND_DATA_ERROR: a truncated body passes with what follows its cut not inspected; add the body guard \
         (D224)\n"
    );
    assert!(result.stdout.ends_with(": ok\n"), "{}", result.stdout);

    let guarded = format!(
        "{unguarded}\nSecRule INBOUND_DATA_ERROR \"@eq 1\" \"id:10001,phase:2,deny,status:403\""
    );
    let text = format!("bind: 127.0.0.1:9000\n{}", application(&guarded));
    let result = check(&config_in(&dir, &text));
    assert_eq!(result.status.code(), Some(0), "{}", result.stderr);
    assert_eq!(result.stderr, "");
}

/// D213: the OS refusing the compile thread fails the load, it does not abort. `RUST_MIN_STACK` makes every
/// stack `std` asks for 2^62 bytes, which no OS grants.
#[test]
fn check_exits_1_when_the_os_refuses_the_compile_thread() {
    let result = check_with(
        Path::new(EXAMPLE),
        &[("RUST_MIN_STACK", "4611686018427387904")],
    );
    assert_eq!(result.status.code(), Some(1), "{}", result.stderr);
    assert_eq!(result.stdout, "");
    assert!(
        result.stderr.contains("cannot start a thread"),
        "{}",
        result.stderr
    );
}

#[test]
fn a_usage_error_exits_2_with_the_usage() {
    let output = binary().arg("--bogus").output().expect("runs");
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8(output.stderr).expect("UTF-8");
    assert!(
        stderr.contains("--bogus") && stderr.contains("Usage:"),
        "{stderr}"
    );
    assert_eq!(output.stdout, b"");
}

#[test]
fn version_and_help_print_and_exit_0() {
    let version = binary().arg("--version").output().expect("runs");
    assert_eq!(version.status.code(), Some(0));
    let text = String::from_utf8(version.stdout).expect("UTF-8");
    assert_eq!(
        text,
        format!("foulwaf-spoa {}\n", env!("CARGO_PKG_VERSION"))
    );
    let help = binary().arg("--help").output().expect("runs");
    assert_eq!(help.status.code(), Some(0));
    assert!(
        String::from_utf8(help.stdout)
            .expect("UTF-8")
            .contains("--check")
    );
}

#[test]
fn a_unix_bind_is_refused_at_start_with_exit_1() {
    let dir = tempfile::tempdir().expect("a directory");
    let text = format!(
        "bind: unix:///tmp/foulwaf-test.sock\n{}",
        application("SecRuleEngine On")
    );
    let output = binary()
        .arg("--config")
        .arg(config_in(&dir, &text))
        .output()
        .expect("runs");
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8(output.stderr).expect("UTF-8");
    assert!(
        stderr.contains("foulwaf-test.sock") && stderr.contains("TCP"),
        "{stderr}"
    );
}

// ----------------------------------------------------------------------------------------------- the agent

/// The agent's config: one application, `main`, with `rule` for its only directive after `SecRuleEngine On`.
fn agent_config(bind: SocketAddr, metrics: SocketAddr, log: &str, rule: &str) -> String {
    let directives = format!("SecRuleEngine On\n{rule}");
    format!(
        "bind: {bind}\nmetrics:\n  bind: {metrics}\n{log}queue_timeout: 60s\ndefault_application: main\n\
         applications:\n  - name: main\n    evaluation_timeout: 2s\n    directives: {directives:?}\n"
    )
}

const DENY: &str = r#"SecRule ARGS:x "@streq bad" "id:1,phase:2,deny,status:403""#;
const PASS: &str = r#"SecRule ARGS:x "@streq bad" "id:2,phase:2,pass""#;

/// A running `foulwaf-spoa`. Dropping it kills it, so that a failed test leaves nothing behind.
struct Agent {
    child: Child,
    dir: tempfile::TempDir,
    bind: SocketAddr,
    metrics: SocketAddr,
}

impl Agent {
    /// Starts it on free ports with `log` (lines of config) and `rule`, and returns once `/readyz` says 200. An agent
    /// that exits because one of its ports was taken is started again on others, up to `ATTEMPTS` times.
    fn start(log: &str, rule: &str) -> Self {
        Self::start_from(binary, log, rule)
    }

    /// [`start`](Self::start), with the command that runs the binary.
    fn start_from(binary: fn() -> Command, log: &str, rule: &str) -> Self {
        const ATTEMPTS: usize = 5;
        let mut attempt = 1;
        loop {
            match Self::try_start(binary(), log, rule) {
                Ok(agent) => return agent,
                // "Address already in use" from glibc and macOS, "Address in use" from musl.
                Err(stderr) if attempt < ATTEMPTS && stderr.contains("in use (os error") => {
                    attempt += 1;
                }
                Err(stderr) => panic!("the agent exited early:\n{stderr}"),
            }
        }
    }

    /// Starts it on free ports, and returns once `/readyz` says 200, or with its stderr once it has exited.
    fn try_start(mut binary: Command, log: &str, rule: &str) -> Result<Self, String> {
        let dir = tempfile::tempdir().expect("a directory");
        let (bind, metrics) = (free_addr(), free_addr());
        let config = config_in(&dir, &agent_config(bind, metrics, log, rule));
        let stderr = File::create(dir.path().join("stderr.log")).expect("a log file");
        let child = binary
            .arg("--config")
            .arg(config)
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .expect("starts the agent");
        let mut agent = Self {
            child,
            dir,
            bind,
            metrics,
        };
        // A 200 can come from another test's agent that took the metrics port, while this one is exiting: the agent is
        // ready only once its SPOE port is taken too, which it binds after its metrics port.
        let ready = eventually("/readyz to say 200", || {
            if agent.child.try_wait().expect("polls the child").is_some() {
                return Some(false);
            }
            (get(agent.metrics, "/readyz").map(|(status, _)| status) == Some(200)
                && TcpListener::bind(agent.bind).is_err())
            .then_some(true)
        });
        if ready {
            Ok(agent)
        } else {
            Err(agent.stderr())
        }
    }

    fn stderr(&self) -> String {
        fs::read_to_string(self.dir.path().join("stderr.log")).expect("reads the log")
    }

    /// Rewrites the config file with `rule`, as an operator would before a SIGHUP.
    fn rewrite(&self, log: &str, rule: &str) {
        let text = agent_config(self.bind, self.metrics, log, rule);
        fs::write(self.dir.path().join("foulwaf.yaml"), text).expect("rewrites");
    }

    fn signal(&self, name: &str) {
        let status = Command::new("kill")
            .arg(format!("-{name}"))
            .arg(self.child.id().to_string())
            .status()
            .expect("runs kill");
        assert!(status.success(), "kill -{name}");
    }

    /// The exit status, once the agent has exited.
    fn exited(&mut self) -> ExitStatus {
        eventually("the agent to exit", || {
            self.child.try_wait().expect("polls the child")
        })
    }

    /// HAProxy's side of a connection, handshake done.
    fn connect(&self) -> Haproxy {
        let stream = TcpStream::connect(self.bind).expect("connects");
        stream
            .set_read_timeout(Some(DEADLINE))
            .expect("sets a timeout");
        let mut haproxy = Haproxy { stream, next: 1 };
        haproxy.send(&spec::haproxy_hello(&spec::Hello::default()));
        let hello = spec::agent_hello(&haproxy.frame());
        // What the agent offers to a HAPROXY-HELLO of the default `tune.bufsize` (D17).
        assert_eq!(hello.version, "2.0");
        assert_eq!(hello.max_frame_size, 16380);
        assert_eq!(hello.capabilities, "pipelining");
        haproxy
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        // It has exited already in a test that waited for it; killing a gone process is an error to ignore.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The status and body of `GET path` on `addr`, or `None` while nothing listens there.
fn get(addr: SocketAddr, path: &str) -> Option<(u16, String)> {
    let (head, body) = exchange(addr, path, "")?;
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    Some((status, String::from_utf8(body).ok()?))
}

/// The head and body of `GET path` on `addr` with the header lines `headers`, or `None` while nothing listens there.
fn exchange(addr: SocketAddr, path: &str, headers: &str) -> Option<(String, Vec<u8>)> {
    let mut stream = TcpStream::connect(addr).ok()?;
    stream.set_read_timeout(Some(ANSWER)).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: test\r\n{headers}Connection: close\r\n\r\n"
    )
    .ok()?;
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).ok()?;
    let end = bytes.windows(4).position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8(bytes[..end].to_vec()).ok()?;
    Some((head, bytes.split_off(end + 4)))
}

struct Haproxy {
    stream: TcpStream,
    next: u64,
}

impl Haproxy {
    fn send(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).expect("sends");
    }

    fn frame(&mut self) -> Vec<u8> {
        let mut length = [0; 4];
        self.stream.read_exact(&mut length).expect("a frame");
        let rest = usize::try_from(u32::from_be_bytes(length)).expect("fits");
        let mut body = vec![0; rest];
        self.stream.read_exact(&mut body).expect("a whole frame");
        [length.as_slice(), &body].concat()
    }

    /// NOTIFY with `coraza-req` for `GET /?x=bad`, and its ACK.
    fn request(&mut self) -> spec::Ack {
        self.request_with(Vec::new())
    }

    /// As `request`, with more arguments in the message.
    fn request_with(&mut self, more: Vec<(&str, Data<'_>)>) -> spec::Ack {
        let stream = self.next;
        self.next += 1;
        let headers = spec::hdrs_bin(&[(b"host".as_slice(), b"example.test".as_slice())]);
        let mut args = vec![
            ("app", Data::String(b"main")),
            ("src-ip", Data::Ipv4(Ipv4Addr::LOCALHOST)),
            ("src-port", Data::Int32(40000)),
            ("method", Data::String(b"GET")),
            ("path", Data::String(b"/")),
            ("query", Data::String(b"x=bad")),
            ("version", Data::String(b"1.1")),
            ("headers", Data::Binary(&headers)),
        ];
        args.extend(more);
        let message = Message {
            name: "coraza-req",
            args,
        };
        self.send(&spec::notify(stream, 1, &[message]));
        let ack = spec::ack(&self.frame());
        assert_eq!((ack.stream_id, ack.frame_id), (stream, 1));
        ack
    }

    /// Reads to the end of the stream; it must be the agent's goodbye, AGENT-DISCONNECT 0, and nothing else. Then
    /// HAProxy closes too, which ends the agent's lingering close.
    fn goodbye(mut self) {
        let goodbye = spec::agent_disconnect(&self.frame());
        assert_eq!(goodbye.status_code, 0, "{}", goodbye.message);
        let mut rest = Vec::new();
        self.stream
            .read_to_end(&mut rest)
            .expect("reads to the end");
        assert!(rest.is_empty(), "no frame after the goodbye: {rest:?}");
    }
}

/// Each of `samples` is a line of the text exposition `metrics`.
fn assert_samples(metrics: &str, samples: &[&str]) {
    for sample in samples {
        assert!(
            metrics.lines().any(|line| line == *sample),
            "{sample} in {metrics}"
        );
    }
}

/// D163: the async executor's gauges, and on Linux the process's.
fn assert_process_metrics(metrics: &str) {
    let process: &[&str] = if cfg!(target_os = "linux") {
        &["process_threads ", "process_resident_memory_bytes "]
    } else {
        &[]
    };
    for name in ["foulwaf_executor_workers ", "foulwaf_executor_tasks "]
        .iter()
        .chain(process)
    {
        assert!(
            metrics.lines().any(|line| line.starts_with(name)),
            "{name} in {metrics}"
        );
    }
}

fn var<'ack>(ack: &'ack spec::Ack, name: &str) -> Option<&'ack Value> {
    ack.vars
        .iter()
        .find(|var| var.name == name)
        .map(|var| &var.value)
}

fn text(value: &str) -> Value {
    Value::Text(value.to_owned())
}

/// The directives of the example config's application, as the agent reads them.
fn example_directives() -> String {
    let file = foulwaf_runtime::ConfigFile::read(Path::new(EXAMPLE)).expect("the example config");
    let application = file.config().applications.first().expect("an application");
    application.directives.clone()
}

/// D224: the guard of the example config, the one rule the reference config relies on to deny a body that HAProxy cut,
/// denies a NOTIFY whose `body-size` is over its `body-len` (what `haproxy.cfg` sends for a body it cut), and lets a
/// whole body through.
#[test]
fn the_example_config_s_guard_denies_a_body_larger_than_the_agent_was_sent() {
    let agent = Agent::start("", &example_directives());
    let mut haproxy = agent.connect();
    let body = |size| {
        vec![
            ("query", Data::String(b"x=ok")),
            ("body", Data::Binary(b"hello")),
            ("body-len", Data::Int64(5)),
            ("body-size", Data::Int64(size)),
        ]
    };

    let whole = haproxy.request_with(body(5));
    assert_eq!(var(&whole, "action"), None);
    assert_eq!(var(&whole, "rules_hit"), Some(&Value::Int(0)));

    let cut = haproxy.request_with(body(6));
    assert_eq!(var(&cut, "action"), Some(&text("deny")));
    assert_eq!(var(&cut, "status"), Some(&Value::Int(403)));
    assert_eq!(var(&cut, "ruleid"), Some(&Value::Int(10001)));
}

/// The example config includes `coraza.conf-recommended`, which only detects, and switches the engine on after it: its
/// own rule denies, and so does the file's rule on a body that does not parse.
#[test]
fn the_example_config_denies_with_the_recommended_rules() {
    let agent = Agent::start("", &example_directives());
    let mut haproxy = agent.connect();

    let own = haproxy.request();
    assert_eq!(var(&own, "action"), Some(&text("deny")));
    assert_eq!(var(&own, "status"), Some(&Value::Int(403)));
    assert_eq!(var(&own, "ruleid"), Some(&Value::Int(1)));

    let headers = spec::hdrs_bin(&[
        (b"host".as_slice(), b"example.test".as_slice()),
        (b"content-type".as_slice(), b"application/json".as_slice()),
    ]);
    let json = |body: &'static [u8]| {
        let size = i64::try_from(body.len()).expect("a few bytes");
        vec![
            ("query", Data::String(b"x=ok")),
            ("headers", Data::Binary(&headers)),
            ("body", Data::Binary(body)),
            ("body-len", Data::Int64(size)),
            ("body-size", Data::Int64(size)),
        ]
    };
    let parsed = haproxy.request_with(json(br#"{"a":1}"#));
    assert_eq!(var(&parsed, "action"), None);

    let malformed = haproxy.request_with(json(br#"{"a":"#));
    assert_eq!(var(&malformed, "action"), Some(&text("deny")));
    assert_eq!(var(&malformed, "status"), Some(&Value::Int(400)));
    assert_eq!(var(&malformed, "ruleid"), Some(&Value::Int(200_002)));
}

/// D15, D240: a client that a list denies gets the variables of any deny that no rule made, and one that a list allows
/// those of a pass with nothing matched, whatever its request holds.
#[test]
fn a_list_denies_and_allows_with_the_variables_of_the_contract() {
    let dir = tempfile::tempdir().expect("a directory");
    let (banned, office) = (dir.path().join("banned"), dir.path().join("office"));
    fs::write(&banned, "192.0.2.0/24\n").expect("writes the list");
    fs::write(&office, "192.0.2.7\n").expect("writes the list");
    let access = format!(
        "lists:\n  - {{name: banned, sources: [{{file: {banned:?}}}]}}\n  - {{name: office, sources: [{{file: {office:?}}}]}}\nallow: {{lists: [office]}}\ndeny: {{lists: [banned]}}\n"
    );
    let agent = Agent::start(&access, DENY);
    let mut haproxy = agent.connect();
    let mut answer = |client: [u8; 4]| {
        let ack = haproxy.request_with(vec![
            ("id", Data::String(b"r1")),
            ("src-ip", Data::Ipv4(client.into())),
        ]);
        let mut vars: Vec<(String, Value)> = ack
            .vars
            .into_iter()
            .map(|var| (var.name, var.value))
            .collect();
        vars.sort_by(|one, other| one.0.cmp(&other.0));
        vars
    };
    let named = |vars: &[(&str, Value)]| -> Vec<(String, Value)> {
        vars.iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect()
    };

    assert_eq!(
        answer([192, 0, 2, 1]),
        named(&[
            ("action", text("deny")),
            ("anomaly_score", Value::Int(0)),
            ("data", text("")),
            ("id", text("r1")),
            ("rule_ids", text("")),
            ("ruleid", Value::Int(0)),
            ("rules_hit", Value::Int(0)),
            ("status", Value::Int(403)),
        ])
    );
    // `x=bad`, which the rule denies for any other client.
    assert_eq!(
        answer([192, 0, 2, 7]),
        named(&[
            ("anomaly_score", Value::Int(0)),
            ("id", text("r1")),
            ("rule_ids", text("")),
            ("rules_hit", Value::Int(0)),
        ])
    );
    assert!(answer([198, 51, 100, 1]).contains(&("ruleid".to_owned(), Value::Int(1))));

    let (_, metrics) = get(agent.metrics, "/metrics").expect("the metrics");
    let count = |parts: &[&str]| {
        metrics
            .lines()
            .filter(|line| parts.iter().all(|part| line.contains(part)))
            .count()
    };
    let access = "foulwaf_access_total{";
    assert_eq!(
        count(&[access, "action=\"deny\"", "list=\"banned\"", "} 1"]),
        1
    );
    assert_eq!(
        count(&[access, "action=\"allow\"", "list=\"office\"", "} 1"]),
        1
    );
    assert_eq!(count(&["foulwaf_list_entries{", "} 1"]), 2);
}

/// The `geo_*` variables of `ack`, by name.
fn geo(ack: spec::Ack) -> Vec<(String, Value)> {
    let mut vars: Vec<(String, Value)> = ack
        .vars
        .into_iter()
        .filter(|var| var.name.starts_with("geo_"))
        .map(|var| (var.name, var.value))
        .collect();
    vars.sort_by(|one, other| one.0.cmp(&other.0));
    vars
}

/// D249: what the test databases say of a client is in the ACK of a pass, of a rule's deny, of an `allow` and of a
/// `log_only` deny, and not in that of a list's deny. The values are those of the databases' JSON sources.
#[test]
fn an_ack_says_where_the_databases_place_the_client() {
    let data =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/geoip/tests/fixtures/test-data");
    let database = |key: &str, name: &str| format!("{key}: {:?}", data.join(name));
    let country = database("country", "GeoLite2-Country-Test.mmdb");
    let asn = database("asn", "GeoLite2-ASN-Test.mmdb");
    let both = format!("geo: {{{country}, {asn}}}\n");
    let dir = tempfile::tempdir().expect("a directory");
    let list = dir.path().join("list");
    fs::write(&list, "89.160.20.112\n").expect("writes the list");
    let listed = |block: &str| {
        format!("{both}lists: [{{name: listed, sources: [{{file: {list:?}}}]}}]\n{block}\n")
    };
    let named = |vars: &[(&str, Value)]| -> Vec<(String, Value)> {
        vars.iter()
            .map(|(name, value)| ((*name).to_owned(), value.clone()))
            .collect()
    };
    let system = [
        ("geo_as_org", text("Bredband2 AB")),
        ("geo_asn", Value::Int(29_518)),
    ];
    let place = [
        ("geo_continent", text("EU")),
        ("geo_country", text("SE")),
        ("geo_registered_country", text("DE")),
    ];
    let all = named(&[system.as_slice(), &place].concat());
    let ask = |agent: &Agent, client: [u8; 4], query: &'static [u8]| {
        agent.connect().request_with(vec![
            ("src-ip", Data::Ipv4(client.into())),
            ("query", Data::String(query)),
        ])
    };
    let linkoping = [89, 160, 20, 112];

    let agent = Agent::start(&both, DENY);
    let denied = ask(&agent, linkoping, b"x=bad");
    assert_eq!(var(&denied, "action"), Some(&text("deny")));
    assert_eq!(geo(denied), all);
    assert_eq!(geo(ask(&agent, linkoping, b"x=ok")), all);
    // In one database only, then in neither.
    let london = named(&[
        ("geo_continent", text("EU")),
        ("geo_country", text("GB")),
        ("geo_registered_country", text("US")),
    ]);
    assert_eq!(geo(ask(&agent, [81, 2, 69, 142], b"x=ok")), london);
    let google = named(&[
        ("geo_as_org", text("Google Inc.")),
        ("geo_asn", Value::Int(15_169)),
    ]);
    assert_eq!(geo(ask(&agent, [1, 0, 0, 1], b"x=ok")), google);
    assert_eq!(geo(ask(&agent, [127, 0, 0, 1], b"x=ok")), []);

    for (config, expected) in [
        (String::new(), named(&[])),
        (format!("geo: {{{country}}}\n"), named(&place)),
        (format!("geo: {{{asn}}}\n"), named(&system)),
        (listed("allow: {lists: [listed]}"), all.clone()),
        (listed("deny: {lists: [listed], log_only: true}"), all),
        (listed("deny: {lists: [listed]}"), named(&[])),
    ] {
        let agent = Agent::start(&config, DENY);
        assert_eq!(geo(ask(&agent, linkoping, b"x=ok")), expected, "{config}");
    }
}

/// D240, D249, D250: a client that its country denies gets the variables of a list's deny, and where it is; one that
/// `asn` allows passes whatever its request holds. Both on one connection.
#[test]
fn a_country_denies_and_an_as_number_allows_with_the_location() {
    let data =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/geoip/tests/fixtures/test-data");
    let agent = Agent::start(
        &format!(
            "geo: {{country: {:?}, asn: {:?}}}\nallow: {{asn: {{in: 15169}}}}\ndeny: {{country: {{in: [NO, SE]}}}}\n",
            data.join("GeoLite2-Country-Test.mmdb"),
            data.join("GeoLite2-ASN-Test.mmdb")
        ),
        DENY,
    );
    let mut haproxy = agent.connect();
    let mut ask = |client: [u8; 4]| {
        haproxy.request_with(vec![
            ("src-ip", Data::Ipv4(client.into())),
            ("query", Data::String(b"x=bad")),
        ])
    };
    let denied = ask([89, 160, 20, 112]);
    assert_eq!(var(&denied, "action"), Some(&text("deny")));
    assert_eq!(var(&denied, "status"), Some(&Value::Int(403)));
    assert_eq!(var(&denied, "ruleid"), Some(&Value::Int(0)));
    assert_eq!(var(&denied, "rules_hit"), Some(&Value::Int(0)));
    assert_eq!(var(&denied, "geo_country"), Some(&text("SE")));
    assert_eq!(var(&denied, "geo_asn"), Some(&Value::Int(29_518)));

    let allowed = ask([1, 0, 0, 1]);
    assert_eq!(var(&allowed, "action"), None);
    assert_eq!(var(&allowed, "geo_asn"), Some(&Value::Int(15_169)));

    // Neither: the rule denies.
    let ruled = ask([81, 2, 69, 142]);
    assert_eq!(var(&ruled, "ruleid"), Some(&Value::Int(1)));
}

/// D243: the query string of a URL reaches neither the logs of the agent, those of its HTTP client included, nor its
/// metrics, nor `--check`; and a stop waits neither for a download nor for the next one.
#[cfg(feature = "lists-http")]
#[test]
fn the_secret_of_a_list_s_url_is_in_no_output_of_the_agent() {
    // Takes the connection, and never answers.
    let listener = TcpListener::bind("127.0.0.1:0").expect("binds");
    listener.set_nonblocking(true).expect("sets it");
    let (silent, closed) = (listener.local_addr().expect("an address"), free_addr());
    let lists = |max_bytes: &str| {
        format!(
            "log_filter: trace\nlists:\n  - name: banned\n    sources:\n      - {{http: 'https://{closed}/a?s3cret', max_bytes: {max_bytes}}}\n      - {{http: 'https://{silent}/b?s3cret'}}\ndeny: {{lists: [banned]}}\n"
        )
    };
    // A proxy that is not there: the downloads do not go through it.
    let proxied = || {
        let mut command = binary();
        command.env("HTTPS_PROXY", "http://127.0.0.1:1");
        command
    };
    let mut agent = Agent::start_from(proxied, &lists("1"), DENY);
    let failed = |agent: &Agent| {
        let stderr = agent.stderr();
        stderr
            .contains("cannot download the source of a list")
            .then_some(stderr)
    };
    let stderr = eventually("a failed download", || failed(&agent));
    assert!(stderr.contains(&format!("https://{closed}/a")), "{stderr}");
    let (_, metrics) = get(agent.metrics, "/metrics").expect("the metrics");
    assert!(metrics.contains("foulwaf_list_fetch_total{"), "{metrics}");

    let config = agent.dir.path().join("foulwaf.yaml");
    let good = check(&config);
    assert_eq!(good.status.code(), Some(0), "{}", good.stderr);
    agent.rewrite(&lists("none"), DENY);
    let bad = check(&config);
    assert_eq!(bad.status.code(), Some(1));
    agent.signal("HUP");
    eventually("the refused reload", || {
        agent.stderr().contains("reload failed").then_some(())
    });

    // The second source holds the thread.
    let _held = eventually("a direct connection", || listener.accept().ok());
    let started = Instant::now();
    agent.signal("TERM");
    assert_eq!(agent.exited().code(), Some(0));
    assert!(started.elapsed() < Duration::from_secs(5));
    for output in [
        agent.stderr(),
        metrics,
        good.stderr,
        good.stdout,
        bad.stderr,
    ] {
        assert!(!output.contains("s3cret"), "{output}");
    }
}

/// D243.
#[cfg(not(feature = "lists-http"))]
#[test]
fn a_build_without_http_lists_refuses_them() {
    let dir = tempfile::tempdir().expect("a directory");
    let result = check(&config_in(
        &dir,
        "bind: 127.0.0.1:9000\nlists: [{name: banned, sources: [{http: 'https://lists.test/a?s3cret'}]}]\n",
    ));
    assert_eq!(result.status.code(), Some(1));
    assert!(
        result.stderr.contains("the cargo feature `lists-http`"),
        "{}",
        result.stderr
    );
    assert!(!result.stderr.contains("s3cret"), "{}", result.stderr);
}

/// D256: the API key of a LAPI, and what is in the place of its file's path, reach neither the logs of the agent, those
/// of its HTTP client included, nor its metrics, nor `--check`; and a stop does not wait for a pull.
#[cfg(feature = "crowdsec")]
#[test]
fn the_api_key_of_a_lapi_is_in_no_output_of_the_agent() {
    let lapi = TcpListener::bind("127.0.0.1:0").expect("binds");
    let url = format!("http://{}", lapi.local_addr().expect("an address"));
    let lists = |key: &str| {
        format!(
            "log_filter: trace\nlists:\n  - name: bans\n    sources: [{{crowdsec: '{url}', api_key_file: {key}, interval: 1s}}]\ndeny: {{lists: [bans]}}\n"
        )
    };
    let keys = tempfile::tempdir().expect("a directory");
    let key = keys.path().join("key");
    std::fs::write(&key, "s3cret\n").expect("writes the key");
    let mut agent = Agent::start_from(binary, &lists(&key.display().to_string()), DENY);

    let (mut pull, _) = lapi.accept().expect("the first pull");
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        pull.read_exact(&mut byte).expect("a request");
        head.extend(byte);
    }
    assert!(String::from_utf8_lossy(&head).contains("x-api-key: s3cret\r\n"));
    let body = r#"{"new":[{"id":1,"type":"ban","scope":"Ip","value":"192.0.2.1","duration":"4h","origin":"cscli"}]}"#;
    write!(
        pull,
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .expect("answers");
    let decisions = r#"foulwaf_crowdsec_decisions{list="bans",type="ban",origin="cscli"} 1"#;
    let metrics = eventually("the ban", || {
        let (_, metrics) = get(agent.metrics, "/metrics")?;
        metrics.contains(decisions).then_some(metrics)
    });

    let config = agent.dir.path().join("foulwaf.yaml");
    let good = check(&config);
    assert_eq!(good.status.code(), Some(0), "{}", good.stderr);
    // The key where the path of its file goes.
    agent.rewrite(&lists("s3cret"), DENY);
    let bad = check(&config);
    assert_eq!(bad.status.code(), Some(1));
    assert!(bad.stderr.contains("cannot read `api_key_file`"));
    agent.signal("HUP");
    eventually("the refused reload", || {
        agent.stderr().contains("reload failed").then_some(())
    });

    // The refused reload stopped nothing: the next pull comes, and is not answered.
    let _held = lapi.accept().expect("the second pull");
    let started = Instant::now();
    agent.signal("TERM");
    assert_eq!(agent.exited().code(), Some(0));
    assert!(started.elapsed() < Duration::from_secs(5));
    for output in [
        agent.stderr(),
        metrics,
        good.stderr,
        good.stdout,
        bad.stderr,
        bad.stdout,
    ] {
        assert!(!output.contains("s3cret"), "{output}");
    }
}

/// D256.
#[cfg(not(feature = "crowdsec"))]
#[test]
fn a_build_without_crowdsec_refuses_its_source() {
    let dir = tempfile::tempdir().expect("a directory");
    let result = check(&config_in(
        &dir,
        "bind: 127.0.0.1:9000\nlists: [{name: bans, sources: [{crowdsec: 'http://127.0.0.1:8080', api_key_file: key}]}]\n",
    ));
    assert_eq!(result.status.code(), Some(1));
    assert!(
        result.stderr.contains("the cargo feature `crowdsec`"),
        "{}",
        result.stderr
    );
}

#[test]
fn the_agent_serves_reloads_on_sighup_and_drains_on_sigterm() {
    let json = "log_level: info\nlog_format: json\n";
    let mut agent = Agent::start(json, DENY);

    // Serves: HELLO, NOTIFY, ACK.
    let mut haproxy = agent.connect();
    let ack = haproxy.request();
    assert_eq!(var(&ack, "action"), Some(&text("deny")));
    assert_eq!(var(&ack, "status"), Some(&Value::Int(403)));
    assert_eq!(var(&ack, "ruleid"), Some(&Value::Int(1)));

    // The endpoints.
    assert_eq!(
        get(agent.metrics, "/healthz"),
        Some((200, "ok\n".to_owned()))
    );
    assert_eq!(
        get(agent.metrics, "/readyz").map(|(status, _)| status),
        Some(200)
    );
    let (status, metrics) = get(agent.metrics, "/metrics").expect("answers");
    assert_eq!(status, 200);
    // D162: the connection is open, and its one request answered.
    assert_samples(
        &metrics,
        &[
            "foulwaf_requests_total{application=\"main\"} 1",
            "foulwaf_spoe_connections 1",
            "foulwaf_spoe_connections_total 1",
            "foulwaf_spoe_in_flight 0",
        ],
    );
    assert_process_metrics(&metrics);
    assert!(get(agent.metrics, "/nothing").is_some_and(|(status, _)| status == 404));

    // A scrape that accepts protobuf gets the latencies as native histograms (D160).
    let (head, body) = exchange(
        agent.metrics,
        "/metrics",
        "Accept: application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited\r\n",
    )
    .expect("answers");
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: application/vnd.google.protobuf;"),
        "{head}"
    );
    let families = scraped::decode(&body);
    let family = scraped::family(&families, "foulwaf_handle_spoe_duration_seconds")
        .expect("the request was timed");
    assert_eq!(family.kind, Some(exposition::HISTOGRAM));
    let metric = &family.metric[0];
    let histogram = metric.histogram.as_ref().expect("a histogram");
    assert!(scraped::is_native(histogram), "{histogram:?}");
    assert_eq!(scraped::label(metric, "application"), Some("main"));

    // SIGHUP: the new rule set answers, on the same connection, once the reload is done.
    agent.rewrite(json, PASS);
    agent.signal("HUP");
    let reloaded = eventually("the reloaded rules to answer", || {
        let ack = haproxy.request();
        var(&ack, "action").is_none().then_some(ack)
    });
    assert_eq!(var(&reloaded, "status"), None);
    let (_, metrics) = get(agent.metrics, "/metrics").expect("answers");
    assert_samples(&metrics, &["foulwaf_reload_total{result=\"reloaded\"} 1"]);
    // D161: the replaced program's `ruleset_info` is gone, not left at 0.
    let infos = metrics
        .lines()
        .filter(|line| line.starts_with("foulwaf_ruleset_info{"))
        .collect::<Vec<_>>();
    assert!(
        matches!(infos.as_slice(), [info] if info.ends_with(" 1")),
        "{infos:?}"
    );

    // SIGTERM. A client that has connected and said nothing holds the drain open until its budget (60s + 2s), far
    // past what the test waits: `/readyz` is seen at 503 while the agent is still up, whatever the machine. It
    // connects first and is accepted first: once the second connection has its HELLO answered, the first has been
    // accepted.
    let silent = TcpStream::connect(agent.bind).expect("connects");
    let mut last = agent.connect();
    last.request();
    agent.signal("TERM");

    // `/readyz` goes 503 at the start of the drain, and the listener closes.
    eventually("/readyz to say 503", || {
        (get(agent.metrics, "/readyz").map(|(status, _)| status) == Some(503)).then_some(())
    });
    assert_eq!(
        get(agent.metrics, "/healthz").map(|(status, _)| status),
        Some(200)
    );
    eventually("the listener to close", || {
        TcpStream::connect(agent.bind).is_err().then_some(())
    });

    // Each connection past its handshake says goodbye and closes.
    haproxy.goodbye();
    last.goodbye();

    // The agent waits for the silent one, which has no handshake to end. It closes: the agent exits 0 at once,
    // not at the end of its budget.
    assert!(agent.child.try_wait().expect("polls the child").is_none());
    drop(silent);
    assert_eq!(agent.exited().code(), Some(0), "{}", agent.stderr());

    // The logs are JSON, one flat object a line (`level` and `message` at the top, as zerolog writes them).
    let log = agent.stderr();
    assert!(
        log.lines()
            .all(|line| line.starts_with('{') && line.ends_with('}')),
        "{log}"
    );
    assert!(
        log.lines().any(|line| line.contains("\"level\":\"INFO\"")
            && line.contains("\"message\":\"listening\"")
            && line.contains("\"addr\":")),
        "{log}"
    );
    assert!(!log.contains("\"fields\""), "{log}");
    assert!(
        log.contains("\"message\":\"shutting down: draining the connections\""),
        "{log}"
    );
}

#[test]
fn a_bad_rule_set_on_sighup_keeps_the_old_one_and_the_agent_up() {
    let log = "log_level: info\nlog_format: console\n";
    let mut agent = Agent::start(log, DENY);
    let mut haproxy = agent.connect();
    assert_eq!(var(&haproxy.request(), "action"), Some(&text("deny")));

    agent.rewrite(log, "SecRule ARGS @bogus x");
    agent.signal("HUP");
    eventually("the failed reload to be logged", || {
        agent.stderr().contains("reload failed").then_some(())
    });
    assert_eq!(var(&haproxy.request(), "action"), Some(&text("deny")));

    agent.signal("INT");
    haproxy.goodbye();
    assert_eq!(agent.exited().code(), Some(0), "{}", agent.stderr());
    let stderr = agent.stderr();
    assert!(stderr.contains(" ERROR "), "text, not JSON: {stderr}");
    assert!(!stderr.contains('{'), "text, not JSON: {stderr}");
}

/// D223: a reload of a `max_connections` the limit on open files has no room for fails as a reload of a bad rule set
/// does: the reason is logged, the old programs stay and the agent serves.
#[test]
fn a_max_connections_over_the_open_files_on_sighup_keeps_the_old_config_and_the_agent_up() {
    let log = "log_level: info\nlog_format: console\n";
    let mut agent = Agent::start_from(binary_under_1024, log, DENY);
    let mut haproxy = agent.connect();
    assert_eq!(var(&haproxy.request(), "action"), Some(&text("deny")));

    // The rule changes too: a reload that went through would stop denying.
    let over = FITS + 1;
    agent.rewrite(&format!("{log}max_connections: {over}\n"), PASS);
    agent.signal("HUP");
    eventually("the failed reload to be logged", || {
        agent.stderr().contains("reload failed").then_some(())
    });
    let stderr = agent.stderr();
    assert!(
        stderr.contains(&format!("`max_connections` {over} needs 1025 open files")),
        "{stderr}"
    );
    assert_eq!(var(&haproxy.request(), "action"), Some(&text("deny")));

    // The most that fits: the reload goes through, with a warning that the cap itself needs a restart.
    agent.rewrite(&format!("{log}max_connections: {FITS}\n"), PASS);
    agent.signal("HUP");
    eventually("the reload to apply", || {
        var(&haproxy.request(), "action").is_none().then_some(())
    });
    let stderr = agent.stderr();
    assert!(stderr.contains("need a restart"), "{stderr}");

    agent.signal("INT");
    haproxy.goodbye();
    assert_eq!(agent.exited().code(), Some(0), "{}", agent.stderr());
}

#[test]
fn the_rule_profile_serves_the_costliest_rules_and_their_counters() {
    // Under `metrics:`, which `agent_config` writes just before.
    let profile = "  rule_profile:\n    endpoint: true\n    prometheus: true\n";
    let mut agent = Agent::start(profile, DENY);
    let ack = agent.connect().request();
    assert_eq!(var(&ack, "ruleid"), Some(&Value::Int(1)));

    let (status, rules) =
        get(agent.metrics, "/debug/rules?application=main&top=5").expect("answers");
    assert_eq!(status, 200, "{rules}");
    assert!(
        rules.contains("\"rule_id\":1,\"phase\":2,\"evaluations\":1,"),
        "{rules}"
    );
    assert_eq!(
        get(agent.metrics, "/debug/rules?application=other").map(|(status, _)| status),
        Some(404)
    );
    let (_, metrics) = get(agent.metrics, "/metrics").expect("answers");
    assert!(
        metrics.contains("foulwaf_rule_evaluations_total{application=\"main\",rule_id=\"1\"} 1\n"),
        "{metrics}"
    );
    assert!(
        metrics
            .contains("foulwaf_rule_evaluation_seconds_total{application=\"main\",rule_id=\"1\"} "),
        "{metrics}"
    );
    // A protobuf scrape carries them too (D191).
    let (_, body) = exchange(
        agent.metrics,
        "/metrics",
        "Accept: application/vnd.google.protobuf;proto=io.prometheus.client.MetricFamily;encoding=delimited\r\n",
    )
    .expect("answers");
    let families = scraped::decode(&body);
    for name in [
        "foulwaf_rule_evaluation_seconds_total",
        "foulwaf_rule_evaluations_total",
    ] {
        let family = scraped::family(&families, name).expect("exposed");
        assert_eq!(family.kind, Some(exposition::COUNTER), "{name}");
    }
    let samples = scraped::counter_samples(&families, "foulwaf_rule_evaluation");
    assert!(
        samples.contains(
            &"foulwaf_rule_evaluations_total{application=\"main\",rule_id=\"1\"} 1".to_owned()
        ),
        "{samples:?}"
    );
    agent.signal("TERM");
    assert_eq!(agent.exited().code(), Some(0));
}

#[test]
fn log_level_filters_what_the_agent_says() {
    let mut agent = Agent::start("log_level: warn\n", DENY);
    agent.signal("TERM");
    assert_eq!(agent.exited().code(), Some(0));
    assert_eq!(
        agent.stderr(),
        "",
        "nothing at warn: it listens and drains without a warning"
    );
}

/// D245: the spans of a failed export are counted in `/metrics`, where each reason is there from the start.
#[test]
fn the_spans_of_a_failed_export_are_in_the_metrics() {
    let tracing = "tracing:\n  otlp_endpoint: http://localhost:1\n  sample_ratio: 1\n";
    let agent = Agent::start(tracing, DENY);
    let dropped = |reason: &str| {
        let (_, metrics) = get(agent.metrics, "/metrics")?;
        let series = format!("foulwaf_otlp_dropped_total{{reason=\"{reason}\"}} ");
        let value = metrics
            .lines()
            .find_map(|line| line.strip_prefix(&series))?;
        value.parse::<u64>().ok()
    };
    for reason in ["buffer_full", "queue_full", "export_failed"] {
        assert_eq!(dropped(reason), Some(0), "{reason}");
    }

    agent.connect().request();

    eventually("the failed export to be counted", || {
        dropped("export_failed").filter(|spans| *spans > 0)
    });
    assert!(agent.stderr().contains("cannot export the traces"));
}

/// D170: at `info` a request adds no line (D32); a `log_filter` that a SIGHUP brings shows a request's spans, from
/// its connection down to each phase on the worker thread; a bad one fails the reload and the one before stays.
#[test]
fn log_filter_applies_on_sighup_and_shows_the_spans_of_a_request() {
    let mut agent = Agent::start("log_level: info\n", DENY);
    let mut haproxy = agent.connect();
    let before = agent.stderr();
    haproxy.request();
    haproxy.request();
    assert_eq!(agent.stderr(), before, "nothing per request at info (D32)");

    let spans = |log: &str| {
        log.lines()
            .filter(|line| {
                line.contains(" TRACE spoe_connection{connection=")
                    && line.contains("}:notify{id=")
                    && line.contains("}:evaluate{application=\"main\" id=")
                    && line
                        .contains("}:request_body: foulwaf_runtime::request: phase done elapsed=")
            })
            .count()
    };
    let filter = "log_level: info\nlog_filter: \"info,foulwaf_spoa::connection=debug,foulwaf_runtime=trace\"\n";
    agent.rewrite(filter, DENY);
    agent.signal("HUP");
    // A connection opened before the filter has no span of its own: a new one has.
    eventually("the spans of a request", || {
        agent.connect().request();
        (spans(&agent.stderr()) > 0).then_some(())
    });
    let log = agent.stderr();
    for phase in ["request_headers", "logging"] {
        assert!(
            log.contains(&format!(
                "}}:{phase}: foulwaf_runtime::request: phase done elapsed="
            )),
            "{log}"
        );
    }

    agent.rewrite("log_filter: \"foulwaf=loud\"\n", DENY);
    agent.signal("HUP");
    eventually("the failed reload to be logged", || {
        agent
            .stderr()
            .contains("`log_filter` \"foulwaf=loud\"")
            .then_some(())
    });
    // D220: the input of a fuzz crash, white space before a multibyte character, is refused like any bad filter, no panic.
    let crash =
        include_str!("../../../fuzz/seeds/runtime_config/log-filter-multibyte-after-space.yaml");
    agent.rewrite(&format!("{crash}\n"), DENY);
    agent.signal("HUP");
    eventually("the reload of the crash input to be logged", || {
        agent
            .stderr()
            .contains("`log_filter` \"1~W.1.4.0")
            .then_some(())
    });
    let seen = spans(&agent.stderr());
    agent.connect().request();
    eventually("the filter before to stay", || {
        (spans(&agent.stderr()) > seen).then_some(())
    });

    agent.signal("TERM");
    haproxy.goodbye();
    assert_eq!(agent.exited().code(), Some(0), "{}", agent.stderr());
}

/// D170: a directive on `notify`'s id traces that request alone, on the worker thread too.
#[test]
fn log_filter_traces_one_request_by_its_id() {
    let mut agent = Agent::start("log_filter: \"warn,[notify{id=2-1-1}]=trace\"\n", DENY);
    let mut first = agent.connect();
    first.request();
    let mut second = agent.connect();
    second.request();
    agent.signal("TERM");
    first.goodbye();
    second.goodbye();
    assert_eq!(agent.exited().code(), Some(0), "{}", agent.stderr());

    let log = agent.stderr();
    assert!(!log.contains("1-1-1"), "{log}");
    for event in [
        ": foulwaf_runtime::pool: evaluated",
        "}:logging: foulwaf_runtime::request: phase done",
    ] {
        assert!(
            log.lines()
                .any(|line| line.contains("notify{id=2-1-1}") && line.contains(event)),
            "{log}"
        );
    }
}

/// D228: `UNIQUE_ID` is the request's id. HAProxy sends none here, so it is the agent's `connection-stream-frame`
/// (D100): of the three requests of the first connection, the rule denies the second.
#[test]
fn unique_id_is_the_id_of_the_request() {
    let rule = r#"SecRule UNIQUE_ID "@streq 1-2-1" "id:3,phase:1,deny,status:403""#;
    let mut agent = Agent::start("", rule);
    let mut haproxy = agent.connect();
    assert_eq!(var(&haproxy.request(), "action"), None);
    let denied = haproxy.request();
    assert_eq!(var(&denied, "action"), Some(&text("deny")));
    assert_eq!(var(&denied, "ruleid"), Some(&Value::Int(3)));
    assert_eq!(var(&haproxy.request(), "action"), None);

    agent.signal("TERM");
    haproxy.goodbye();
    assert_eq!(agent.exited().code(), Some(0), "{}", agent.stderr());
}

#[test]
fn a_second_stop_signal_during_the_drain_exits_1_at_once() {
    let mut agent = Agent::start("log_level: info\n", DENY);
    // Connected and silent: its handshake never ends, so the drain stays open for its budget (60s + 2s).
    let _silent = TcpStream::connect(agent.bind).expect("connects");
    let mut last = agent.connect();
    last.request();
    agent.signal("TERM");
    eventually("/readyz to say 503", || {
        (get(agent.metrics, "/readyz").map(|(status, _)| status) == Some(503)).then_some(())
    });
    assert!(agent.child.try_wait().expect("polls the child").is_none());

    agent.signal("INT");
    assert_eq!(agent.exited().code(), Some(1), "{}", agent.stderr());
    assert!(
        agent.stderr().contains("second stop signal"),
        "{}",
        agent.stderr()
    );
}

/// The config of [`agent_config`]'s shape that no test serves, with `max_connections`.
fn config_with_max_connections(dir: &tempfile::TempDir, max_connections: usize) -> PathBuf {
    let text = format!(
        "bind: 127.0.0.1:9000\nmax_connections: {max_connections}\n{}",
        application(DENY)
    );
    config_in(dir, &text)
}

/// D223: the agent reads its limit on open files, and a `max_connections` that does not fit under it with what the
/// agent needs besides is refused at the start, with both numbers and both remedies.
#[test]
fn a_max_connections_over_the_open_files_is_refused_at_start_with_exit_1() {
    let dir = tempfile::tempdir().expect("a directory");
    let mut child = binary_under_1024()
        .arg("--config")
        .arg(config_with_max_connections(&dir, FITS + 1))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("runs");
    // An agent that starts all the same serves until it is told to stop: the test fails, it does not wait for it.
    let end = Instant::now() + ANSWER;
    let status = loop {
        if let Some(status) = child.try_wait().expect("polls the child") {
            break status;
        }
        if Instant::now() >= end {
            child.kill().expect("kills the agent");
            child.wait().expect("reaps the agent");
            panic!("the agent started");
        }
        sleep(POLL);
    };
    assert_eq!(status.code(), Some(1));
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("a piped stderr")
        .read_to_string(&mut stderr)
        .expect("UTF-8");
    assert!(
        stderr.contains(
            "`max_connections` 833 needs 1025 open files, 192 of them for the rest of the agent, and the limit is \
             1024: lower `max_connections` (the limit leaves it 832) or raise the limit"
        ),
        "{stderr}"
    );
}

#[test]
fn check_of_a_max_connections_over_the_open_files_exits_1_as_a_start_does() {
    let dir = tempfile::tempdir().expect("a directory");
    let over = config_with_max_connections(&dir, FITS + 1);
    let result = check_from(binary_under_1024(), &over, &[]);
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(result.stdout, "");
    assert!(
        result.stderr.contains("the limit is 1024"),
        "{}",
        result.stderr
    );

    let fits = config_with_max_connections(&dir, FITS);
    let result = check_from(binary_under_1024(), &fits, &[]);
    assert_eq!(result.status.code(), Some(0), "{}", result.stderr);
}

/// The example config, with the defaults it states, starts under the usual limit on open files.
#[test]
fn check_says_ok_on_the_example_config_under_1024_open_files() {
    let result = check_from(binary_under_1024(), Path::new(EXAMPLE), &[]);
    assert_eq!(result.status.code(), Some(0), "{}", result.stderr);
}

#[test]
fn check_of_a_unix_bind_exits_1_as_a_start_does() {
    let dir = tempfile::tempdir().expect("a directory");
    let text = format!(
        "bind: unix:///tmp/foulwaf-test.sock\n{}",
        application("SecRuleEngine On")
    );
    let result = check(&config_in(&dir, &text));
    assert_eq!(result.status.code(), Some(1));
    assert_eq!(result.stdout, "");
    assert!(
        result.stderr.contains("foulwaf-test.sock"),
        "{}",
        result.stderr
    );
}
