// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The instructions and allocations of one request through the runtime (D205), under gungraun: `just gungraun`.
//!
//! One request is submitted and answered, through the pool, the evaluation, the metrics and the audit line: a plain
//! GET and an attack with `audit: relevant` and `audit: all`, and a 16 KB JSON body with `audit: all`. The rule set is a
//! few rules, not CRS: the engine's own cost is `conformance/benches/engine.rs`'s.
//!
//! The evaluation runs on the pool's worker, not on the thread of the benchmark function: Callgrind and DHAT count
//! each thread apart, so both are told to count the worker's thread. The engine runs on it and cannot be left out, so
//! the JSON rows are the engine's body parser's, mostly; read the rows against each other, and the others as what the
//! runtime adds. The audit writer's thread is not counted: it only writes the line. The setup starts the runtime and
//! sends one request of the same shape first, which checks the answer and leaves the runtime as a running agent's is
//! (regex caches filled, metrics registered). That request is counted too: every row is two requests, a first and a
//! second, and the worker's waits for them. The runtime is leaked, so that no drop is measured, and its timeouts are
//! an hour, so that valgrind's slowness cannot turn a request into a timeout.
#![expect(missing_docs, reason = "gungraun's macros generate undocumented items")]
#![expect(
    clippy::expect_used,
    reason = "a benchmark whose setup fails has nothing to measure"
)]

use std::fmt::Write as _;
use std::hint::black_box;
use std::io;
use std::sync::{Arc, OnceLock};

use foulwaf_engine::Connection;
use foulwaf_runtime::{ConfigFile, Failure, Request, Runtime, Summary};
use gungraun::prelude::*;
use gungraun::{Callgrind, Dhat};
use metrics::{Counter, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit};
use metrics_util::registry::{AtomicStorage, Registry};

/// The function of std that runs a worker's thread, which both tools count with what it calls.
///
/// Not a function of ours: `--toggle-collect` flips the collection at each function it enters whose name matches, and
/// Callgrind 3.28.1 takes the code inlined from another source file for another function of the same name
/// (`callgrind/fn.c:479-515`), entered by any `b` on aarch64, which Valgrind reads as a call
/// (`VEX/priv/guest_arm64_toIR.c:7422-7439`). `*Worker*` so lost four fifths of an attack. This function only calls the
/// worker's loop: std never inlines it, and `Worker::run` is never inlined into it.
const WORKER: &str = "*__rust_begin_short_backtrace::<<*Pool>::start::*";

/// A recorder that keeps every series in a registry, as the Prometheus exporter's does, so that a lookup costs what
/// it costs in the agent.
struct Kept(Registry<Key, AtomicStorage>);

impl Recorder for Kept {
    fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

    fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
        self.0.get_or_create_counter(key, |counter| {
            let counter = Arc::clone(counter);
            Counter::from_arc(counter)
        })
    }

    fn register_gauge(&self, key: &Key, _: &Metadata<'_>) -> Gauge {
        self.0.get_or_create_gauge(key, |gauge| {
            let gauge = Arc::clone(gauge);
            Gauge::from_arc(gauge)
        })
    }

    fn register_histogram(&self, key: &Key, _: &Metadata<'_>) -> Histogram {
        self.0.get_or_create_histogram(key, |histogram| {
            let histogram = Arc::clone(histogram);
            Histogram::from_arc(histogram)
        })
    }
}

/// The request's shape.
#[derive(Clone, Copy, Debug)]
enum Shape {
    /// `GET /catalogue/items?page=2&sort=price`, which no rule matches.
    Get,
    /// `GET /catalogue/items?id=1' or '1'='1`, which rule 1002 denies.
    Attack,
    /// `POST /api/orders` with a JSON body of about 16 KB, which no rule matches.
    Json,
}

/// The rules: `coraza.conf-recommended`'s (the JSON body processor is chosen by `Content-Type`), the engine on, and
/// one rule that denies a SQL injection in an argument.
const DIRECTIVES: &str = "Include @coraza.conf-recommended
SecRuleEngine On
SecRule ARGS \"@rx (?i:'\\s*or\\s*')\" \"id:1002,phase:2,deny,status:403,log,t:none,t:urlDecodeUni,msg:'SQL injection',logdata:'Matched Data: %{MATCHED_VAR} found within %{MATCHED_VAR_NAME}'\"
";

/// The headers of a browser's request, which the cookie of `audit_redact` is among.
const HEADERS: [(&str, &str); 10] = [
    ("host", "shop.example.com"),
    (
        "user-agent",
        "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
    ),
    (
        "accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    ),
    ("accept-language", "en-US,en;q=0.5"),
    ("accept-encoding", "gzip, deflate, br"),
    (
        "cookie",
        "session=8f14e45fceea167a5a36dedd4bea2543; theme=dark",
    ),
    ("sec-fetch-dest", "document"),
    ("sec-fetch-mode", "navigate"),
    ("sec-fetch-site", "none"),
    ("x-forwarded-for", "203.0.113.7"),
];

/// A JSON body of about 16 KB: an order of items, each with a note.
fn json_body() -> Vec<u8> {
    let mut body = String::from("{\"items\":[");
    let mut item = 0;
    while body.len() < 15_300 {
        if item > 0 {
            body.push(',');
        }
        write!(
            body,
            "{{\"sku\":\"item{item}\",\"quantity\":{item},\"note\":\"please deliver the parcel to the back entrance of the building on monday morning\"}}"
        )
        .expect("a string takes a write");
        item += 1;
    }
    body.push_str("]}");
    body.into_bytes()
}

/// A request's method, URI, body and the headers it adds to a browser's.
type Parts = (
    &'static [u8],
    &'static [u8],
    Vec<u8>,
    &'static [(&'static str, &'static str)],
);

/// The request of `shape`.
fn request(shape: Shape) -> Request {
    let (method, uri, body, extra): Parts = match shape {
        Shape::Get => (
            b"GET",
            b"/catalogue/items?page=2&sort=price",
            Vec::new(),
            &[],
        ),
        Shape::Attack => (
            b"GET",
            b"/catalogue/items?id=1%27%20or%20%271%27%3D%271",
            Vec::new(),
            &[],
        ),
        Shape::Json => (
            b"POST",
            b"/api/orders",
            json_body(),
            &[("content-type", "application/json")],
        ),
    };
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = HEADERS
        .iter()
        .chain(extra)
        .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
        .collect();
    headers.push((
        b"content-length".to_vec(),
        body.len().to_string().into_bytes(),
    ));
    Request {
        application: Some("main".to_owned()),
        id: "0a000001:9c40_7f000001:0050_66f1a2b3_0001:0007".to_owned(),
        connection: Connection {
            client_addr: [203, 0, 113, 7].into(),
        },
        client_port: 40_000,
        server: ([10, 0, 0, 1], 443).into(),
        method: method.to_vec(),
        uri: uri.to_vec(),
        proto: b"HTTP/1.1".to_vec(),
        headers,
        body,
        body_truncated: None,
    }
}

/// A runtime that is running and a request for it.
#[derive(Debug)]
struct Case {
    runtime: &'static Runtime,
    request: Request,
}

/// Installs the recorder, once for the process.
fn record() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        metrics::set_global_recorder(Kept(Registry::new(AtomicStorage)))
            .expect("no other recorder is installed");
    });
}

/// Starts a runtime that audits at `audit`, sends a request of `shape` to it, which must be answered as the shape
/// says, and returns it with another.
fn case(shape: Shape, audit: &str) -> Case {
    record();
    let yaml = format!(
        "bind: 127.0.0.1:0\nworkers: 1\nevaluation_timeout: 1h\nqueue_timeout: 1h\naudit: {audit}\ndefault_application: main\napplications:\n  - name: main\n    directives: {DIRECTIVES:?}\n"
    );
    let file = ConfigFile::from_bytes("bench.yaml".into(), yaml.into_bytes())
        .expect("the config is valid");
    let runtime = Box::leak(Box::new(
        Runtime::start_with_audit_sink(file, Box::new(io::sink())).expect("the runtime starts"),
    ));
    let answer = runtime
        .submit(request(shape))
        .reply
        .recv()
        .expect("the worker answers")
        .expect("the request is evaluated");
    let denied = answer.denial.map(|denial| denial.rule_id);
    match shape {
        Shape::Attack => assert_eq!(denied, Some(1002), "{shape:?}: {answer:?}"),
        Shape::Get | Shape::Json => assert_eq!(denied, None, "{shape:?}: {answer:?}"),
    }
    Case {
        runtime,
        request: request(shape),
    }
}

#[library_benchmark(setup = case)]
#[bench::get_relevant(Shape::Get, "relevant")]
#[bench::get_all(Shape::Get, "all")]
#[bench::attack_relevant(Shape::Attack, "relevant")]
#[bench::attack_all(Shape::Attack, "all")]
#[bench::json_all(Shape::Json, "all")]
fn through_runtime(case: Case) -> Result<Result<Summary, Failure>, oneshot::RecvError> {
    black_box(case.runtime.submit(black_box(case.request)).reply.recv())
}

library_benchmark_group!(name = runtime, benchmarks = [through_runtime]);

main!(
    config = LibraryBenchmarkConfig::default()
        .tool(Callgrind::with_args([format!("--toggle-collect={WORKER}")]))
        // Valgrind keeps 12 frames of a stack: the JSON body's deepest allocations would miss `WORKER`.
        .tool(Dhat::with_args(["--num-callers=40"]).frames([WORKER])),
    library_benchmark_groups = runtime
);
