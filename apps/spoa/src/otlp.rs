// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The OpenTelemetry export of the requests' spans (D171), on when `tracing` is set.
//!
//! The spans of a request, `notify` and its children, are recorded whatever the sampling, and the decision falls at
//! the end of `notify`: its trace is kept when its trace id falls in `sample_ratio`, when it took `slow` or more, or
//! when it failed. A kept trace goes to the export thread, which posts it as OTLP/HTTP protobuf. Nothing on the
//! request path waits: a full buffer or queue, or a failed post, drops spans and counts them in
//! `foulwaf_otlp_dropped_total`.

use std::collections::HashMap;
use std::net::{SocketAddr, ToSocketAddrs as _};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context as _, anyhow, bail};
use bytes::Bytes;
use foulwaf_runtime::Tracing;
use http_body_util::Full;
use hyper::Request;
use hyper::header::{CONTENT_TYPE, HOST};
use hyper_util::rt::TokioIo;
use metrics::Counter;
use opentelemetry::trace::{SpanId, SpanKind, Status, TracerProvider as _};
use opentelemetry::{Context, Key, KeyValue};
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::transform::common::tonic::ResourceAttributesWithSchema;
use opentelemetry_proto::transform::trace::tonic::group_spans_by_resource_and_scope;
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::error::OTelSdkResult;
use opentelemetry_sdk::trace::{
    Sampler, SamplingDecision, SdkTracerProvider, ShouldSample, Span, SpanData, SpanProcessor,
};
use prost::Message as _;
use tokio::net::TcpStream;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::{Layer, Registry};

/// The traces whose `notify` has not ended yet that the buffer holds; past them, a span is dropped.
const PENDING: usize = 1024;
/// The kept traces waiting for the export thread; past them, a trace is dropped.
const QUEUE: usize = 256;
/// The spans of one post, at most.
const BATCH: usize = 512;
/// How long the export thread gathers traces before it posts them.
const BATCH_DELAY: Duration = Duration::from_secs(1);
/// How long a post may take.
const POST_TIMEOUT: Duration = Duration::from_secs(10);

/// The layer that exports the requests' spans.
pub(crate) type Otlp = Box<dyn Layer<Registry> + Send + Sync>;

/// The counters of `foulwaf_otlp_dropped_total`, by `reason`.
#[derive(Clone, Debug)]
struct Dropped {
    buffer_full: Counter,
    queue_full: Counter,
    export_failed: Counter,
}

impl Dropped {
    fn new() -> Self {
        metrics::describe_counter!(
            "foulwaf_otlp_dropped_total",
            "Spans the OpenTelemetry export dropped, by reason (D171)."
        );
        let counter = |reason: &'static str| metrics::counter!("foulwaf_otlp_dropped_total", "reason" => reason);
        Self {
            buffer_full: counter("buffer_full"),
            queue_full: counter("queue_full"),
            export_failed: counter("export_failed"),
        }
    }
}

fn count(counter: &Counter, spans: usize) {
    counter.increment(u64::try_from(spans).unwrap_or(u64::MAX));
}

/// Starts the export thread and returns the layer that feeds it.
///
/// # Errors
///
/// `tracing.otlp_endpoint` is no URI, or the export thread or its runtime does not start.
pub(crate) fn layer(tracing: &Tracing) -> anyhow::Result<Otlp> {
    let resource = resource();
    let dropped = Dropped::new();
    let exporter = Exporter::new(tracing, &resource, dropped.clone())?;
    let (kept, queue) = sync_channel(QUEUE);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("cannot start the runtime of the OTLP export")?;
    std::thread::Builder::new()
        .name("foulwaf-otlp".to_owned())
        .spawn(move || exporter.run(&runtime, &queue))
        .context("cannot start the OTLP export thread")?;
    Ok(Box::new(layer_with(
        Tail::new(tracing, kept, dropped),
        resource,
    )))
}

/// What the spans say they come from.
fn resource() -> Resource {
    Resource::builder_empty()
        .with_service_name("foulwaf-spoa")
        .with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION")))
        .build()
}

/// The layer that records the spans of foulwaf's requests and hands them to `tail`. `spoe_connection` is left out,
/// so that each `notify` is the root of a trace of its own.
fn layer_with(tail: Tail, resource: Resource) -> impl Layer<Registry> + Send + Sync {
    let provider = SdkTracerProvider::builder()
        .with_sampler(Sampler::AlwaysOn)
        .with_resource(resource)
        .with_span_processor(tail)
        .build();
    tracing_opentelemetry::layer()
        .with_tracer(provider.tracer("foulwaf"))
        .with_location(false)
        .with_threads(false)
        .with_target(false)
        .with_tracked_inactivity(false)
        .with_context_activation(false)
        .with_filter(filter_fn(|meta| {
            meta.is_span()
                && meta.target().starts_with("foulwaf")
                && meta.name() != "spoe_connection"
        }))
}

/// The span processor that decides, at the end of a trace's root, whether to keep the trace.
#[derive(Debug)]
struct Tail {
    ratio: Sampler,
    slow: Duration,
    /// The ended spans of the traces whose root has not ended, by trace id.
    pending: Mutex<HashMap<opentelemetry::trace::TraceId, Vec<SpanData>>>,
    kept: SyncSender<Vec<SpanData>>,
    dropped: Dropped,
}

impl Tail {
    fn new(tracing: &Tracing, kept: SyncSender<Vec<SpanData>>, dropped: Dropped) -> Self {
        Self {
            ratio: Sampler::TraceIdRatioBased(tracing.sample_ratio.get()),
            slow: tracing.slow,
            pending: Mutex::new(HashMap::new()),
            kept,
            dropped,
        }
    }

    /// Whether to keep the trace of `root`, which then says why it failed in its status.
    fn keeps(&self, root: &mut SpanData) -> bool {
        if let Some(error) = root.attributes.iter().find(|kv| kv.key.as_str() == "error") {
            root.status = Status::error(error.value.to_string());
            return true;
        }
        let took = root
            .end_time
            .duration_since(root.start_time)
            .unwrap_or_default();
        took >= self.slow
            || self
                .ratio
                .should_sample(
                    None,
                    root.span_context.trace_id(),
                    &root.name,
                    &SpanKind::Internal,
                    &[],
                    &[],
                )
                .decision
                == SamplingDecision::RecordAndSample
    }
}

/// The names the spans' fields take in the export: the request id is HAProxy's unique-id, the trace id of its log.
fn rename(span: &mut SpanData) {
    for kv in &mut span.attributes {
        match kv.key.as_str() {
            "id" => kv.key = Key::from_static_str("foulwaf.request_id"),
            "application" => kv.key = Key::from_static_str("foulwaf.application"),
            _ => {}
        }
    }
}

impl SpanProcessor for Tail {
    fn on_start(&self, _span: &mut Span, _cx: &Context) {}

    fn on_end(&self, span: SpanData) {
        let trace = span.span_context.trace_id();
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        if span.parent_span_id != SpanId::INVALID {
            // A child ends before its root: the root's handle outlives every child's (D170).
            if let Some(spans) = pending.get_mut(&trace) {
                spans.push(span);
            } else if pending.len() < PENDING {
                pending.insert(trace, vec![span]);
            } else {
                count(&self.dropped.buffer_full, 1);
            }
            return;
        }
        let mut spans = pending.remove(&trace).unwrap_or_default();
        drop(pending);
        let mut root = span;
        if !self.keeps(&mut root) {
            return;
        }
        spans.push(root);
        spans.iter_mut().for_each(rename);
        if let Err(TrySendError::Full(spans) | TrySendError::Disconnected(spans)) =
            self.kept.try_send(spans)
        {
            count(&self.dropped.queue_full, spans.len());
        }
    }

    fn force_flush(&self) -> OTelSdkResult {
        Ok(())
    }

    fn shutdown_with_timeout(&self, _timeout: Duration) -> OTelSdkResult {
        Ok(())
    }
}

/// The export thread's end: posts batches of kept traces to the collector.
struct Exporter {
    /// `host:port`, resolved at each post.
    address: String,
    /// The `Host` header.
    host: String,
    /// The path the request goes to.
    path: String,
    resource: ResourceAttributesWithSchema,
    dropped: Dropped,
}

impl Exporter {
    fn new(tracing: &Tracing, resource: &Resource, dropped: Dropped) -> anyhow::Result<Self> {
        let endpoint = tracing.otlp_endpoint.as_str();
        let uri: hyper::Uri = endpoint
            .parse()
            .with_context(|| format!("`tracing.otlp_endpoint` {endpoint:?} is no URI"))?;
        let (Some(authority), Some(path)) = (uri.authority(), uri.path_and_query()) else {
            bail!("`tracing.otlp_endpoint` {endpoint:?} has no host");
        };
        Ok(Self {
            address: if authority.port().is_some() {
                authority.to_string()
            } else {
                format!("{authority}:80")
            },
            host: authority.to_string(),
            path: path.to_string(),
            resource: resource.into(),
            dropped,
        })
    }

    /// Posts what `queue` brings until every sender is gone. A failure is said when it starts, not for every post.
    fn run(self, runtime: &tokio::runtime::Runtime, queue: &Receiver<Vec<SpanData>>) {
        let mut failing = false;
        while let Some(batch) = gather(queue) {
            let spans = batch.len();
            match runtime.block_on(self.post(batch)) {
                Ok(()) if failing => {
                    failing = false;
                    tracing::info!("the traces are exported again");
                }
                Ok(()) => {}
                Err(error) => {
                    count(&self.dropped.export_failed, spans);
                    if !failing {
                        failing = true;
                        tracing::warn!("cannot export the traces: {error:#}");
                    }
                }
            }
        }
    }

    async fn post(&self, spans: Vec<SpanData>) -> anyhow::Result<()> {
        // Here, not in `connect`: tokio looks a name up on its blocking pool, which panics when the OS refuses it a
        // thread. Only the export thread waits, for as long as the resolver's own limits.
        let addresses: Vec<SocketAddr> = self
            .address
            .to_socket_addrs()
            .with_context(|| format!("cannot resolve {}", self.address))?
            .collect();
        let body = ExportTraceServiceRequest {
            resource_spans: group_spans_by_resource_and_scope(spans, &self.resource),
        }
        .encode_to_vec();
        let request = Request::post(&self.path)
            .header(HOST, &self.host)
            .header(CONTENT_TYPE, "application/x-protobuf")
            .body(Full::new(Bytes::from(body)))?;
        let exchange = async {
            let stream = TcpStream::connect(&addresses[..]).await?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
            tokio::spawn(connection);
            anyhow::Ok(sender.send_request(request).await?)
        };
        let response = tokio::time::timeout(POST_TIMEOUT, exchange)
            .await
            .map_err(|_| anyhow!("no answer in {POST_TIMEOUT:?}"))??;
        if !response.status().is_success() {
            bail!("the collector answered {}", response.status());
        }
        Ok(())
    }
}

/// The next batch: the traces that come within `BATCH_DELAY` of the first, up to `BATCH` spans. `None` once every
/// sender is gone and the queue is empty.
fn gather(queue: &Receiver<Vec<SpanData>>) -> Option<Vec<SpanData>> {
    let mut batch = queue.recv().ok()?;
    let deadline = Instant::now() + BATCH_DELAY;
    while batch.len() < BATCH {
        match queue.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(spans) => batch.extend(spans),
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => break,
        }
    }
    Some(batch)
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::SystemTime;

    use foulwaf_runtime::ConfigFile;
    use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
    use opentelemetry::InstrumentationScope;
    use opentelemetry::trace::{SpanContext, TraceFlags, TraceId, TraceState};
    use opentelemetry_proto::tonic::common::v1::any_value::Value;
    use opentelemetry_sdk::trace::{SpanEvents, SpanLinks};
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;
    use crate::testlog::Log;

    fn tracing(endpoint: &str, keys: &str) -> Tracing {
        ConfigFile::from_bytes(
            PathBuf::from("/nonexistent/foulwaf.yaml"),
            format!("bind: 127.0.0.1:1\ntracing:\n  otlp_endpoint: {endpoint}\n{keys}")
                .into_bytes(),
        )
        .expect("the test config is valid")
        .config()
        .tracing
        .clone()
        .expect("set")
    }

    /// The counters of `foulwaf_otlp_dropped_total`, on a recorder of the test's own.
    fn dropped() -> (Dropped, PrometheusHandle) {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        (
            metrics::with_local_recorder(&recorder, Dropped::new),
            handle,
        )
    }

    fn said(metrics: &PrometheusHandle, reason: &str) -> String {
        let prefix = format!("foulwaf_otlp_dropped_total{{reason=\"{reason}\"}} ");
        metrics
            .render()
            .lines()
            .find_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
            .unwrap_or_default()
    }

    /// One request as the agent traces it: `notify` in `spoe_connection`, `evaluate` on a worker thread, a phase in
    /// it, and a span of another crate.
    fn request(id: &str, error: Option<&str>, took: Duration) {
        let connection = tracing::debug_span!("spoe_connection", connection = 1);
        let _connection = connection.enter();
        let notify = tracing::debug_span!("notify", id, error = tracing::field::Empty);
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        let parent = notify.clone();
        std::thread::spawn(move || {
            tracing::dispatcher::with_default(&dispatch, || {
                let _parent = parent.enter();
                let evaluate =
                    tracing::debug_span!("evaluate", application = "main", id = "worker");
                let _evaluate = evaluate.enter();
                tracing::trace_span!("request_headers").in_scope(|| std::thread::sleep(took));
                tracing::debug!("an event, which is no part of the trace");
                tracing::debug_span!(target: "hyper", "elsewhere").in_scope(|| {});
            });
        })
        .join()
        .expect("the worker ends");
        if let Some(error) = error {
            notify.record("error", error);
        }
    }

    /// The traces `tracing` keeps of `requests`.
    fn kept(tracing: &Tracing, requests: impl FnOnce()) -> Vec<Vec<SpanData>> {
        let (kept, queue) = sync_channel(QUEUE);
        let tail = Tail::new(tracing, kept, dropped().0);
        crate::testlog::ask_every_subscriber();
        let subscriber = tracing_subscriber::registry().with(layer_with(tail, resource()));
        tracing::subscriber::with_default(subscriber, requests);
        queue.try_iter().collect()
    }

    fn attribute<'span>(span: &'span SpanData, key: &str) -> Option<&'span opentelemetry::Value> {
        span.attributes
            .iter()
            .find(|kv| kv.key.as_str() == key)
            .map(|kv| &kv.value)
    }

    /// D171: a failed request is kept whatever the ratio, whole: `notify` is the root, `evaluate` its child across
    /// the thread, the phase the child of `evaluate`; neither `spoe_connection` nor another crate's spans are in it.
    #[test]
    fn a_failed_request_is_kept_whole() {
        let traces = kept(
            &tracing("http://a", "  sample_ratio: 0\n  slow: 1h\n"),
            || {
                request("req-1", Some("boom"), Duration::ZERO);
            },
        );
        let [trace] = &traces[..] else {
            panic!("{traces:?}")
        };
        let names: Vec<&str> = trace.iter().map(|span| &*span.name).collect();
        assert_eq!(names, ["request_headers", "evaluate", "notify"]);
        let [phase, evaluate, notify] = &trace[..] else {
            unreachable!()
        };
        let trace_id = notify.span_context.trace_id();
        assert!(
            trace
                .iter()
                .all(|span| span.span_context.trace_id() == trace_id)
        );
        assert_eq!(notify.parent_span_id, SpanId::INVALID);
        assert_eq!(evaluate.parent_span_id, notify.span_context.span_id());
        assert_eq!(phase.parent_span_id, evaluate.span_context.span_id());
        assert_eq!(notify.status, Status::error("boom"));
        assert_eq!(evaluate.status, Status::Unset);
        assert_eq!(
            attribute(notify, "foulwaf.request_id")
                .map(ToString::to_string)
                .as_deref(),
            Some("req-1")
        );
        assert_eq!(
            attribute(evaluate, "foulwaf.application")
                .map(ToString::to_string)
                .as_deref(),
            Some("main")
        );
        assert_eq!(
            attribute(evaluate, "foulwaf.request_id")
                .map(ToString::to_string)
                .as_deref(),
            Some("worker")
        );
        assert!(trace.iter().all(|span| attribute(span, "id").is_none()));
        assert!(trace.iter().all(|span| span.events.is_empty()));
    }

    /// D171: a batch takes the traces queued until it holds `BATCH` spans, and the last one what is left.
    #[test]
    fn a_batch_stops_at_batch_spans() {
        let (kept, queue) = sync_channel(QUEUE);
        for spans in [1, BATCH - 2, 1, 1] {
            kept.send(vec![span(1, 0, Duration::ZERO, vec![]); spans])
                .expect("queued");
        }
        assert_eq!(gather(&queue).map(|batch| batch.len()), Some(BATCH));
        drop(kept);
        assert_eq!(gather(&queue).map(|batch| batch.len()), Some(1));
        assert_eq!(gather(&queue).map(|batch| batch.len()), None);
    }

    /// D171: a batch takes the traces that come within `BATCH_DELAY` of its first one.
    #[test]
    fn a_batch_waits_for_the_traces_that_follow_its_first() {
        let (kept, queue) = sync_channel(QUEUE);
        kept.send(vec![span(1, 0, Duration::ZERO, vec![])])
            .expect("queued");
        let later = std::thread::spawn(move || {
            std::thread::sleep(BATCH_DELAY / 10);
            kept.send(vec![span(2, 0, Duration::ZERO, vec![])])
                .expect("queued");
            kept
        });
        assert_eq!(gather(&queue).map(|batch| batch.len()), Some(2));
        drop(later.join().expect("sent"));
    }

    /// D171: a request that succeeds fast is kept by its ratio alone, and a slow one whatever the ratio.
    #[test]
    fn a_request_that_succeeds_is_kept_by_its_ratio_or_its_time() {
        let fast = || request("req-1", None, Duration::ZERO);
        assert_eq!(
            kept(
                &tracing("http://a", "  sample_ratio: 0\n  slow: 1h\n"),
                fast
            )
            .len(),
            0
        );
        assert_eq!(
            kept(
                &tracing("http://a", "  sample_ratio: 1\n  slow: 1h\n"),
                fast
            )
            .len(),
            1
        );
        let slow = || request("req-1", None, Duration::from_millis(5));
        let traces = kept(
            &tracing("http://a", "  sample_ratio: 0\n  slow: 1ms\n"),
            slow,
        );
        let [trace] = &traces[..] else {
            panic!("{traces:?}")
        };
        assert_eq!(trace.len(), 3);
        assert_eq!(trace[2].status, Status::Unset);
    }

    fn span(trace: u64, parent: u64, took: Duration, attributes: Vec<KeyValue>) -> SpanData {
        SpanData {
            span_context: SpanContext::new(
                TraceId::from(u128::from(trace)),
                SpanId::from(trace + 1),
                TraceFlags::SAMPLED,
                false,
                TraceState::default(),
            ),
            parent_span_id: SpanId::from(parent),
            parent_span_is_remote: false,
            span_kind: SpanKind::Internal,
            name: "notify".into(),
            start_time: SystemTime::UNIX_EPOCH,
            end_time: SystemTime::UNIX_EPOCH + took,
            attributes,
            dropped_attributes_count: 0,
            events: SpanEvents::default(),
            links: SpanLinks::default(),
            status: Status::Unset,
            instrumentation_scope: InstrumentationScope::default(),
        }
    }

    /// D171: `slow` is a lower bound, inclusive.
    #[test]
    fn slow_is_inclusive() {
        let (kept, _queue) = sync_channel(1);
        let tail = Tail::new(
            &tracing("http://a", "  sample_ratio: 0\n  slow: 25ms\n"),
            kept,
            dropped().0,
        );
        assert!(tail.keeps(&mut span(1, 0, Duration::from_millis(25), vec![])));
        assert!(!tail.keeps(&mut span(1, 0, Duration::from_micros(24_999), vec![])));
    }

    /// D171: past `PENDING` traces a child is dropped, and a kept trace that finds the queue full is dropped whole;
    /// both are counted.
    #[test]
    fn the_buffer_and_the_queue_are_bounded() {
        let (dropped, metrics) = dropped();
        let (kept, queue) = sync_channel(1);
        let tail = Tail::new(
            &tracing("http://a", "  sample_ratio: 0\n  slow: 1h\n"),
            kept,
            dropped,
        );
        let failed = || vec![KeyValue::new("error", "boom")];
        for trace in 1..=PENDING as u64 + 1 {
            tail.on_end(span(trace, 1, Duration::ZERO, vec![]));
        }
        assert_eq!(said(&metrics, "buffer_full"), "1");
        // A trace already pending takes more children.
        tail.on_end(span(1, 1, Duration::ZERO, vec![]));
        tail.on_end(span(1, 0, Duration::ZERO, failed()));
        assert_eq!(queue.try_recv().map(|trace| trace.len()), Ok(3));
        // Its end made room.
        tail.on_end(span(PENDING as u64 + 2, 1, Duration::ZERO, vec![]));
        assert_eq!(said(&metrics, "buffer_full"), "1");
        tail.on_end(span(2, 0, Duration::ZERO, failed()));
        tail.on_end(span(3, 0, Duration::ZERO, failed()));
        assert_eq!(said(&metrics, "queue_full"), "2");
        assert_eq!(queue.try_iter().count(), 1);
    }

    /// A collector that answers its posts with `statuses`, in turn, and hands the test each request's head and body.
    fn collector(statuses: Vec<u16>) -> (SocketAddr, Receiver<(String, Vec<u8>)>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
        let address = listener.local_addr().expect("bound");
        let (posts, received) = mpsc::channel();
        std::thread::spawn(move || {
            for status in statuses {
                let (stream, _) = listener.accept().expect("a post");
                let mut reader = BufReader::new(stream);
                let mut head = String::new();
                while !head.ends_with("\r\n\r\n") {
                    reader.read_line(&mut head).expect("a head");
                }
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .and_then(|length| length.parse().ok())
                    .unwrap_or(0);
                let mut body = vec![0; length];
                reader.read_exact(&mut body).expect("a body");
                write!(
                    reader.get_mut(),
                    "HTTP/1.1 {status} X\r\ncontent-length: 0\r\n\r\n"
                )
                .expect("an answer");
                posts.send((head, body)).expect("the test waits");
            }
        });
        (address, received)
    }

    fn string(value: Option<&Value>) -> Option<&str> {
        match value {
            Some(Value::StringValue(text)) => Some(text),
            _ => None,
        }
    }

    /// D171: the export thread posts the kept traces as OTLP/HTTP protobuf to the endpoint, `/v1/traces` by default.
    #[test]
    fn the_export_posts_protobuf_to_the_endpoint() {
        let (address, posts) = collector(vec![200]);
        let tracing = tracing(&format!("http://{address}"), "  sample_ratio: 0\n");
        crate::testlog::ask_every_subscriber();
        let subscriber =
            tracing_subscriber::registry().with(layer(&tracing).expect("the export starts"));
        tracing::subscriber::with_default(subscriber, || {
            request("req-1", Some("boom"), Duration::ZERO);
        });
        let (head, body) = posts.recv_timeout(Duration::from_secs(10)).expect("a post");
        assert!(head.starts_with("POST /v1/traces HTTP/1.1\r\n"), "{head}");
        assert!(
            head.contains("content-type: application/x-protobuf\r\n"),
            "{head}"
        );
        assert!(head.contains(&format!("host: {address}\r\n")), "{head}");
        let request = ExportTraceServiceRequest::decode(&body[..]).expect("protobuf");
        let [resource_spans] = &request.resource_spans[..] else {
            panic!("{request:?}")
        };
        let resource = resource_spans.resource.as_ref().expect("a resource");
        let service = resource
            .attributes
            .iter()
            .find(|kv| kv.key == "service.name");
        assert_eq!(
            string(service.and_then(|kv| kv.value.as_ref()?.value.as_ref())),
            Some("foulwaf-spoa")
        );
        let spans: Vec<_> = resource_spans
            .scope_spans
            .iter()
            .flat_map(|scope| &scope.spans)
            .collect();
        assert_eq!(spans.len(), 3);
        let notify = spans
            .iter()
            .find(|span| span.name == "notify")
            .expect("the root");
        assert_eq!(
            notify
                .status
                .as_ref()
                .map(|status| (status.code, &*status.message)),
            Some((2, "boom"))
        );
        let id = notify
            .attributes
            .iter()
            .find(|kv| kv.key == "foulwaf.request_id");
        assert_eq!(
            string(id.and_then(|kv| kv.value.as_ref()?.value.as_ref())),
            Some("req-1")
        );
    }

    /// D171: a failed post drops its spans and counts them; the log says when the failures start and when they end,
    /// not at each post nor at a success that follows a success.
    #[test]
    fn a_failed_post_is_counted_and_said_once() {
        let (address, posts) = collector(vec![200, 500, 503, 200, 500]);
        let tracing = tracing(&format!("http://{address}/otlp"), "");
        let (dropped, metrics) = dropped();
        let exporter = Exporter::new(&tracing, &resource(), dropped).expect("a URI");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        let log = Log::default();
        crate::testlog::ask_every_subscriber();
        let dispatch =
            tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(log.clone()).finish());
        let (kept, queue) = sync_channel(QUEUE);
        let (ended, end) = mpsc::channel();
        std::thread::spawn(move || {
            tracing::dispatcher::with_default(&dispatch, || exporter.run(&runtime, &queue));
            ended.send(()).expect("the test waits");
        });
        // A full batch is posted at once.
        let batch = vec![span(1, 0, Duration::ZERO, vec![]); BATCH];
        for _ in 0..5 {
            kept.send(batch.clone()).expect("the export runs");
            let (head, _) = posts.recv_timeout(Duration::from_secs(10)).expect("a post");
            assert!(head.starts_with("POST /otlp HTTP/1.1\r\n"), "{head}");
        }
        drop(kept);
        end.recv_timeout(Duration::from_secs(10))
            .expect("the export ends with its queue");
        assert_eq!(said(&metrics, "export_failed"), (3 * BATCH).to_string());
        let text = log.text();
        assert_eq!(
            text.matches("cannot export the traces: the collector answered 500")
                .count(),
            2,
            "{text}"
        );
        assert_eq!(
            text.matches("the traces are exported again").count(),
            1,
            "{text}"
        );
        assert_eq!(text.lines().count(), 3, "{text}");
    }

    /// The name of the collector is resolved on the export thread: tokio would look it up on a thread of its own, and
    /// panic when the OS refuses it.
    #[test]
    fn a_post_to_a_host_name_starts_no_thread() {
        let (address, posts) = collector(vec![200]);
        let tracing = tracing(&format!("http://localhost:{}", address.port()), "");
        let exporter = Exporter::new(&tracing, &resource(), dropped().0).expect("a URI");
        let started = Arc::new(AtomicUsize::new(0));
        let threads = Arc::clone(&started);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .on_thread_start(move || {
                threads.fetch_add(1, Ordering::Relaxed);
            })
            .build()
            .expect("a runtime");
        runtime
            .block_on(exporter.post(vec![span(1, 0, Duration::ZERO, vec![])]))
            .expect("posted");
        posts.recv_timeout(Duration::from_secs(10)).expect("a post");
        assert_eq!(started.load(Ordering::Relaxed), 0);
    }
}
