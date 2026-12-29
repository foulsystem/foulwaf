// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The process's and the async executor's metrics as the exporter renders them (D163).

use std::future::pending;

use metrics_exporter_prometheus::PrometheusBuilder;

use super::*;
use crate::telemetry::tests::{recorded, sample};

/// The executor's gauges: one worker on a current-thread runtime, and the one task spawned to stay alive.
#[tokio::test(flavor = "current_thread")]
async fn the_executor_is_published_with_its_workers_and_tasks() {
    let alive = tokio::spawn(pending::<()>());
    let ((), text) = recorded(async |_| Process::current().publish()).await;
    alive.abort();
    for (series, value) in [
        ("foulwaf_executor_workers", 1.0),
        ("foulwaf_executor_tasks", 1.0),
        ("foulwaf_executor_queue_depth", 0.0),
    ] {
        assert_eq!(sample(&text, series), Some(value), "{series} in {text}");
    }
}

/// Outside an executor there is none to publish; the process's metrics are published still, on Linux.
#[test]
fn outside_an_executor_only_the_process_is_published() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || Process::current().publish());
    let text = handle.render();
    assert!(!text.contains("foulwaf_executor_"), "{text}");
    #[cfg(target_os = "linux")]
    assert!(
        sample(&text, "process_threads").is_some_and(|threads| threads >= 1.0),
        "{text}"
    );
}

/// What `/proc` gives of this test process: its threads, memory, descriptors, start and CPU time.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "current_thread")]
async fn the_process_is_published_from_proc() {
    let ((), text) = recorded(async |_| Process::current().publish()).await;
    for series in [
        "process_threads",
        "process_open_fds",
        "process_max_fds",
        "process_virtual_memory_bytes",
        "process_resident_memory_bytes",
        "process_start_time_seconds",
    ] {
        assert!(
            sample(&text, series).is_some_and(|value| value > 0.0),
            "{series} in {text}"
        );
    }
    assert!(
        sample(&text, "process_cpu_seconds_total").is_some(),
        "{text}"
    );
    assert!(
        sample(&text, "process_virtual_memory_max_bytes").is_some(),
        "{text}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn each_metric_of_the_process_has_its_help() {
    let ((), text) = recorded(async |_| {
        describe();
        Process::current().publish();
    })
    .await;
    let executor = [
        "foulwaf_executor_workers",
        "foulwaf_executor_tasks",
        "foulwaf_executor_queue_depth",
    ];
    #[cfg(target_os = "linux")]
    let process = [
        "process_cpu_seconds_total",
        "process_open_fds",
        "process_max_fds",
        "process_virtual_memory_bytes",
        "process_virtual_memory_max_bytes",
        "process_resident_memory_bytes",
        "process_start_time_seconds",
        "process_threads",
    ];
    #[cfg(not(target_os = "linux"))]
    let process: [&str; 0] = [];
    for name in executor.into_iter().chain(process) {
        assert!(
            text.contains(&format!("# HELP {name} ")),
            "{name} in {text}"
        );
    }
}
