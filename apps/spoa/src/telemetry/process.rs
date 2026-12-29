// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the process and its async executor cost (D163), read at each scrape and set before it renders, as every gauge
//! is (D161): Prometheus's `process_*` metrics, under the names `client_golang` gives them and coraza-spoa
//! serves (`client_golang` `v1.25.0:prometheus/process_collector.go:71-101`), and the executor's stable Tokio metrics.

use metrics::{describe_counter, describe_gauge, gauge};
use tokio::runtime::{Handle, RuntimeMetrics};

/// The process and the async executor the scrapes run on.
#[derive(Debug)]
pub struct Process {
    executor: Option<RuntimeMetrics>,
}

impl Process {
    /// The process, and the executor of the calling thread when it runs on one.
    #[must_use]
    pub fn current() -> Self {
        Self {
            executor: Handle::try_current().ok().map(|handle| handle.metrics()),
        }
    }

    /// Sets the process's and the executor's metrics to their values now.
    #[expect(
        clippy::cast_precision_loss,
        reason = "gauges; a count of threads or tasks is far below 2^52"
    )]
    pub fn publish(&self) {
        #[cfg(target_os = "linux")]
        publish_process(&metrics_process::collector::collect());
        if let Some(executor) = &self.executor {
            gauge!("foulwaf_executor_workers").set(executor.num_workers() as f64);
            gauge!("foulwaf_executor_tasks").set(executor.num_alive_tasks() as f64);
            gauge!("foulwaf_executor_queue_depth").set(executor.global_queue_depth() as f64);
        }
    }
}

/// Sets `process_*` from what `/proc` says of the process. A value `/proc` does not give is left out.
#[cfg(target_os = "linux")]
#[expect(
    clippy::cast_precision_loss,
    reason = "gauges; sizes in bytes and counts are far below 2^52, or lose only their last digits"
)]
fn publish_process(process: &metrics_process::collector::Metrics) {
    if let Some(seconds) = process.cpu_seconds_total {
        // A counter of `metrics` counts whole units: the seconds are truncated, as metrics-process's own collector does
        // (`v2.4.3:src/lib.rs:201`).
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "CPU seconds are positive, and far below 2^64"
        )]
        metrics::counter!("process_cpu_seconds_total").absolute(seconds as u64);
    }
    for (name, value) in [
        ("process_open_fds", process.open_fds),
        ("process_max_fds", process.max_fds),
        ("process_virtual_memory_bytes", process.virtual_memory_bytes),
        (
            "process_virtual_memory_max_bytes",
            process.virtual_memory_max_bytes,
        ),
        (
            "process_resident_memory_bytes",
            process.resident_memory_bytes,
        ),
        ("process_start_time_seconds", process.start_time_seconds),
        ("process_threads", process.threads),
    ] {
        if let Some(value) = value {
            gauge!(name).set(value as f64);
        }
    }
}

/// Describes the metrics of this module, for an exporter that prints help text.
pub fn describe() {
    describe_counter!(
        "process_cpu_seconds_total",
        "User and system CPU time spent, in whole seconds."
    );
    describe_gauge!("process_open_fds", "Open file descriptors.");
    describe_gauge!(
        "process_max_fds",
        "The soft limit of open file descriptors; 0 when unlimited."
    );
    describe_gauge!("process_virtual_memory_bytes", "Virtual memory size.");
    describe_gauge!(
        "process_virtual_memory_max_bytes",
        "The soft limit of the address space; 0 when unlimited."
    );
    describe_gauge!("process_resident_memory_bytes", "Resident memory size.");
    describe_gauge!(
        "process_start_time_seconds",
        "Start time of the process, in seconds since the Unix epoch."
    );
    describe_gauge!("process_threads", "OS threads of the process.");
    describe_gauge!(
        "foulwaf_executor_workers",
        "Worker threads of the async executor."
    );
    describe_gauge!(
        "foulwaf_executor_tasks",
        "Tasks alive on the async executor."
    );
    describe_gauge!(
        "foulwaf_executor_queue_depth",
        "Tasks waiting in the async executor's global queue."
    );
}

#[cfg(test)]
mod tests;
