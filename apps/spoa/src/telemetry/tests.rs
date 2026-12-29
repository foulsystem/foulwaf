// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The SPOE layer's metrics as the exporter renders them (D162).

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

use super::*;

/// What `work` records, in the text exposition; `work` may render it on the way with the handle it gets. The
/// recorder is the thread's, so `work` and the tasks it awaits run on a current-thread runtime.
pub(crate) async fn recorded<T>(work: impl AsyncFnOnce(&PrometheusHandle) -> T) -> (T, String) {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _local = metrics::set_default_local_recorder(&recorder);
    let done = work(&handle).await;
    (done, handle.render())
}

/// The value of the one sample `series`, a name and its labels as the exposition prints them.
pub(crate) fn sample(text: &str, series: &str) -> Option<f64> {
    text.lines()
        .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
        .map(|value| value.parse().expect("a number"))
}

#[tokio::test(flavor = "current_thread")]
async fn the_gauges_count_what_is_held() {
    let load = Arc::new(Load::default());
    let (held, text) = recorded(async |_| {
        let connection = load.connection();
        let requests = [load.request(), load.request()];
        drop(load.connection());
        load.publish();
        (connection, requests)
    })
    .await;
    assert_eq!(sample(&text, "foulwaf_spoe_connections"), Some(1.0));
    assert_eq!(sample(&text, "foulwaf_spoe_connections_total"), Some(2.0));
    assert_eq!(sample(&text, "foulwaf_spoe_in_flight"), Some(2.0));

    drop(held);
    let ((), text) = recorded(async |_| load.publish()).await;
    assert_eq!(sample(&text, "foulwaf_spoe_connections"), Some(0.0));
    assert_eq!(sample(&text, "foulwaf_spoe_in_flight"), Some(0.0));
}

#[tokio::test(flavor = "current_thread")]
async fn a_disconnect_is_counted_by_side_and_by_a_bounded_status() {
    let ((), text) = recorded(async |_| {
        disconnected(Side::Agent, StatusCode::Invalid);
        disconnected(Side::Haproxy, StatusCode::None);
        disconnected(Side::Haproxy, StatusCode::from_u32(4000));
        disconnected(Side::Haproxy, StatusCode::from_u32(4001));
        error(Error::BadNotify);
        error(Error::TaskFailed);
    })
    .await;
    for (series, count) in [
        (
            r#"foulwaf_spoe_disconnects_total{side="agent",status="4"}"#,
            1.0,
        ),
        (
            r#"foulwaf_spoe_disconnects_total{side="haproxy",status="0"}"#,
            1.0,
        ),
        (
            r#"foulwaf_spoe_disconnects_total{side="haproxy",status="other"}"#,
            2.0,
        ),
        (r#"foulwaf_errors_total{kind="bad_notify"}"#, 1.0),
        (r#"foulwaf_errors_total{kind="task_failed"}"#, 1.0),
    ] {
        assert_eq!(sample(&text, series), Some(count), "{series} in {text}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn each_metric_of_the_spoe_layer_has_its_help() {
    let ((), text) = recorded(async |_| {
        describe();
        let load = Arc::new(Load::default());
        drop(load.connection());
        disconnected(Side::Agent, StatusCode::None);
        load.publish();
    })
    .await;
    for name in [
        "foulwaf_spoe_connections",
        "foulwaf_spoe_connections_total",
        "foulwaf_spoe_in_flight",
        "foulwaf_spoe_disconnects_total",
    ] {
        assert!(
            text.contains(&format!("# HELP {name} ")),
            "{name} in {text}"
        );
    }
}
