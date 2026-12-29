// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What the integration tests share: a config over the embedded CRS, requests, and a sink that keeps what the audit
//! writer wrote.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use foulwaf_engine::Connection;
use foulwaf_runtime::Request;

/// The directives of a CRS deployment over the embedded files: the stock Coraza config, the CRS setup, the engine
/// switched on, the CRS rules, then `extra`.
pub(crate) fn crs_directives(extra: &str) -> String {
    format!(
        "Include @coraza.conf-recommended\n\
         Include @crs-setup.conf.example\n\
         SecRuleEngine On\n\
         Include @owasp_crs/*.conf\n\
         {extra}\n"
    )
}

/// The config text of one application `main` running `directives`, plus `top_level` keys.
pub(crate) fn config_text(top_level: &str, directives: &str) -> String {
    // The default deadlines expire jobs and stop evaluations under `just valgrind`; the tests' deadline is `WAIT`, so
    // 10m is just far above.
    format!(
        "bind: 127.0.0.1:9000\nqueue_timeout: 10m\nevaluation_timeout: 10m\n{top_level}default_application: main\napplications:\n  - name: main\n    directives: {directives:?}\n"
    )
}

pub(crate) fn write_config(path: &Path, top_level: &str, directives: &str) {
    std::fs::write(path, config_text(top_level, directives)).expect("the config is written");
}

/// A request a CRS deployment finds nothing wrong with, for `target`.
pub(crate) fn request(id: &str, target: &str) -> Request {
    let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let header = |name: &str, value: &str| (name.as_bytes().to_vec(), value.as_bytes().to_vec());
    Request {
        application: Some("main".to_owned()),
        id: id.to_owned(),
        connection: Connection {
            client_addr: localhost,
        },
        client_port: 40_000,
        server: ([127, 0, 0, 1], 80).into(),
        method: b"GET".to_vec(),
        uri: target.as_bytes().to_vec(),
        proto: b"HTTP/1.1".to_vec(),
        headers: vec![
            header("Host", "example.test"),
            header("User-Agent", "foulwaf-test/1"),
            header("Accept", "*/*"),
        ],
        body: Vec::new(),
        body_truncated: None,
    }
}
