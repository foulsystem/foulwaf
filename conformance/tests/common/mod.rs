// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Shared by the integration tests: the suite, loaded once.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use foulwaf_conformance::corpus::Corpus;

/// The workspace root.
pub(crate) fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

/// The CRS regression suite at the pinned tag.
pub(crate) fn corpus() -> &'static Corpus {
    static CORPUS: OnceLock<Corpus> = OnceLock::new();
    CORPUS.get_or_init(|| {
        Corpus::load(&root().join("third_party/coreruleset/tests/regression/tests"))
            .expect("the suite loads: run `git submodule update --init`")
    })
}
