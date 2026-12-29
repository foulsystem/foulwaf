// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Asserts `third_party/coreruleset` is checked out at the pinned CRS tag (D21): drift fails `just check`.

use std::path::Path;
use std::process::Command;

/// The commit of the pinned CRS tag, v4.32.0 (`git ls-remote https://github.com/coreruleset/coreruleset.git
/// 'refs/tags/v4.32.0^{}'`).
///
/// Bumping the pin is a pull request that passes D34's three checks (D21): update the submodule, this hash, the
/// counts the runner asserts, and `oracle/internal/crsfetch/crsfetch.go`, in that same change.
const PINNED_COMMIT: &str = "8721d76b6a308862871bf9ce7f00f4886a49da10";

/// The submodule path, relative to the workspace root.
const SUBMODULE: &str = "third_party/coreruleset";

#[test]
fn crs_submodule_is_at_the_pinned_tag() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let submodule = root.join(SUBMODULE);
    assert!(
        submodule.join("crs-setup.conf.example").is_file(),
        "{SUBMODULE} is not checked out: run `git submodule update --init`"
    );
    let output = Command::new("git")
        .args(["-C", SUBMODULE, "rev-parse", "HEAD"])
        .current_dir(&root)
        .output()
        .expect("run git");
    assert!(
        output.status.success(),
        "git rev-parse failed in {SUBMODULE}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let head = String::from_utf8_lossy(&output.stdout);
    assert_eq!(
        head.trim(),
        PINNED_COMMIT,
        "{SUBMODULE} drifted from the pinned v4.32.0: check out {PINNED_COMMIT}, or bump the pin (D21)"
    );
}
