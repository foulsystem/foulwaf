// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Embeds the pinned CRS in the binary (D30, D70): `$OUT_DIR/embedded.rs` is a table of names and
//! `include_bytes!` of the files of `third_party/`, which `src/embedded.rs` includes.
//!
//! The table is generated rather than written so that a CRS bump (D21) needs no edit here: every regular file of
//! `third_party/coreruleset/rules/` is embedded under `@owasp_crs/<file name>`, in byte order of the name.

use std::error::Error;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let root = manifest.join("../..").canonicalize()?;
    let third_party = root.join("third_party");
    let rules = third_party.join("coreruleset/rules");

    let mut files: Vec<(String, PathBuf)> = vec![
        (
            "@coraza.conf-recommended".to_owned(),
            third_party.join("coraza.conf-recommended"),
        ),
        (
            "@crs-setup.conf.example".to_owned(),
            third_party.join("coreruleset/crs-setup.conf.example"),
        ),
    ];
    for entry in fs::read_dir(&rules).map_err(|error| {
        format!(
            "cannot read {} (is the CRS checked out?): {error}",
            rules.display()
        )
    })? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        let name = entry.file_name().into_string().map_err(|name| {
            format!(
                "non-UTF-8 file name in {}: {}",
                rules.display(),
                name.to_string_lossy()
            )
        })?;
        files.push((format!("@owasp_crs/{name}"), entry.path()));
    }
    files.sort();

    let mut table = String::from("pub(crate) static FILES: &[(&str, &[u8])] = &[\n");
    for (name, path) in &files {
        writeln!(
            table,
            "    ({name:?}, include_bytes!({:?})),",
            path_text(path)?
        )?;
        println!("cargo:rerun-if-changed={}", path.display());
    }
    table.push_str("];\n");
    println!("cargo:rerun-if-changed={}", rules.display());

    let out = PathBuf::from(std::env::var("OUT_DIR")?).join("embedded.rs");
    fs::write(out, table)?;
    println!("cargo:rerun-if-changed=build.rs");
    Ok(())
}

fn path_text(path: &Path) -> Result<&str, Box<dyn Error>> {
    path.to_str()
        .ok_or_else(|| format!("non-UTF-8 path {}", path.display()).into())
}
