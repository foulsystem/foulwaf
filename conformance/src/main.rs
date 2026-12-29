// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The conformance runner: runs the CRS regression tests through the engine in process and applies the skip list and
//! CRS's Coraza overrides (D21, D52).
//!
//! `foulwaf-conformance [--root <dir>] [--report <file.json>] [--update-baseline]`
//!
//! `<dir>` is the workspace root, where the CRS checkout, `conformance/baseline.json` and `conformance/skip.yaml` are;
//! `--root`, else `FOULWAF_ROOT`, else the root this crate was built in (for `cargo run`).
//!
//! Exit status: 0 when nothing is below `conformance/baseline.json` and nothing above it, 1 when something is (a drop
//! is a regression; a rise needs `--update-baseline`, which never lowers a count and never drops a test), 2 on any
//! other error. A closed stdout exits quietly.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use foulwaf_conformance::baseline::Baseline;
use foulwaf_conformance::corpus::Corpus;
use foulwaf_conformance::overrides::Overrides;
use foulwaf_conformance::profile::{Paranoia, Profile, RulesDir};
use foulwaf_conformance::report::Report;
use foulwaf_conformance::skip::SkipList;
use foulwaf_engine::Program;

/// Command-line options.
#[derive(Debug, Default)]
struct Options {
    root: Option<PathBuf>,
    report: Option<PathBuf>,
    update_baseline: bool,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(err) => {
            let broken_pipe = err.chain().any(|cause| {
                cause
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
            });
            if broken_pipe {
                // Rust ignores SIGPIPE, so `foulwaf-conformance | head` surfaces as an error.
                return ExitCode::SUCCESS;
            }
            eprintln!("error: {err:#}");
            ExitCode::from(2)
        }
    }
}

fn parse_args() -> Result<Options> {
    let mut options = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                options.root = Some(args.next().context("--root needs a directory")?.into());
            }
            "--report" => {
                options.report = Some(args.next().context("--report needs a file")?.into());
            }
            "--update-baseline" => options.update_baseline = true,
            other => bail!("unknown argument {other:?}"),
        }
    }
    Ok(options)
}

/// `--root`, else `FOULWAF_ROOT`, else the workspace this binary was built in.
fn root(option: Option<PathBuf>) -> PathBuf {
    option
        .or_else(|| std::env::var_os("FOULWAF_ROOT").map(PathBuf::from))
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".."))
}

fn run() -> Result<ExitCode> {
    let options = parse_args()?;
    let root = root(options.root);
    let baseline_path = root.join("conformance/baseline.json");
    let regression = root.join("third_party/coreruleset/tests/regression");

    let corpus = Corpus::load(&regression.join("tests"))?;
    let profile = Profile::load(&root, Paranoia::Pl4)?;
    let program = Program::compile(&profile.sources(), &RulesDir::new(&root))
        .context("cannot compile the rule set")?;
    let skip = SkipList::load(&root.join("conformance/skip.yaml"))?;
    let overrides = Overrides::load(&regression.join("coraza-overrides.yaml"))?;
    let report = Report::run(&corpus, &program, &skip, &overrides)?;

    let mut stdout = io::stdout().lock();
    write!(stdout, "{}", report.summary())?;
    if let Some(path) = &options.report {
        let json = serde_json::to_string_pretty(&report)?;
        std::fs::write(path, json).with_context(|| format!("cannot write {}", path.display()))?;
    }

    let actual = report.baseline();
    let baseline = Baseline::load(&baseline_path)?;
    let regressions = actual.regressions_against(&baseline);
    if !regressions.is_empty() {
        for regression in regressions {
            writeln!(stdout, "regression: {regression}")?;
        }
        return Ok(ExitCode::FAILURE);
    }
    if actual == baseline {
        return Ok(ExitCode::SUCCESS);
    }
    if options.update_baseline {
        actual.save(&baseline_path)?;
        writeln!(stdout, "baseline updated: {} passes", actual.passed)?;
        return Ok(ExitCode::SUCCESS);
    }
    writeln!(
        stdout,
        "baseline is stale: passes rose; run with --update-baseline and commit conformance/baseline.json"
    )?;
    Ok(ExitCode::FAILURE)
}
