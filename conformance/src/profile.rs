// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The rule set the tests run against: `coraza.conf-recommended`, CRS's `crs-setup.conf.example` and its `rules/*.conf`,
//! at the thresholds CRS's own test setup uses, and `BLOCKING_PARANOIA: 4` (D21). The benchmarks also compile it at
//! paranoia level 1 (D112).
//!
//! `tests/docker-compose.yml` of CRS v4.32.0 (`x-common-env`) sets `BLOCKING_PARANOIA: 4`, `ARG_LENGTH: 400`,
//! `TOTAL_ARG_LENGTH: 6400`, `COMBINED_FILE_SIZES: 65535` and `MAX_FILE_SIZE: 64100`. The example setup file keeps
//! them commented out, so the runner sets them with the same `SecAction` ids the example uses.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use foulwaf_engine::{Resolver, Source};

/// The paranoia level the rule set blocks at, `tx.blocking_paranoia_level`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paranoia {
    /// CRS's default, and production's (D6).
    Pl1 = 1,
    /// Level 2.
    Pl2 = 2,
    /// Level 3.
    Pl3 = 3,
    /// Every rule, as CRS's test setup runs (D21).
    Pl4 = 4,
}

/// The engine mode, `paranoia`, and the thresholds of CRS's test setup (`tests/docker-compose.yml` at v4.32.0), as
/// the `SecAction`s of `crs-setup.conf.example` that would set them.
///
/// `SecRuleEngine DetectionOnly` is the mode of CRS's own rig (`tests/docker-compose.yml:16,60`: `MODSEC_RULE_ENGINE`,
/// `CORAZA_RULE_ENGINE`) and the default of `coraza.conf-recommended:11`. It is set again here so that the profile
/// states the mode instead of inheriting it (D52).
fn overrides(paranoia: Paranoia) -> String {
    let level = paranoia as u8;
    format!(
        r#"SecRuleEngine DetectionOnly
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level={level}"
SecAction "id:900320,phase:1,pass,t:none,nolog,setvar:tx.arg_length=400"
SecAction "id:900330,phase:1,pass,t:none,nolog,setvar:tx.total_arg_length=6400"
SecAction "id:900340,phase:1,pass,t:none,nolog,setvar:tx.max_file_size=64100"
SecAction "id:900350,phase:1,pass,t:none,nolog,setvar:tx.combined_file_sizes=65535"
"#
    )
}

/// The plugin files CRS's test rig loads before the rules: configuration, then `-before`, each group in glob order
/// (`INSTALL.md:103-104`: `plugins/*-config.conf`, then `plugins/*-before.conf`). The rig's own image holds its include
/// outside the checkout, so the order is that of the documented one, which sorts `crs-test-plugin` before `empty`.
const PLUGINS_BEFORE: &[&str] = &[
    "empty-config.conf",
    "crs-test-plugin-before.conf",
    "empty-before.conf",
];

/// The plugin files it loads after the rules.
const PLUGINS_AFTER: &[&str] = &["empty-after.conf"];

/// Why the rule set could not be read.
#[derive(Debug, thiserror::Error)]
#[error("cannot read {}", path.display())]
pub struct ProfileError {
    path: PathBuf,
    source: io::Error,
}

/// The sources of the rule set, in the order they are compiled.
#[derive(Debug)]
pub struct Profile {
    sources: Vec<(String, Vec<u8>)>,
}

impl Profile {
    /// Reads the rule set from the workspace root `root`, blocking at `paranoia`: [`Paranoia::Pl4`] for the regression
    /// tests.
    ///
    /// # Errors
    ///
    /// Returns the first file that cannot be read.
    pub fn load(root: &Path, paranoia: Paranoia) -> Result<Self, ProfileError> {
        let crs = root.join("third_party/coreruleset");
        let read = |path: &Path| {
            fs::read(path).map_err(|source| ProfileError {
                path: path.to_owned(),
                source,
            })
        };
        let mut sources = vec![
            (
                "coraza.conf-recommended".to_owned(),
                read(&root.join("third_party/coraza.conf-recommended"))?,
            ),
            (
                "crs-setup.conf.example".to_owned(),
                read(&crs.join("crs-setup.conf.example"))?,
            ),
            (
                "overrides.conf".to_owned(),
                overrides(paranoia).into_bytes(),
            ),
        ];
        // The coraza-caddy service of CRS's own rig mounts `tests/regression/plugins` as the plugins directory
        // (`tests/docker-compose.yml:143`), and the CRS include order loads a plugin's `-config` and `-before` files
        // before the rules and its `-after` files after them. `PLUGINS_BEFORE` and `PLUGINS_AFTER` list them in that
        // order; the tests of 901600 to 901660 need `crs-test-plugin-before.conf`.
        for name in PLUGINS_BEFORE {
            sources.push((
                (*name).to_owned(),
                read(&crs.join("tests/regression/plugins").join(name))?,
            ));
        }
        let rules = crs.join("rules");
        let mut names: Vec<PathBuf> = fs::read_dir(&rules)
            .map_err(|source| ProfileError {
                path: rules.clone(),
                source,
            })?
            .map(|entry| {
                entry.map(|e| e.path()).map_err(|source| ProfileError {
                    path: rules.clone(),
                    source,
                })
            })
            .collect::<Result<_, _>>()?;
        names.retain(|path| path.extension().is_some_and(|ext| ext == "conf"));
        names.sort();
        for path in names {
            let name = path
                .file_name()
                .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
            sources.push((name, read(&path)?));
        }
        for name in PLUGINS_AFTER {
            sources.push((
                (*name).to_owned(),
                read(&crs.join("tests/regression/plugins").join(name))?,
            ));
        }
        Ok(Self { sources })
    }

    /// The sources, for [`foulwaf_engine::Program::compile`].
    #[must_use]
    pub fn sources(&self) -> Vec<Source<'_>> {
        self.sources
            .iter()
            .map(|(name, text)| Source { name, text })
            .collect()
    }
}

/// Resolves the data files (`@pmFromFile`, `@ipMatchFromFile`) of the rules from `rules/`.
#[derive(Debug)]
pub struct RulesDir(PathBuf);

impl RulesDir {
    /// The `rules/` directory of the CRS checkout under the workspace root `root`.
    #[must_use]
    pub fn new(root: &Path) -> Self {
        Self(root.join("third_party/coreruleset/rules"))
    }
}

impl Resolver for RulesDir {
    fn resolve(&self, path: &str) -> Option<Vec<u8>> {
        // Only a file name: a rule cannot reach out of the directory.
        if path.is_empty() || path.contains(['/', '\\']) || path == ".." {
            return None;
        }
        fs::read(self.0.join(path)).ok()
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::{PLUGINS_AFTER, PLUGINS_BEFORE, Paranoia, overrides};

    /// `e2e/foulwaf.yaml` (D109) writes this profile as the agent's `directives`: the engine mode and thresholds, and
    /// the plugin `Include`s around CRS's rules, in the order `Profile::load` compiles them. A change to one of them
    /// that misses the other would make the HTTP check test another profile than the in-process one.
    #[test]
    fn the_http_checks_agent_config_holds_this_profile() {
        let text = fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../e2e/foulwaf.yaml"))
            .expect("e2e/foulwaf.yaml is read");
        let directives: Vec<&str> = text.lines().map(str::trim).collect();

        let text = overrides(Paranoia::Pl4);
        let overrides: Vec<&str> = text.lines().collect();
        assert!(
            directives
                .windows(overrides.len())
                .any(|window| window == overrides),
            "the lines of the PL4 overrides, in a row, are not in e2e/foulwaf.yaml"
        );

        let plugin = |name: &&str| {
            format!("Include ../third_party/coreruleset/tests/regression/plugins/{name}")
        };
        let expected: Vec<String> = PLUGINS_BEFORE
            .iter()
            .map(plugin)
            .chain(["Include @owasp_crs/*.conf".to_owned()])
            .chain(PLUGINS_AFTER.iter().map(plugin))
            .collect();
        let includes: Vec<&str> = directives
            .iter()
            .copied()
            .filter(|line| {
                line.starts_with("Include ../third_party/")
                    || line.starts_with("Include @owasp_crs/")
            })
            .collect();
        assert_eq!(includes, expected);
    }
}
