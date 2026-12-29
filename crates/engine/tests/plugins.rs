// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! CRS plugin loading and the config-time exclusions, over the real CRS rules (D54, D66).
//!
//! CRS loads a plugin's files around its rules (`third_party/coreruleset/INSTALL.md:103-106`):
//! `plugins/*-config.conf`, `plugins/*-before.conf`, the rules, `plugins/*-after.conf`. The tests write that
//! include list as a source, resolve the globs the way Coraza's `fs.Glob` does (lexical order,
//! `coraza v3.9.0:internal/seclang/parser.go:47-70`), and keep the plugin files in memory.
//! `REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf.example:58-73` says where each kind of exclusion goes: `ctl` in a
//! file before the rules, `SecRuleRemove*` and `SecRuleUpdate*` in one after them.

#![expect(
    clippy::expect_used,
    reason = "a test helper fails its test by panicking"
)]

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

use foulwaf_engine::{Connection, Outcome, Program, Resolver, Source, UniqueId};

/// CRS's `rules/` from the checkout, and the plugin files of one test, listed in any order.
struct Tree {
    plugins: Vec<(&'static str, &'static str)>,
}

fn third_party() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../third_party")
}

/// Whether `name` fits `pattern`, which has at most one `*`.
fn fits(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        Some((head, tail)) => {
            name.len() >= head.len() + tail.len() && name.starts_with(head) && name.ends_with(tail)
        }
        None => pattern == name,
    }
}

impl Resolver for Tree {
    fn expand(&self, _from: &str, pattern: &str) -> Vec<String> {
        let Some((dir, file)) = pattern.rsplit_once('/') else {
            return vec![pattern.to_owned()];
        };
        if !file.contains('*') {
            return vec![pattern.to_owned()];
        }
        let names: Vec<String> = match dir {
            "plugins" => self
                .plugins
                .iter()
                .map(|(name, _)| (*name).to_owned())
                .collect(),
            "rules" => fs::read_dir(third_party().join("coreruleset/rules"))
                .expect("the rules directory")
                .map(|entry| {
                    entry
                        .expect("an entry")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect(),
            _ => Vec::new(),
        };
        let mut found: Vec<String> = names
            .into_iter()
            .filter(|name| fits(file, name))
            .map(|name| format!("{dir}/{name}"))
            .collect();
        found.sort();
        found
    }

    fn resolve(&self, name: &str) -> Option<Vec<u8>> {
        match name.split_once('/') {
            Some(("plugins", file)) => self
                .plugins
                .iter()
                .find(|(plugin, _)| *plugin == file)
                .map(|(_, text)| text.as_bytes().to_vec()),
            Some(("rules", file)) => {
                fs::read(third_party().join("coreruleset/rules").join(file)).ok()
            }
            // A data file named by `@pmFromFile`.
            None => fs::read(third_party().join("coreruleset/rules").join(name)).ok(),
            Some(_) => None,
        }
    }
}

/// The deployment: Coraza's recommended file, CRS's setup file, then the include list of CRS's `INSTALL.md`.
fn program(plugins: Vec<(&'static str, &'static str)>) -> Program {
    let read = |path: &str| fs::read(third_party().join(path)).expect("a file of the checkout");
    let recommended = read("coraza.conf-recommended");
    let setup = read("coreruleset/crs-setup.conf.example");
    let includes = b"Include plugins/*-config.conf\nInclude plugins/*-before.conf\n\
                     Include rules/*.conf\nInclude plugins/*-after.conf\n";
    let sources = [
        Source {
            name: "coraza.conf-recommended",
            text: &recommended,
        },
        Source {
            name: "crs-setup.conf.example",
            text: &setup,
        },
        Source {
            name: "crs.conf",
            text: includes,
        },
    ];
    Program::compile(&sources, &Tree { plugins }).expect("the deployment compiles")
}

/// The ids that matched `GET uri`, in the order they ran.
fn matched(program: &Program, uri: &str, headers: &[(&str, &str)]) -> Vec<u32> {
    let mut transaction = program.transaction(
        Connection {
            client_addr: IpAddr::V4(Ipv4Addr::LOCALHOST),
        },
        UniqueId::Absent,
        None,
    );
    transaction.request_line(b"GET", uri.as_bytes(), b"HTTP/1.1");
    for (name, value) in headers {
        transaction.request_header(name.as_bytes(), value.as_bytes());
    }
    assert_eq!(
        transaction.process_request_headers().expect("phase 1"),
        Outcome::Continue
    );
    assert_eq!(
        transaction.process_request_body().expect("phase 2"),
        Outcome::Continue
    );
    transaction
        .process_logging()
        .expect("phase 5")
        .matched_rules
        .iter()
        .map(|rule| rule.id)
        .collect()
}

/// The ids of the test plugins and of the two CRS rules the tests watch.
fn watched(ids: Vec<u32>) -> Vec<u32> {
    ids.into_iter()
        .filter(|id| (9_100_000..9_200_000).contains(id) || [920_350, 941_110].contains(id))
        .collect()
}

const IP_HOST: &[(&str, &str)] = &[("Host", "127.0.0.1")];

/// 920350 (phase 1) matches a numeric `Host`; 941110 (phase 2) matches `<script>` in an argument.
const XSS: &str = "/?q=%3Cscript%3E";
const XSS_IN_SAFE: &str = "/?safe=%3Cscript%3E";

/// Config, then `-before` in lexical order, then the CRS rules, then `-after`: the order of `INSTALL.md:103-106`.
#[test]
fn plugin_files_load_around_the_rules_in_glob_order() {
    let program = program(vec![
        // Listed out of order on purpose: the glob sorts.
        (
            "plugin-after.conf",
            "SecAction \"id:9100020,phase:1,pass,log,msg:'after'\"\n",
        ),
        (
            "b-before.conf",
            "SecAction \"id:9100011,phase:1,pass,log,msg:'before b'\"\n",
        ),
        (
            "plugin-config.conf",
            "SecAction \"id:9100001,phase:1,pass,log,msg:'config'\"\n",
        ),
        (
            "a-before.conf",
            "SecAction \"id:9100010,phase:1,pass,log,msg:'before a'\"\n",
        ),
    ]);
    assert_eq!(
        watched(matched(&program, "/", IP_HOST)),
        [9_100_001, 9_100_010, 9_100_011, 920_350, 9_100_020]
    );
}

/// `Include plugins/*-before.conf` with no plugin installed is how a plain CRS deployment reads (Coraza only logs
/// "empty glob result", `parser.go:47-70`).
#[test]
fn a_deployment_with_no_plugin_loads_and_runs_the_rules() {
    let program = program(Vec::new());
    assert_eq!(watched(matched(&program, XSS, IP_HOST)), [920_350, 941_110]);
}

/// A plugin's `-after` file removes a CRS rule and narrows another's targets (`directives.go:565-601`,
/// `:1543-1623`), and a `-before` file's `ctl:ruleRemoveById` takes a rule out of one request (D64): the two compose
/// in one program, the removal for every request and the `ctl` for the one that asks.
#[test]
fn config_time_exclusions_and_ctl_compose_over_the_real_rules() {
    let control = program(Vec::new());
    assert_eq!(
        watched(matched(&control, XSS_IN_SAFE, IP_HOST)),
        [920_350, 941_110],
        "without the plugin, both rules match"
    );

    let program = program(vec![
        (
            "skip-before.conf",
            "SecRule REQUEST_HEADERS:X-Skip \"@streq 1\" \
             \"id:9100030,phase:1,pass,nolog,ctl:ruleRemoveById=941110\"\n",
        ),
        (
            "exclusions-after.conf",
            "SecRuleRemoveById 920350\nSecRuleUpdateTargetById 941110 \"!ARGS:safe\"\n",
        ),
    ]);
    // Removed at compile: 920350 never runs. Narrowed at compile: `q` still reaches 941110, `safe` does not.
    assert_eq!(watched(matched(&program, XSS, IP_HOST)), [941_110]);
    assert_eq!(watched(matched(&program, XSS_IN_SAFE, IP_HOST)), []);
    // Removed at run time, for this request only.
    let skip: &[(&str, &str)] = &[("Host", "127.0.0.1"), ("X-Skip", "1")];
    assert_eq!(watched(matched(&program, XSS, skip)), []);
    assert_eq!(watched(matched(&program, XSS, IP_HOST)), [941_110]);
}

/// A `ctl:ruleRemoveById` in the phase of the rule it names takes that rule out from that point on (D64,
/// `rulegroup.go:303-318`): a rule that already ran in the phase stays run, one after it does not.
#[test]
fn a_ctl_in_the_phase_of_its_target_removes_the_rules_after_it() {
    let program = program(vec![
        (
            "a-before.conf",
            "SecAction \"id:9100041,phase:2,pass,log,msg:\x27ran before the ctl\x27\"\n",
        ),
        (
            "b-before.conf",
            "SecRule REQUEST_HEADERS:X-Skip \"@streq 1\" \"id:9100040,phase:2,pass,nolog,\
             ctl:ruleRemoveById=9100041,ctl:ruleRemoveById=941110\"\n",
        ),
    ]);
    assert_eq!(
        watched(matched(&program, XSS, IP_HOST)),
        [920_350, 9_100_041, 941_110]
    );
    let skip: &[(&str, &str)] = &[("Host", "127.0.0.1"), ("X-Skip", "1")];
    assert_eq!(
        watched(matched(&program, XSS, skip)),
        [920_350, 9_100_041],
        "9100041 ran before the `ctl` of its phase, 941110 runs after it"
    );
}

/// A rule that has a config-time `SecRuleUpdateTargetById` exclusion and is hit by `ctl:ruleRemoveTargetById` for
/// another target in the same request keeps both: the request reaches it through neither `safe` nor `q`.
#[test]
fn a_ctl_target_exclusion_adds_to_the_config_time_one() {
    let program = program(vec![
        (
            "skip-before.conf",
            "SecRule REQUEST_HEADERS:X-Skip \"@streq 1\" \
             \"id:9100050,phase:1,pass,nolog,ctl:ruleRemoveTargetById=941110;ARGS:q\"\n",
        ),
        (
            "exclusions-after.conf",
            "SecRuleUpdateTargetById 941110 \"!ARGS:safe\"\n",
        ),
    ]);
    let both = "/?q=%3Cscript%3E&safe=%3Cscript%3E";
    assert_eq!(
        watched(matched(&program, both, IP_HOST)),
        [920_350, 941_110],
        "`q` still reaches the rule"
    );
    let skip: &[(&str, &str)] = &[("Host", "127.0.0.1"), ("X-Skip", "1")];
    assert_eq!(
        watched(matched(&program, both, skip)),
        [920_350],
        "`safe` by the config-time exclusion, `q` by the `ctl`"
    );
    assert_eq!(
        watched(matched(&program, "/?other=%3Cscript%3E", skip)),
        [920_350, 941_110],
        "any other argument still reaches it"
    );
}

/// An exclusion placed before the rules it names finds nothing to remove (`directives.go:502-503,556-558`), which is
/// why CRS puts it in the file after them (`REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf.example:58-73`).
#[test]
fn a_removal_in_a_before_file_does_nothing() {
    let program = program(vec![("early-before.conf", "SecRuleRemoveById 920350\n")]);
    assert_eq!(watched(matched(&program, XSS, IP_HOST)), [920_350, 941_110]);
}
