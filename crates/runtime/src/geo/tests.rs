// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The oracle is the test databases of `crates/geoip` and the JSON they are written from (D28, D234).

use super::*;
use crate::config::ConfigFile;
use crate::loader::{self, Warning};

/// In both test databases, in the Country one alone and in the ASN one alone.
pub(crate) const LINKOPING: &str = "89.160.20.112";
pub(crate) const LONDON: &str = "81.2.69.142";
pub(crate) const GOOGLE: &str = "1.0.0.1";

/// The Country and the ASN test databases.
pub(crate) fn databases() -> Databases {
    let geo = Geo {
        country: Some(fixture("GeoLite2-Country-Test.mmdb")),
        asn: Some(fixture("GeoLite2-ASN-Test.mmdb")),
        ..Geo::default()
    };
    geo.load(Path::new(""), &Databases::default()).unwrap()
}

/// A test database of `crates/geoip`.
fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../geoip/tests/fixtures/test-data")
        .join(name)
}

/// The config file of `geo`, in `dir`.
fn config(dir: &Path, geo: &str) -> Result<ConfigFile, crate::ConfigError> {
    let path = dir.join("foulwaf.yaml");
    std::fs::write(&path, format!("bind: 127.0.0.1:9000\n{geo}")).unwrap();
    ConfigFile::read(&path)
}

/// The databases of the config file `file`.
fn load(file: &ConfigFile) -> Databases {
    let geo = &file.config().geo;
    geo.load(file.dir(), &Databases::default()).unwrap()
}

/// What `Runtime::check` says of `geo`, which a start says too.
fn refused(dir: &Path, geo: &str) -> String {
    let file = config(dir, geo).unwrap();
    let error = crate::Runtime::check(&file).unwrap_err();
    assert!(matches!(error, LoadError::Geo { .. }), "{error:?}");
    let started = crate::Runtime::start(file).unwrap_err();
    assert_eq!(started.to_string(), error.to_string());
    error.to_string()
}

#[test]
fn a_block_without_a_path_locates_nobody_and_a_key_without_a_value_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    for geo in ["", "geo: {}\n"] {
        let file = config(dir.path(), geo).unwrap();
        assert_eq!(file.config().geo, Geo::default());
        assert_eq!(load(&file).iter().count(), 0);
    }
    for (geo, said) in [
        ("geo:\n", "geo"),
        ("geo: {country: }\n", "empty path"),
        ("geo: {asn: ''}\n", "empty path"),
        ("geo: {city: a}\n", "unknown field `city`"),
    ] {
        let error = config(dir.path(), geo).unwrap_err().to_string();
        assert!(error.contains(said), "{geo}: {error}");
    }
}

#[test]
fn the_databases_are_checked_every_minute_unless_the_config_says_otherwise() {
    let dir = tempfile::tempdir().unwrap();
    let every = |geo: &str| {
        let file = config(dir.path(), geo).unwrap();
        file.config().geo.check_interval()
    };
    let minutes = |count| Some(Duration::from_mins(count));
    assert_eq!(every("geo: {country: a}\n"), minutes(1));
    assert_eq!(every("geo: {asn: a, check_interval: 1h}\n"), minutes(60));
    // Nothing to check.
    assert_eq!(every("geo: {check_interval: 1h}\n"), None);
    assert_eq!(every(""), None);
    // What `reload.check_interval` refuses, in the same words.
    let said = |text: &str| config(dir.path(), text).unwrap_err().to_string();
    for value in ["0s", "1", "1.5s", "1d", "ms", ""] {
        let error = said(&format!("geo: {{country: a, check_interval: '{value}'}}\n"));
        let reload = said(&format!("reload: {{check_interval: '{value}'}}\n"));
        // What follows the place.
        let reason = |error: &str| {
            let (_, reason) = error.lines().next().unwrap().split_once("column ").unwrap();
            reason.split_once(": ").unwrap().1.to_owned()
        };
        assert!(error.contains(&reason(&reload)), "{value}: {error}");
    }
}

#[test]
fn a_relative_path_is_relative_to_the_config_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(
        fixture("GeoLite2-ASN-Test.mmdb"),
        dir.path().join("asn.mmdb"),
    )
    .unwrap();
    let country = fixture("GeoLite2-Country-Test.mmdb");
    let file = config(
        dir.path(),
        &format!("geo: {{country: {country:?}, asn: asn.mmdb}}\n"),
    )
    .unwrap();
    let databases = load(&file);
    let held: Vec<_> = databases
        .iter()
        .map(|held| (held.key, held.database.database_type(), held.bytes))
        .collect();
    let size = |name| std::fs::read(fixture(name)).unwrap().len();
    assert_eq!(
        held,
        [
            (
                "country",
                "GeoLite2-Country",
                size("GeoLite2-Country-Test.mmdb")
            ),
            ("asn", "GeoLite2-ASN", size("GeoLite2-ASN-Test.mmdb")),
        ]
    );
}

/// D111: a directory or a device is refused before it is read.
#[test]
fn a_file_that_cannot_be_read_or_is_no_database_fails_the_load() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("text"), "not a database\n").unwrap();
    std::fs::create_dir(dir.path().join("directory")).unwrap();
    std::os::unix::fs::symlink("/dev/zero", dir.path().join("device")).unwrap();
    for key in ["country", "asn"] {
        for (name, said) in [
            ("absent", "cannot read the file"),
            ("directory", "not a regular file"),
            ("device", "not a regular file"),
            ("text", "not a MaxMind DB file"),
        ] {
            let error = refused(dir.path(), &format!("geo: {{{key}: {name}}}\n"));
            let path = dir.path().join(name).display().to_string();
            for part in [&format!("`geo.{key}`"), &path, said] {
                assert!(error.contains(part), "{part}: {error}");
            }
        }
    }
}

#[test]
fn a_database_of_another_kind_fails_the_load_and_its_type_is_named() {
    let dir = tempfile::tempdir().unwrap();
    for (key, name, found) in [
        ("country", "GeoLite2-ASN-Test.mmdb", "GeoLite2-ASN"),
        ("asn", "GeoLite2-Country-Test.mmdb", "GeoLite2-Country"),
        ("country", "GeoLite2-City-Test.mmdb", "GeoLite2-City"),
        ("asn", "GeoLite2-City-Test.mmdb", "GeoLite2-City"),
    ] {
        let path = fixture(name);
        let error = refused(dir.path(), &format!("geo: {{{key}: {path:?}}}\n"));
        for part in [
            &format!("`geo.{key}`"),
            &path.display().to_string(),
            &format!("its type is {found:?}"),
        ] {
            assert!(error.contains(part), "{part}: {error}");
        }
    }

    // The case counts.
    let mut bytes = std::fs::read(fixture("GeoLite2-ASN-Test.mmdb")).unwrap();
    let name = b"GeoLite2-ASN";
    let at = bytes.windows(name.len()).position(|part| part == name);
    bytes[at.unwrap()..][..name.len()].make_ascii_lowercase();
    std::fs::write(dir.path().join("lower"), bytes).unwrap();
    let error = refused(dir.path(), "geo: {asn: lower}\n");
    assert!(error.contains(r#"its type is "geolite2-asn""#), "{error}");
}

/// D248: a database is refused before the time a compile takes.
#[test]
fn a_database_is_read_before_a_program_is_compiled() {
    let dir = tempfile::tempdir().unwrap();
    let bad = "applications: [{name: a, directives: SecBogus}]\n";
    let file = config(dir.path(), bad).unwrap();
    let error = crate::Runtime::check(&file).unwrap_err();
    assert!(!matches!(error, LoadError::Geo { .. }), "{error:?}");
    refused(dir.path(), &format!("geo: {{country: absent}}\n{bad}"));
}

/// D234: neither the hash of a load nor the one a poll computes covers a database, and a poll does not read it.
#[test]
fn a_database_is_no_input_of_the_content_hash() {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("country.mmdb");
    let mut bytes = std::fs::read(fixture("GeoLite2-Country-Test.mmdb")).unwrap();
    std::fs::write(&database, &bytes).unwrap();
    let file = config(dir.path(), "geo: {country: country.mmdb}\n").unwrap();
    let first = loader::load(&file).unwrap();
    let polled = || loader::current_hash(file.path(), &first.inputs);
    assert_eq!(polled(), Some(first.hash));

    // Another file, and as good a database: nothing reads what follows the metadata.
    bytes.push(0);
    std::fs::write(&database, &bytes).unwrap();
    assert_eq!(polled(), Some(first.hash));
    assert_eq!(loader::load(&file).unwrap().hash, first.hash);

    std::fs::remove_file(&database).unwrap();
    assert_eq!(polled(), Some(first.hash));
}

/// D250: only a `not_in` of an `allow` in force that does not name `unknown` is warned of, on each load.
#[test]
fn an_allow_that_exempts_unknown_addresses_unsaid_is_warned_of() {
    let dir = tempfile::tempdir().unwrap();
    let (country, asn) = (
        fixture("GeoLite2-Country-Test.mmdb"),
        fixture("GeoLite2-ASN-Test.mmdb"),
    );
    let warnings = |default: &str, own: &str| {
        let text = format!(
            "geo: {{country: {country:?}, asn: {asn:?}}}\n{default}\napplications:\n  - name: a\n    directives: SecRule ARGS \"@rx x\" \"id:1,phase:2,deny\"\n    {own}\n"
        );
        crate::Runtime::check(&config(dir.path(), &text).unwrap()).unwrap()
    };
    let of = |keys: &[&'static str]| -> Vec<Warning> {
        keys.iter()
            .map(|key| Warning::AllowsUnknown {
                application: "a".to_owned(),
                key,
            })
            .collect()
    };
    let silent = "allow: {country: {not_in: FR}}";
    for (default, own, expected) in [
        ("", silent, of(&["country"])),
        ("", "allow: {asn: {not_in: [64496]}}", of(&["asn"])),
        (
            "",
            "allow: {country: {not_in: FR}, asn: {not_in: 1}}",
            of(&["country", "asn"]),
        ),
        // The default, where the application takes it.
        (silent, "", of(&["country"])),
        (silent, "allow: {}", of(&[])),
        // The list says it, or inspects them.
        ("", "allow: {country: {not_in: [FR, unknown]}}", of(&[])),
        ("", "allow: {country: {in: [FR, unknown]}}", of(&[])),
        ("", "allow: {country: {in: FR}}", of(&[])),
        // Nobody is exempted.
        ("", "deny: {country: {not_in: FR}}", of(&[])),
    ] {
        assert_eq!(warnings(default, own), expected, "{default} {own}");
    }
    assert_eq!(
        warnings("", silent)[0].to_string(),
        "application \"a\": `allow` with `country: {not_in: ..}` lets an address the database does not know, and any whose lookup fails, pass uninspected: add `unknown` to the list to inspect them"
    );
}
