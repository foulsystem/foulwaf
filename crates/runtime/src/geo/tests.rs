//! The oracle is the test databases of `crates/geoip` and the JSON they are written from (D28, D234).

use super::*;
use crate::config::ConfigFile;
use crate::loader;

/// In both test databases, in the Country one alone and in the ASN one alone.
pub(crate) const LINKOPING: &str = "89.160.20.112";
pub(crate) const LONDON: &str = "81.2.69.142";
pub(crate) const GOOGLE: &str = "1.0.0.1";

/// The Country and the ASN test databases.
pub(crate) fn databases() -> Databases {
    let geo = Geo {
        country: Some(fixture("GeoLite2-Country-Test.mmdb")),
        asn: Some(fixture("GeoLite2-ASN-Test.mmdb")),
    };
    geo.load(Path::new("")).unwrap()
}

/// No database.
pub(crate) fn nowhere() -> Databases {
    Geo::default().load(Path::new("")).unwrap()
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

/// What a load of `geo` says, which `Runtime::check` says too.
fn refused(dir: &Path, geo: &str) -> String {
    let file = config(dir, geo).unwrap();
    let error = loader::load(&file).unwrap_err();
    assert!(matches!(error, LoadError::Geo { .. }), "{error:?}");
    let checked = crate::Runtime::check(&file).unwrap_err();
    assert_eq!(checked.to_string(), error.to_string());
    error.to_string()
}

#[test]
fn a_block_without_a_path_locates_nobody_and_a_key_without_a_value_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    for geo in ["", "geo: {}\n"] {
        let file = config(dir.path(), geo).unwrap();
        assert_eq!(file.config().geo, Geo::default());
        assert_eq!(loader::load(&file).unwrap().geo.iter().count(), 0);
    }
    for (geo, said) in [
        ("geo:\n", "geo"),
        ("geo: {country: }\n", "empty path"),
        ("geo: {asn: ''}\n", "empty path"),
        ("geo: {city: a}\n", "unknown field `city`"),
        (
            "geo: {country: a, check_interval: 1h}\n",
            "unknown field `check_interval`",
        ),
    ] {
        let error = config(dir.path(), geo).unwrap_err().to_string();
        assert!(error.contains(said), "{geo}: {error}");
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
    let loaded = loader::load(&file).unwrap();
    let held: Vec<_> = loaded
        .geo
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
    let error = loader::load(&file).unwrap_err();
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
    let second = loader::load(&file).unwrap();
    assert_eq!(second.geo.iter().next().unwrap().bytes, bytes.len());
    assert_eq!(second.hash, first.hash);

    std::fs::remove_file(&database).unwrap();
    assert_eq!(polled(), Some(first.hash));
}
