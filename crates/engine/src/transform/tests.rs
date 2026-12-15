use super::*;

/// The fuzz and parity seeds pick a transformation by its index in `ALL` (`fuzz/src/lib.rs`,
/// `fuzz/seeds/transforms/`): reordering it silently changes what every seed exercises. Append, never reorder.
#[test]
fn all_keeps_its_order() {
    assert_eq!(
        Transformation::ALL,
        [
            Transformation::Lowercase,
            Transformation::UrlDecodeUni,
            Transformation::UrlDecode,
            Transformation::RemoveNulls,
            Transformation::ReplaceNulls,
            Transformation::CompressWhitespace,
            Transformation::RemoveWhitespace,
            Transformation::NormalizePath,
            Transformation::NormalizePathWin,
            Transformation::HtmlEntityDecode,
        ]
    );
}

#[test]
fn names_round_trip_in_coraza_spelling() {
    for transformation in Transformation::ALL {
        assert_eq!(
            Transformation::from_name(transformation.name()),
            Some(transformation)
        );
    }
}

#[test]
fn names_ignore_ascii_case_and_accept_both_spellings() {
    assert_eq!(
        Transformation::from_name("URLDECODEUNI"),
        Some(Transformation::UrlDecodeUni)
    );
    assert_eq!(
        Transformation::from_name("normalisePath"),
        Some(Transformation::NormalizePath)
    );
    assert_eq!(
        Transformation::from_name("normalisepathwin"),
        Some(Transformation::NormalizePathWin)
    );
    assert_eq!(Transformation::from_name("none"), None);
    assert_eq!(Transformation::from_name("base64Decode"), None);
}

#[test]
fn each_parsed_name_reaches_the_transformation_of_that_name() {
    use crate::seclang::Transformation as Parsed;
    // The parser's profile has eight of the ten (`urlDecode` and `replaceNulls` are not in it).
    for parsed in [
        Parsed::Lowercase,
        Parsed::UrlDecodeUni,
        Parsed::RemoveNulls,
        Parsed::CompressWhitespace,
        Parsed::RemoveWhitespace,
        Parsed::NormalizePath,
        Parsed::NormalizePathWin,
        Parsed::HtmlEntityDecode,
    ] {
        let ported = Transformation::from_parsed(parsed);
        assert_eq!(
            ported.map(|t| t.name().to_ascii_lowercase()),
            Some(format!("{parsed:?}").to_ascii_lowercase())
        );
    }
}

#[test]
fn t_none_and_unported_names_have_no_dispatch() {
    use crate::seclang::Transformation as Parsed;
    assert_eq!(Transformation::from_parsed(Parsed::None), None);
    assert_eq!(Transformation::from_parsed(Parsed::Base64Decode), None);
}

#[test]
fn a_chain_applies_in_order_and_borrows_when_nothing_changes() {
    let chain = [Transformation::UrlDecodeUni, Transformation::Lowercase];
    assert_eq!(apply_chain(&chain, b"%41B").as_ref(), b"ab");
    let out = apply_chain(&chain, b"abc");
    assert!(matches!(out, Cow::Borrowed(b"abc")));
    let none = apply_chain(&[], b"%41");
    assert!(matches!(none, Cow::Borrowed(b"%41")));
}

#[test]
fn a_chain_whose_later_step_shortens_a_copy_keeps_the_prefix() {
    // `a/..` leaves `Cow::Borrowed` of a prefix of the copy the step before made.
    let chain = [Transformation::UrlDecode, Transformation::NormalizePath];
    assert_eq!(apply_chain(&chain, b"%2fa//").as_ref(), b"/a/");
}

#[test]
fn every_transformation_leaves_the_empty_input_alone() {
    for transformation in Transformation::ALL {
        let out = transformation.apply(b"");
        assert!(out.value.is_empty(), "{}", transformation.name());
    }
}
