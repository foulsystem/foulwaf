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
            Transformation::JsDecode,
            Transformation::Utf8ToUnicode,
            Transformation::CssDecode,
            Transformation::CmdLine,
            Transformation::ReplaceComments,
            Transformation::EscapeSeqDecode,
            Transformation::HexEncode,
            Transformation::Length,
            Transformation::Base64Decode,
            Transformation::Sha1,
            Transformation::RemoveCommentsChar,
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
    assert_eq!(
        Transformation::from_name("BASE64DECODE"),
        Some(Transformation::Base64Decode)
    );
    // Not used by the CRS (D2).
    assert_eq!(Transformation::from_name("base64DecodeExt"), None);
    assert_eq!(Transformation::from_name("md5"), None);
}

#[test]
fn each_parsed_name_reaches_the_transformation_of_that_name() {
    use crate::seclang::Transformation as Parsed;
    // The parser's profile has every one but `urlDecode` and `replaceNulls`.
    for parsed in [
        Parsed::Lowercase,
        Parsed::UrlDecodeUni,
        Parsed::RemoveNulls,
        Parsed::CompressWhitespace,
        Parsed::RemoveWhitespace,
        Parsed::NormalizePath,
        Parsed::NormalizePathWin,
        Parsed::HtmlEntityDecode,
        Parsed::JsDecode,
        Parsed::Utf8ToUnicode,
        Parsed::CssDecode,
        Parsed::CmdLine,
        Parsed::ReplaceComments,
        Parsed::EscapeSeqDecode,
        Parsed::HexEncode,
        Parsed::Length,
        Parsed::Base64Decode,
        Parsed::Sha1,
        Parsed::RemoveCommentsChar,
    ] {
        let ported = Transformation::from_parsed(parsed);
        assert_eq!(
            ported.map(|t| t.name().to_ascii_lowercase()),
            Some(format!("{parsed:?}").to_ascii_lowercase())
        );
    }
}

#[test]
fn t_none_has_no_dispatch() {
    use crate::seclang::Transformation as Parsed;
    assert_eq!(Transformation::from_parsed(Parsed::None), None);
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

/// `rule.go:748-765`: the input is not in the result, a step that changes nothing adds nothing, and a step runs on
/// the last value a step changed.
#[test]
fn multi_match_collects_the_value_each_changing_step_makes() {
    let chain = [
        Transformation::Lowercase,
        Transformation::UrlDecodeUni,
        Transformation::RemoveNulls,
        Transformation::Lowercase,
    ];
    assert_eq!(
        changed_steps(&chain, b"%41B"),
        vec![b"%41b".to_vec(), b"Ab".to_vec(), b"ab".to_vec()]
    );
    let none: Vec<Vec<u8>> = Vec::new();
    assert_eq!(changed_steps(&chain, b"abc"), none);
    assert_eq!(changed_steps(&[], b"%41"), none);
}

#[test]
fn a_chain_whose_later_step_shortens_a_copy_keeps_the_prefix() {
    // `a/..` leaves `Cow::Borrowed` of a prefix of the copy the step before made.
    let chain = [Transformation::UrlDecode, Transformation::NormalizePath];
    assert_eq!(apply_chain(&chain, b"%2fa//").as_ref(), b"/a/");
}

#[test]
fn the_empty_input_stays_empty_except_for_those_that_make_a_new_value() {
    for transformation in Transformation::ALL {
        let out = transformation.apply(b"");
        match transformation {
            Transformation::Length => assert_eq!(out.value.as_ref(), b"0"),
            Transformation::Sha1 => assert_eq!(out.value.len(), 20),
            _ => assert!(out.value.is_empty(), "{}", transformation.name()),
        }
    }
}
