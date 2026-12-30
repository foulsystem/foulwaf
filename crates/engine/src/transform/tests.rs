// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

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

/// Without the bytes `transformation` acts on, `value` comes back as it is: the same bytes, borrowed, the flag unset.
fn assert_left_alone(transformation: Transformation, value: &[u8]) {
    let out = transformation.apply(value);
    let same = matches!(out.value, Cow::Borrowed(bytes) if std::ptr::eq(bytes, value));
    let shown = value.escape_ascii();
    assert!(same && !out.changed, "{} {shown}", transformation.name());
}

/// Every value of up to two bytes, and the shortest that each decoder of longer sequences changes (D268).
#[test]
fn a_short_value_without_the_bytes_a_transformation_acts_on_is_left_alone() {
    for transformation in Transformation::ALL {
        let Some(acts_on) = transformation.acts_on() else {
            continue;
        };
        let left: Vec<u8> = (0..=u8::MAX)
            .filter(|&byte| !acts_on.meets(ByteSet::of(&[byte])))
            .collect();
        for value in [&b""[..], b"&lt", b"&#1", b"%41", b"%u0041", b"<!--", b"-->"] {
            if !acts_on.meets(ByteSet::of(value)) {
                assert_left_alone(transformation, value);
            }
        }
        for &first in &left {
            assert_left_alone(transformation, &[first]);
            for &second in &left {
                assert_left_alone(transformation, &[first, second]);
            }
        }
    }
}

#[test]
fn only_the_transformations_that_make_a_new_value_act_on_any() {
    let any: Vec<Transformation> = Transformation::ALL
        .into_iter()
        .filter(|transformation| transformation.acts_on().is_none())
        .collect();
    assert_eq!(
        any,
        [
            Transformation::HexEncode,
            Transformation::Length,
            Transformation::Base64Decode,
            Transformation::Sha1,
        ]
    );
}

/// A chain acts on what each of its steps does, whatever its place; one that makes a new value makes one of the empty
/// value too; `t:none` does not ask for the bytes.
#[test]
fn a_chain_leaves_alone_a_value_that_no_step_acts_on() {
    let leaves = |steps: &[Transformation], value: &[u8]| {
        Chain::new(steps.into()).leaves_alone(|| ByteSet::of(value))
    };
    let chain = [Transformation::UrlDecodeUni, Transformation::Lowercase];
    assert!(leaves(&chain, b"abc"));
    assert!(leaves(&chain, b""));
    assert!(!leaves(&chain, b"a+c"));
    assert!(!leaves(&chain, b"abC"));
    for steps in [
        [Transformation::Lowercase, Transformation::Length],
        [Transformation::Length, Transformation::Lowercase],
    ] {
        assert!(!leaves(&steps, b""));
    }
    assert!(Chain::new(Box::default()).leaves_alone(|| panic!("asked for the bytes")));
}

/// Properties over any input (D73): what holds for every value, where the examples above and the oracle's corpus
/// (`tests/transform_parity.rs`) hold for chosen ones.
mod properties {
    use proptest::prelude::*;

    use super::*;

    /// Bytes, mostly the ones the decoders read, so that an input reaches their branches.
    fn input() -> impl Strategy<Value = Vec<u8>> {
        const READ: &[u8] = b"%+uU0aAfF9&#;xX\\/.*-<>\"' \t\r\n\0";
        prop::collection::vec(
            prop_oneof![1 => any::<u8>(), 2 => prop::sample::select(READ)],
            0..48,
        )
    }

    fn transformation() -> impl Strategy<Value = Transformation> {
        prop::sample::select(&Transformation::ALL[..])
    }

    /// `%XX` for each byte, the hex digits in either case.
    fn percent_encoded(bytes: &[u8], upper: &[bool]) -> Vec<u8> {
        bytes
            .iter()
            .zip(upper.iter().cycle())
            .flat_map(|(byte, &upper)| {
                let hex = if upper {
                    format!("%{byte:02X}")
                } else {
                    format!("%{byte:02x}")
                };
                hex.into_bytes()
            })
            .collect()
    }

    /// Standard base64 with its padding, a `\r\n` after each `wrap` characters when `wrap` is set.
    fn base64(bytes: &[u8], wrap: Option<usize>) -> Vec<u8> {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = Vec::new();
        for group in bytes.chunks(3) {
            let bits = group.iter().enumerate().fold(0_u32, |bits, (at, &byte)| {
                bits | u32::from(byte) << (16 - 8 * at)
            });
            for at in 0..4 {
                text.push(if at <= group.len() {
                    ALPHABET[usize::try_from(bits >> (18 - 6 * at) & 63).expect("six bits")]
                } else {
                    b'='
                });
            }
        }
        match wrap {
            Some(width) => text
                .chunks(width)
                .flat_map(|line| [line, b"\r\n"].concat())
                .collect(),
            None => text,
        }
    }

    proptest! {
        /// A borrowed output is the input or a prefix of it, never another slice (`Transformed::value`).
        #[test]
        fn a_borrowed_output_is_a_prefix_of_the_input(
            transformation in transformation(),
            input in input(),
        ) {
            if let Cow::Borrowed(value) = transformation.apply(&input).value {
                prop_assert_eq!(value.as_ptr(), input.as_ptr());
                prop_assert!(value.len() <= input.len());
            }
        }

        /// A chain that says it leaves a value alone gives it back as it is, and so does each of its steps (D268).
        #[test]
        fn a_value_without_the_bytes_a_chain_acts_on_is_left_alone(
            steps in prop::collection::vec(transformation(), 0..4),
            input in input(),
        ) {
            let acts_on = steps
                .iter()
                .filter_map(|step| step.acts_on())
                .fold(ByteSet::default(), ByteSet::union);
            let without: Vec<u8> = input
                .iter()
                .copied()
                .filter(|&byte| !acts_on.meets(ByteSet::of(&[byte])))
                .collect();
            let chain = Chain::new(steps.into());
            for value in [input, without] {
                if chain.leaves_alone(|| ByteSet::of(&value)) {
                    for &step in &chain.steps {
                        assert_left_alone(step, &value);
                    }
                    let out = apply_chain(&chain.steps, &value);
                    prop_assert!(matches!(out, Cow::Borrowed(bytes) if std::ptr::eq(bytes, &raw const *value)));
                }
            }
        }

        /// `apply_chain`'s borrowing is invisible: its value is each step applied to the copy the step before made.
        #[test]
        fn a_chain_is_its_steps_one_after_another(
            chain in prop::collection::vec(transformation(), 0..5),
            input in input(),
        ) {
            let stepwise = chain
                .iter()
                .fold(input.clone(), |value, step| step.apply(&value).value.into_owned());
            prop_assert_eq!(apply_chain(&chain, &input).into_owned(), stepwise);
        }

        /// The decoders Go runs in place (`url_decode.go`, `url_decode_uni.go`, `escape_seq_decode.go`,
        /// `replace_comments.go`, `js_decode.go`) cannot give more bytes than they read: nor can their ports.
        /// `just kani` proves it of `urlDecode` up to 4 bytes.
        #[test]
        fn the_decoders_go_runs_in_place_never_grow(input in input()) {
            for transformation in [
                Transformation::UrlDecode,
                Transformation::UrlDecodeUni,
                Transformation::EscapeSeqDecode,
                Transformation::ReplaceComments,
                Transformation::JsDecode,
            ] {
                let out = transformation.apply(&input);
                prop_assert!(out.value.len() <= input.len(), "{}", transformation.name());
            }
        }

        /// `urlDecode`'s flag is "holds a `%` or a `+`", decoded or not (`url_decode.go:12-14`).
        #[test]
        fn url_decode_flags_a_percent_or_a_plus(input in input()) {
            let changed = Transformation::UrlDecode.apply(&input).changed;
            prop_assert_eq!(changed, input.iter().any(|&byte| byte == b'%' || byte == b'+'));
        }

        /// The normalisations give a normal form: applied again, one changes nothing. `removeWhitespace` is not
        /// one: see `remove_whitespace_joins_neighbours_into_whitespace`.
        #[test]
        fn a_normalised_value_stays_as_it_is(input in input()) {
            for transformation in [
                Transformation::Lowercase,
                Transformation::RemoveNulls,
                Transformation::ReplaceNulls,
                Transformation::CompressWhitespace,
                Transformation::NormalizePath,
                Transformation::CmdLine,
                Transformation::ReplaceComments,
            ] {
                let once = transformation.apply(&input).value.into_owned();
                let twice = transformation.apply(&once).value.into_owned();
                prop_assert_eq!(once, twice, "{}", transformation.name());
            }
        }

        /// Both URL decoders give back any bytes percent-encoded.
        #[test]
        fn percent_encoded_bytes_decode_to_themselves(
            bytes in prop::collection::vec(any::<u8>(), 0..32),
            upper in prop::collection::vec(any::<bool>(), 1..4),
        ) {
            let encoded = percent_encoded(&bytes, &upper);
            for decoder in [Transformation::UrlDecode, Transformation::UrlDecodeUni] {
                prop_assert_eq!(decoder.apply(&encoded).value.into_owned(), bytes.clone());
            }
        }

        /// `base64Decode` gives back any bytes base64-encoded, padded and wrapped or not (Coraza v3.9.0
        /// `base64decode.go:10-115`: line breaks and padding are skipped).
        #[test]
        fn base64_encoded_bytes_decode_to_themselves(
            bytes in prop::collection::vec(any::<u8>(), 0..48),
            wrap in prop::option::of(1..80_usize),
        ) {
            let encoded = base64(&bytes, wrap);
            prop_assert_eq!(Transformation::Base64Decode.apply(&encoded).value.into_owned(), bytes);
        }

        /// The digests are what their names say: `hexEncode` the lower-case hex of every byte, `length` the decimal
        /// count of bytes, `sha1` twenty bytes.
        #[test]
        fn the_digests_are_what_they_say(input in input()) {
            let hex: Vec<u8> = input.iter().flat_map(|byte| format!("{byte:02x}").into_bytes()).collect();
            prop_assert_eq!(Transformation::HexEncode.apply(&input).value.into_owned(), hex);
            prop_assert_eq!(
                Transformation::Length.apply(&input).value.into_owned(),
                input.len().to_string().into_bytes()
            );
            prop_assert_eq!(Transformation::Sha1.apply(&input).value.len(), 20);
        }
    }
}
