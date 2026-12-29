// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `@validateByteRange`: a table of the bytes a value may hold, built at load from `9,10,13,32-126`.
//!
//! The operand grammar and the evaluation follow `coraza v3.9.0:internal/operators/validate_byte_range.go:42-105`
//! (behaviour only, D24). The operator *matches* when the value breaks the rule: it holds a byte outside the table.

use super::number::{AtoiError, atoi};

/// Why an operand is not a byte-range list.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum ByteRangeError {
    /// A piece is not a number: Go's `Atoi` rejects it (`validate_byte_range.go:53-55`).
    #[error("`{0}` is not a number")]
    Number(String),
    /// A number is outside `0..=255` (`validate_byte_range.go:85-90`).
    #[error("invalid byte {0}")]
    Byte(i64),
}

/// The set of valid bytes of an `@validateByteRange` operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ByteRange {
    valid: Box<[bool; 256]>,
}

impl ByteRange {
    /// Parses a comma-separated list of bytes (`10`) and inclusive ranges (`32-126`), in decimal.
    ///
    /// Each piece is trimmed, then split at its first `-` (`validate_byte_range.go:49-53`). A range whose start is
    /// above its end is empty, not an error (`:75`). The operand is never empty here: Coraza makes an empty
    /// operand an `@unconditionalMatch` (`:45-47`), and the compiler does the same.
    ///
    /// # Errors
    ///
    /// [`ByteRangeError`] for a piece that is not a decimal number or not in `0..=255`, an empty piece
    /// (`1,,2`, a trailing comma) included, as in Coraza.
    pub(crate) fn parse(operand: &str) -> Result<Self, ByteRangeError> {
        let mut valid = Box::new([false; 256]);
        for piece in operand.split(',') {
            let piece = piece.trim();
            let (start, end) = match piece.split_once('-') {
                None => {
                    let byte = byte(piece)?;
                    (byte, byte)
                }
                Some((start, end)) => (byte(start)?, byte(end)?),
            };
            for b in start..=end {
                if let Some(slot) = valid.get_mut(usize::from(b)) {
                    *slot = true;
                }
            }
        }
        Ok(Self { valid })
    }

    /// Whether `input` holds a byte outside the table. An empty value does not (`validate_byte_range.go:92-95`).
    pub(crate) fn matches(&self, input: &[u8]) -> bool {
        input
            .iter()
            .any(|&b| !self.valid.get(usize::from(b)).copied().unwrap_or(false))
    }
}

/// One decimal number of an operand, checked to be a byte.
fn byte(text: &str) -> Result<u8, ByteRangeError> {
    let number = match atoi(text.as_bytes()) {
        Ok(number) => number,
        Err(AtoiError::Syntax | AtoiError::Range(_)) => {
            return Err(ByteRangeError::Number(text.to_owned()));
        }
    };
    u8::try_from(number).map_err(|_| ByteRangeError::Byte(number))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn range(operand: &str) -> ByteRange {
        ByteRange::parse(operand).expect("a valid operand")
    }

    /// `coraza v3.9.0:internal/operators/validate_byte_range_test.go:13-26`: the Go string `"\u00d0\u0090"` is
    /// U+00D0 U+0090, the bytes c3 90 c2 90.
    #[test]
    fn coraza_full_range_accepts_everything() {
        assert!(!range("0-255").matches("\u{d0}\u{90}".as_bytes()));
    }

    /// Same file: the operand CRS 920270 and friends use; U+FFFD is `ef bf bd`, inside `128-255`.
    #[test]
    fn coraza_list_with_a_high_range() {
        let value = "/\u{fffd}index.html?test=test1";
        assert!(!range("9,10,13,32-126,128-255").matches(value.as_bytes()));
    }

    /// The `SpiderLabs` rows of `coraza v3.9.0:internal/operators/testdata/validateByteRange.json`, minus the empty
    /// operand, which is `@unconditionalMatch` and never reaches [`ByteRange`].
    #[test]
    fn coraza_testdata() {
        assert!(!range("0-255").matches(b""));
        assert!(!range("0-255").matches(b"abcdefghi"));
        assert!(!range("97-105").matches(b"abcdefghi"));
        assert!(range("97-105").matches(b"abcdefghij"));
        assert!(!range("0-255").matches("Ð".as_bytes()));
    }

    #[test]
    fn a_byte_outside_the_table_matches() {
        let crs = range("1-255");
        assert!(crs.matches(b"a\0b"));
        assert!(!crs.matches(b"abc"));
        assert!(range("32-126").matches(b"tab\there"));
        assert!(range("32-126").matches(&[0x80]));
    }

    #[test]
    fn an_empty_value_never_matches() {
        assert!(!range("32-126").matches(b""));
    }

    #[test]
    fn single_bytes_and_ranges_mix() {
        let table = range("9, 10 ,13,65-67");
        assert!(!table.matches(b"\t\n\rABC"));
        assert!(table.matches(b"D"));
        assert!(table.matches(b" "));
    }

    #[test]
    fn the_bitmap_holds_exactly_the_listed_bytes() {
        let table = range("0,7-9,255");
        for b in 0..=255_u8 {
            let listed = matches!(b, 0 | 7..=9 | 255);
            assert_eq!(!table.matches(&[b]), listed, "byte {b}");
        }
    }

    #[test]
    fn a_start_above_the_end_is_an_empty_range() {
        let table = range("5-3,65");
        assert!(table.matches(&[4]));
        assert!(!table.matches(b"A"));
    }

    #[test]
    fn bounds_are_inclusive() {
        let table = range("0-0,255-255");
        assert!(!table.matches(&[0, 255]));
        assert!(table.matches(&[1]));
    }

    #[test]
    fn a_number_out_of_range_is_a_load_error() {
        assert_eq!(ByteRange::parse("256"), Err(ByteRangeError::Byte(256)));
        assert_eq!(ByteRange::parse("0-256"), Err(ByteRangeError::Byte(256)));
        assert_eq!(
            ByteRange::parse("-5"),
            Err(ByteRangeError::Number(String::new()))
        );
        assert_eq!(ByteRange::parse("2-3,300"), Err(ByteRangeError::Byte(300)));
    }

    #[test]
    fn what_atoi_rejects_is_a_load_error() {
        for operand in [
            "a", "1-b", "1,,2", "1,", ",1", "1.5", "0x10", "1 - 5", "5--3",
        ] {
            assert!(ByteRange::parse(operand).is_err(), "{operand:?}");
        }
    }

    /// Go's `Atoi` takes a sign: `+5` is 5, and `-` splits the range first, so `-5` has an empty start.
    #[test]
    fn a_plus_sign_is_a_number() {
        assert!(!range("+65").matches(b"A"));
    }
}
