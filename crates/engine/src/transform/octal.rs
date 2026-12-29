// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The octal digits that `jsDecode` and `escapeSeqDecode` read.
//!
//! Go reads them with `strconv.ParseUint(digits, 8, 8)` (`js_decode.go:119`) and `strconv.ParseUint(digits, 8, 16)`
//! (`escape_seq_decode.go:94`); both are fed one to three octal digits, so neither can fail.

/// Coraza's `isodigit` (`js_decode.go:171-173`) and `isODigit` (`escape_seq_decode.go:117-119`): `0` to `7`.
pub(super) const fn is_octal(byte: u8) -> bool {
    matches!(byte, b'0'..=b'7')
}

/// The value of one to three octal digits, as a byte: `byte(strconv.ParseUint(digits, 8, 16))`, which keeps the low
/// eight bits of `\777`. `digits` holds octal digits only.
pub(super) fn octal_low_byte(digits: &[u8]) -> u8 {
    let value = digits.iter().fold(0_u16, |value, &digit| {
        value
            .saturating_mul(8)
            .saturating_add(u16::from(digit.saturating_sub(b'0')))
    });
    u8::try_from(value & 0xff).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn octal_digits_are_zero_to_seven() {
        assert!((0..=u8::MAX).filter(|&byte| is_octal(byte)).eq(b'0'..=b'7'));
    }

    #[test]
    fn the_value_keeps_the_low_byte() {
        assert_eq!(octal_low_byte(b"0"), 0);
        assert_eq!(octal_low_byte(b"12"), 0o12);
        assert_eq!(octal_low_byte(b"377"), 0xff);
        assert_eq!(octal_low_byte(b"666"), 0xb6);
        assert_eq!(octal_low_byte(b"777"), 0xff);
        assert_eq!(octal_low_byte(b"412"), 0x0a);
    }
}
