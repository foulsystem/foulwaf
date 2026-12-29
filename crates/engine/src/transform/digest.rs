// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The transformations that make a new value of the input rather than edit it: `hexEncode`, `length` and `sha1`.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/hex_encode.go:10-14`, `length.go:10-13` and
//! `sha1.go:41-56`; see `NOTICE` (D24). Each always sets Coraza's flag: the Go says so (`hex_encode.go:13`,
//! `length.go:12`, `sha1.go:54`, "the occurrence of an invariant transformation is so unlikely that we can assume
//! the transformation returns a changed value").

use sha1::{Digest, Sha1};

use super::Transformed;

/// A value that is always new, whatever the input.
const fn made(value: Vec<u8>) -> Transformed<'static> {
    Transformed {
        value: std::borrow::Cow::Owned(value),
        changed: true,
    }
}

/// Coraza's `hexEncode` (`hex_encode.go:10-14`): `hex.EncodeToString`, lowercase, two digits per byte.
pub(super) fn hex_encode(input: &[u8]) -> Transformed<'static> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = Vec::with_capacity(input.len().saturating_mul(2));
    for &byte in input {
        for nibble in [byte >> 4, byte & 0xf] {
            value.push(HEX.get(usize::from(nibble)).copied().unwrap_or(b'0'));
        }
    }
    made(value)
}

/// Coraza's `length` (`length.go:10-13`): `strconv.Itoa(len(data))`, in bytes.
pub(super) fn length(input: &[u8]) -> Transformed<'static> {
    made(input.len().to_string().into_bytes())
}

/// Coraza's `sha1T` (`sha1.go:41-56`): the 20 raw bytes of the SHA-1 of the input, not their hex. Go special-cases the
/// empty input with the digest of the empty string (`:35-39`, `:46-48`) only to avoid a FIPS 140 panic; the digest is
/// the same one. The FIPS 140-3 branch (`:42-44`), where Go refuses to hash, is not ported: it needs a Go runtime
/// setting the engine does not have.
pub(super) fn sha1(input: &[u8]) -> Transformed<'static> {
    made(Sha1::digest(input).to_vec())
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().fold(String::new(), |mut acc, byte| {
            let _ = write!(acc, "{byte:02x}");
            acc
        })
    }

    #[test]
    fn hex_encode_cases_of_coraza() {
        // `testdata/hexEncode.json`.
        for (input, want) in [
            (&b""[..], ""),
            (b"TestCase", "5465737443617365"),
            (b"Test\0Case", "546573740043617365"),
            (b"\xff\x00\x0a", "ff000a"),
        ] {
            let out = hex_encode(input);
            assert_eq!(out.value.as_ref(), want.as_bytes(), "{input:?}");
            assert!(out.changed, "the flag is set even for the empty input");
        }
    }

    #[test]
    fn length_cases_of_coraza() {
        // `testdata/length.json`.
        for (input, want) in [
            (&b""[..], "0"),
            (b"0123456789abcdef", "16"),
            (b"0123456789\tabcdef", "17"),
            (b"Test\0Case", "9"),
        ] {
            let out = length(input);
            assert_eq!(out.value.as_ref(), want.as_bytes(), "{input:?}");
            assert!(out.changed);
        }
        // Bytes, not characters.
        assert_eq!(length("\u{e9}".as_bytes()).value.as_ref(), b"2");
    }

    #[test]
    fn sha1_vectors_of_coraza() {
        // `sha1_test.go:11-17`, and the NIST vector "abc".
        for (input, want) in [
            ("", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            ("1234", "7110eda4d09e062aa5e4a390b0a572ac0d2c0220"),
            ("transformation", "1b3ad029ca2fb8fa799a27606993485cf5094ead"),
            ("abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        ] {
            let out = sha1(input.as_bytes());
            assert_eq!(out.value.len(), 20);
            assert_eq!(hex(&out.value), want, "{input:?}");
            assert!(out.changed);
        }
    }
}
