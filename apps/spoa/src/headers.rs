//! The headers argument of `coraza-req` (D15): HAProxy's `req.hdrs_bin` or `req.hdrs`, decoded into the runtime's
//! `Request::headers`.
//!
//! `decode_text` is ported from coraza-spoa v0.9.1+15, `381ab07:internal/application.go`: `readHeaders` `:252-275`.
//! coraza-spoa carries no copyright line; it is licensed under the Apache License, Version 2.0 (D24). Its trim helper is
//! copied from `crates/engine/src/state/gostr.rs`, itself a port of Go's `strings.TrimSpace`: Copyright 2009 The Go
//! Authors, BSD-3-Clause (D24).
//!
//! Both forms keep the bytes as sent: a header name or value need not be UTF-8, and nothing is lowercased,
//! deduplicated or reordered. A malformed argument is an error, never a partial list: a request whose headers the
//! agent cannot read must not be evaluated as if it had fewer (D37).

// Parsers of outside data (D39).
#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

use std::num::NonZeroUsize;

use thiserror::Error;

/// The headers, in the order received, as the runtime's `Request::headers` holds them. The runtime owns its request,
/// so this is where the bytes of the NOTIFY frame are copied (D7).
pub type Headers = Vec<(Vec<u8>, Vec<u8>)>;

/// Why `req.hdrs_bin` did not decode.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum BinaryError {
    /// The input ends inside a header: in a length, in the bytes it announces, or between a name and its value.
    #[error("truncated header list")]
    Truncated,
    /// The input ends after a whole header, before the two empty strings that end the list.
    #[error("header list without its terminator")]
    MissingTerminator,
    /// A length does not fit in 64 bits: the encoding has at most 10 bytes (`SPOE.txt:659-667`).
    #[error("length of more than 10 bytes")]
    OverlongVarint,
    /// Bytes follow the terminator.
    #[error("{len} bytes after the terminator")]
    TrailingBytes {
        /// How many.
        len: usize,
    },
}

/// Why `req.hdrs` did not decode.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum TextError {
    /// A line that is not blank has no `:`; coraza-spoa fails the whole request on it
    /// (`381ab07:internal/application.go:260-263`).
    #[error("line {line} is not a header: no `:`")]
    NoColon {
        /// Its number, from 1.
        line: usize,
    },
}

/// Decodes `req.hdrs_bin`: `*(<str:header-name><str:header-value>)<empty string><empty string>`, each `str` a
/// length and that many bytes (HAProxy `v3.2.0:doc/configuration.txt:25629-25640`, the emitter is
/// `src/http_fetch.c:549-613`). The length is the varint of `SPOE.txt:659-667`, decoded as HAProxy's `decode_varint`
/// does (`include/haproxy/intops.h:587-612`), except that a length over 64 bits, which `decode_varint` wraps, is an
/// error.
///
/// A header with an empty name and a value is a header, not the terminator: only both empty end the list.
///
/// # Errors
///
/// [`BinaryError`] on truncated input, a missing terminator, an overlong length or bytes after the terminator.
pub fn decode_binary(input: &[u8]) -> Result<Headers, BinaryError> {
    let mut rest = input;
    let mut headers = Headers::new();
    loop {
        if rest.is_empty() {
            return Err(BinaryError::MissingTerminator);
        }
        let name = read_str(&mut rest)?;
        let value = read_str(&mut rest)?;
        if name.is_empty() && value.is_empty() {
            return if rest.is_empty() {
                Ok(headers)
            } else {
                Err(BinaryError::TrailingBytes { len: rest.len() })
            };
        }
        headers.push((name.to_vec(), value.to_vec()));
    }
}

/// One `<str>`: a length, then that many bytes. Moves `input` past it.
fn read_str<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], BinaryError> {
    let len = usize::try_from(read_varint(input)?).map_err(|_| BinaryError::Truncated)?;
    let (bytes, rest) = input.split_at_checked(len).ok_or(BinaryError::Truncated)?;
    *input = rest;
    Ok(bytes)
}

/// One varint (`SPOE.txt:659-667`): a first byte below 240 is the value; otherwise it carries 4 bits and each
/// continuation byte 7, and a byte of 128 or more is followed by another.
fn read_varint(input: &mut &[u8]) -> Result<u64, BinaryError> {
    let mut next = || {
        let (&byte, rest) = input.split_first().ok_or(BinaryError::Truncated)?;
        *input = rest;
        Ok::<_, BinaryError>(byte)
    };
    let first = next()?;
    if first < 240 {
        return Ok(u64::from(first));
    }
    // `u128` holds the 10 bytes that fit in 64 bits; an 11th byte is refused before it is read.
    let mut value = u128::from(first);
    let mut shift = 4_u32;
    loop {
        let byte = next()?;
        // `shift` is at most 60 here, so neither the shift nor the sum overflows a `u128`.
        value = value.saturating_add(u128::from(byte).unbounded_shl(shift));
        if byte < 128 {
            break;
        }
        shift = shift.saturating_add(7);
        if shift > 60 {
            return Err(BinaryError::OverlongVarint);
        }
    }
    u64::try_from(value).map_err(|_| BinaryError::OverlongVarint)
}

/// Decodes `req.hdrs`, as coraza-spoa's `readHeaders` does (`381ab07:internal/application.go:252-275`):
/// split into lines at `\n`, trim each as Go's `bytes.TrimSpace` does, skip a blank one, split at the first `:`, trim
/// the name and the value. The empty line that ends HAProxy's block is blank, so it is skipped too.
///
/// Where it differs: coraza-spoa's `bufio.Scanner` stops without an error at a line of 64 KiB or more
/// (`bufio.MaxScanTokenSize`, `go1.26.1 src/bufio/scan.go:82`; `readHeaders` never reads `Scanner.Err`), so the headers
/// after it are never seen; every line is read here.
///
/// The final empty line of HAProxy's block is not required (`v3.2.0:doc/configuration.txt:25624-25626` offers it to
/// detect a truncated block): HAProxy 3.2 sends no sample rather than a cut block (`src/http_fetch.c:522-527`), so a
/// block without it is not a truncated one.
///
/// The name is not lowercased and `host` is not special: the integration's caller reads them (D15).
///
/// # Errors
///
/// [`TextError::NoColon`] for a line that is not blank and has no `:` (`381ab07:internal/application.go:260-263`).
pub fn decode_text(input: &[u8]) -> Result<Headers, TextError> {
    let mut headers = Headers::new();
    for (index, line) in input.split(|&byte| byte == b'\n').enumerate() {
        let line = trim_space(line);
        if line.is_empty() {
            continue;
        }
        let colon = line
            .iter()
            .position(|&byte| byte == b':')
            .ok_or(TextError::NoColon {
                line: index.saturating_add(1),
            })?;
        let (name, value) = line.split_at(colon);
        // `value` starts at the colon.
        let value = value.get(1..).unwrap_or_default();
        headers.push((trim_space(name).to_vec(), trim_space(value).to_vec()));
    }
    Ok(headers)
}

/// The lengths of a space's encodings, never zero, so that a loop that trims one always moves forward.
const ONE: NonZeroUsize = NonZeroUsize::MIN;
const TWO: NonZeroUsize = ONE.saturating_add(1);
const THREE: NonZeroUsize = ONE.saturating_add(2);

/// The length of the space at the start of `bytes`, if there is one: the white space `bytes.TrimSpace` trims
/// (`go1.26.1 src/bytes/bytes.go:1104-1133`, which calls `TrimFunc`, `:870-872`, with `unicode.IsSpace` for a non-ASCII
/// byte), Go's `unicode.IsSpace` read as UTF-8. That is ASCII's plus U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028,
/// U+2029, U+202F, U+205F and U+3000.
///
/// Copied from `crates/engine/src/state/gostr.rs`, which holds the same pair for the engine, a crate this one does not
/// depend on (D29). An invalid byte is not space.
const fn space_len(bytes: &[u8]) -> Option<NonZeroUsize> {
    match bytes {
        [b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r', ..] => Some(ONE),
        [0xc2, 0x85 | 0xa0, ..] => Some(TWO),
        [0xe1, 0x9a, 0x80, ..]
        | [0xe2, 0x80, 0x80..=0x8a | 0xa8 | 0xa9 | 0xaf, ..]
        | [0xe2, 0x81, 0x9f, ..]
        | [0xe3, 0x80, 0x80, ..] => Some(THREE),
        _ => None,
    }
}

/// The length of the space at the end of `bytes`: the encodings of [`space_len`] read from the end.
const fn space_len_end(bytes: &[u8]) -> Option<NonZeroUsize> {
    match bytes {
        [.., b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r'] => Some(ONE),
        [.., 0xc2, 0x85 | 0xa0] => Some(TWO),
        [.., 0xe1, 0x9a, 0x80]
        | [.., 0xe2, 0x80, 0x80..=0x8a | 0xa8 | 0xa9 | 0xaf]
        | [.., 0xe2, 0x81, 0x9f]
        | [.., 0xe3, 0x80, 0x80] => Some(THREE),
        _ => None,
    }
}

/// `bytes.TrimSpace`.
fn trim_space(mut bytes: &[u8]) -> &[u8] {
    while let Some(rest) = space_len(bytes).and_then(|len| bytes.get(len.get()..)) {
        bytes = rest;
    }
    while let Some(rest) = space_len_end(bytes)
        .and_then(|len| bytes.len().checked_sub(len.get()))
        .and_then(|end| bytes.get(..end))
    {
        bytes = rest;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spec;

    fn pair(name: &[u8], value: &[u8]) -> (Vec<u8>, Vec<u8>) {
        (name.to_vec(), value.to_vec())
    }

    // `req.hdrs_bin`, built by the encoder of `spec` from `configuration.txt:25637`.

    #[test]
    fn hdrs_bin_empty_list_is_the_terminator_alone() {
        let input = spec::hdrs_bin(&[]);
        assert_eq!(input, [0, 0]);
        assert_eq!(decode_binary(&input), Ok(Vec::new()));
    }

    #[test]
    fn hdrs_bin_one_pair() {
        let input = spec::hdrs_bin(&[(b"host", b"example.com")]);
        assert_eq!(
            decode_binary(&input),
            Ok(vec![pair(b"host", b"example.com")])
        );
    }

    #[test]
    fn hdrs_bin_many_pairs_keep_order_case_and_duplicates() {
        let pairs: [(&[u8], &[u8]); 4] = [
            (b"Host", b"a"),
            (b"cookie", b"x=1"),
            (b"Cookie", b"y=2"),
            (b"cookie", b"x=1"),
        ];
        let expected: Headers = pairs.iter().map(|(n, v)| pair(n, v)).collect();
        assert_eq!(decode_binary(&spec::hdrs_bin(&pairs)), Ok(expected));
    }

    #[test]
    fn hdrs_bin_empty_value() {
        let input = spec::hdrs_bin(&[(b"x-empty", b""), (b"x-next", b"1")]);
        assert_eq!(
            decode_binary(&input),
            Ok(vec![pair(b"x-empty", b""), pair(b"x-next", b"1")])
        );
    }

    #[test]
    fn hdrs_bin_empty_name_with_a_value_is_a_header() {
        let input = spec::hdrs_bin(&[(b"", b"v")]);
        assert_eq!(decode_binary(&input), Ok(vec![pair(b"", b"v")]));
    }

    #[test]
    fn hdrs_bin_non_utf8_bytes_and_separators_in_values_are_kept() {
        let input = spec::hdrs_bin(&[
            (b"x-\xff\xfe", b"\x80\x00\xc3\x28"),
            (b"x-sep", b"a: b\r\nc"),
        ]);
        assert_eq!(
            decode_binary(&input),
            Ok(vec![
                pair(b"x-\xff\xfe", b"\x80\x00\xc3\x28"),
                pair(b"x-sep", b"a: b\r\nc"),
            ])
        );
    }

    /// The length is a varint: 239 is one byte, 240 two, 2288 three (`SPOE.txt:659-667`).
    #[test]
    fn hdrs_bin_lengths_across_the_varint_boundaries() {
        for len in [0, 1, 239, 240, 241, 2287, 2288, 70_000] {
            let value = vec![b'v'; len];
            let input = spec::hdrs_bin(&[(b"n", &value)]);
            assert_eq!(decode_binary(&input), Ok(vec![pair(b"n", &value)]), "{len}");
        }
    }

    /// `decode_varint` adds `byte << shift` to the first byte (`intops.h:587-612`): `0xf0 0x00` is 240 and
    /// `0xf0 0x80 0x00` is 2288.
    #[test]
    fn hdrs_bin_a_length_is_the_first_byte_plus_the_shifted_rest() {
        for (length, len) in [(&[0xf0, 0x00][..], 240), (&[0xf0, 0x80, 0x00], 2288)] {
            let value = vec![b'v'; len];
            let mut input = [&[1, b'n'][..], length].concat();
            input.extend_from_slice(&value);
            input.extend_from_slice(&[0, 0]);
            assert_eq!(decode_binary(&input), Ok(vec![pair(b"n", &value)]));
        }
    }

    #[test]
    fn hdrs_bin_truncated_is_an_error() {
        let whole = spec::hdrs_bin(&[(b"host", b"example.com"), (b"x", b"y")]);
        // Every cut that leaves the terminator incomplete, but a cut at a pair boundary is `MissingTerminator`.
        let after_first_pair = 1 + 4 + 1 + 11;
        for cut in 0..whole.len() {
            let result = decode_binary(&whole[..cut]);
            let expected = if cut == 0 || cut == after_first_pair || cut == after_first_pair + 4 {
                BinaryError::MissingTerminator
            } else {
                BinaryError::Truncated
            };
            assert_eq!(result, Err(expected), "cut at {cut}");
        }
    }

    #[test]
    fn hdrs_bin_a_length_past_the_input_is_truncated() {
        // Name announces 5 bytes, 2 follow.
        assert_eq!(decode_binary(&[5, b'a', b'b']), Err(BinaryError::Truncated));
        // A length that does not fit the address space or the input.
        let mut input = spec::varint(u64::MAX);
        input.push(b'x');
        assert_eq!(decode_binary(&input), Err(BinaryError::Truncated));
    }

    #[test]
    fn hdrs_bin_name_without_value_is_truncated() {
        assert_eq!(decode_binary(&[1, b'n']), Err(BinaryError::Truncated));
        assert_eq!(decode_binary(&[0]), Err(BinaryError::Truncated));
    }

    #[test]
    fn hdrs_bin_missing_terminator_is_an_error() {
        assert_eq!(decode_binary(&[]), Err(BinaryError::MissingTerminator));
        let mut input = spec::hdrs_bin(&[(b"host", b"a")]);
        input.truncate(input.len() - 2);
        assert_eq!(decode_binary(&input), Err(BinaryError::MissingTerminator));
    }

    #[test]
    fn hdrs_bin_trailing_bytes_are_an_error() {
        let mut input = spec::hdrs_bin(&[(b"host", b"a")]);
        input.push(b'x');
        assert_eq!(
            decode_binary(&input),
            Err(BinaryError::TrailingBytes { len: 1 })
        );
        // A second terminator is trailing bytes too.
        let mut input = spec::hdrs_bin(&[]);
        input.extend_from_slice(&[0, 0, 0]);
        assert_eq!(
            decode_binary(&input),
            Err(BinaryError::TrailingBytes { len: 3 })
        );
    }

    #[test]
    fn hdrs_bin_overlong_varint_is_an_error() {
        // 11 bytes: the first, nine continuations with their high bit and a last one.
        let mut eleven = vec![0xf0];
        eleven.extend_from_slice(&[0x80; 9]);
        eleven.push(0x00);
        assert_eq!(decode_binary(&eleven), Err(BinaryError::OverlongVarint));
        // 10 bytes that do not fit in 64 bits.
        let mut too_big = vec![0xff];
        too_big.extend_from_slice(&[0xff; 8]);
        too_big.push(0x7f);
        assert_eq!(decode_binary(&too_big), Err(BinaryError::OverlongVarint));
        // A varint of 100 continuation bytes is refused without reading them all.
        let endless = vec![0xff; 100];
        assert_eq!(decode_binary(&endless), Err(BinaryError::OverlongVarint));
    }

    #[test]
    fn hdrs_bin_a_varint_cut_short_is_truncated() {
        assert_eq!(decode_binary(&[0xf0]), Err(BinaryError::Truncated));
        assert_eq!(decode_binary(&[0xf0, 0x80]), Err(BinaryError::Truncated));
    }

    #[test]
    fn hdrs_bin_the_largest_varint_decodes() {
        let input = spec::varint(u64::MAX);
        assert_eq!(input.len(), 10);
        assert_eq!(read_varint(&mut input.as_slice()), Ok(u64::MAX));
    }

    // `req.hdrs`, from coraza-spoa's `readHeaders` (`381ab07:internal/application.go:252-275`).

    #[test]
    fn hdrs_text_lines_end_at_the_blank_line_of_haproxy() {
        assert_eq!(
            decode_text(b"Host: example.com\r\nAccept: */*\r\n\r\n"),
            Ok(vec![pair(b"Host", b"example.com"), pair(b"Accept", b"*/*")])
        );
    }

    #[test]
    fn hdrs_text_empty_and_blank_input_is_no_header() {
        assert_eq!(decode_text(b""), Ok(Vec::new()));
        assert_eq!(decode_text(b"\r\n\r\n  \n\t\r\n"), Ok(Vec::new()));
    }

    #[test]
    fn hdrs_text_trims_name_and_value_and_splits_at_the_first_colon() {
        assert_eq!(
            decode_text(b"  Referer \t:  http://a/b:80 \r\n"),
            Ok(vec![pair(b"Referer", b"http://a/b:80")])
        );
    }

    #[test]
    fn hdrs_text_keeps_the_case_of_the_name() {
        assert_eq!(
            decode_text(b"HOST: a\nhost: b\n"),
            Ok(vec![pair(b"HOST", b"a"), pair(b"host", b"b")])
        );
    }

    #[test]
    fn hdrs_text_empty_value_and_empty_name_are_headers() {
        assert_eq!(
            decode_text(b"X-Empty:\r\n: v\r\n:\r\n"),
            Ok(vec![pair(b"X-Empty", b""), pair(b"", b"v"), pair(b"", b"")])
        );
    }

    #[test]
    fn hdrs_text_last_line_needs_no_newline() {
        assert_eq!(decode_text(b"A: 1"), Ok(vec![pair(b"A", b"1")]));
    }

    /// `bytes.SplitN(line, ":", 2)` has one part for a line without a colon
    /// (`381ab07:internal/application.go:260-263`): an error for the whole request, not a skipped line.
    #[test]
    fn hdrs_text_a_line_without_a_colon_is_an_error() {
        assert_eq!(
            decode_text(b"A: 1\r\nnot a header\r\nB: 2\r\n"),
            Err(TextError::NoColon { line: 2 })
        );
        // Blank lines count in the number.
        assert_eq!(decode_text(b"\n\nfoo"), Err(TextError::NoColon { line: 3 }));
    }

    #[test]
    fn hdrs_text_non_utf8_bytes_are_kept() {
        assert_eq!(
            decode_text(b"x-\xff: \x80\xfe\r\n"),
            Ok(vec![pair(b"x-\xff", b"\x80\xfe")])
        );
    }

    /// Go's `TrimSpace` trims Unicode white space, not only ASCII's: a header whose value is bracketed by U+00A0 has
    /// the same value as without.
    #[test]
    fn hdrs_text_trims_unicode_space_as_go_does() {
        assert_eq!(
            decode_text("a:\u{a0}\u{3000}v\u{2028}\n".as_bytes()),
            Ok(vec![pair(b"a", b"v")])
        );
    }

    /// `space_len` and `space_len_end` match `char::is_whitespace`, whose set is Go's `unicode.IsSpace` (the Unicode
    /// `White_Space` property): every code point, alone and between two letters.
    #[test]
    fn hdrs_text_trim_space_agrees_with_unicode_white_space_for_every_char() {
        for c in char::MIN..=char::MAX {
            let alone = c.to_string();
            assert_eq!(
                trim_space(alone.as_bytes()).is_empty(),
                c.is_whitespace(),
                "U+{:04X}",
                u32::from(c)
            );
            let between = format!("a{c}b");
            assert_eq!(trim_space(between.as_bytes()), between.as_bytes());
        }
    }

    /// An invalid byte is not space, and a cut multi-byte space is not either.
    #[test]
    fn hdrs_text_trim_space_leaves_invalid_utf8_alone() {
        assert_eq!(trim_space(b"\xc2 a \xc2"), b"\xc2 a \xc2");
        assert_eq!(trim_space(b"\xe2\x80"), b"\xe2\x80");
    }

    /// Lines of 64 KiB and more are read, where coraza-spoa's `bufio.Scanner` stops at them without an error and the
    /// headers after are never evaluated.
    #[test]
    fn hdrs_text_a_line_of_64_kib_does_not_hide_the_next_one() {
        let mut input = b"X-Long: ".to_vec();
        input.extend(std::iter::repeat_n(b'a', 70_000));
        input.extend_from_slice(b"\r\nX-After: 1\r\n\r\n");
        let headers = decode_text(&input).expect("decodes");
        assert_eq!(headers.len(), 2);
        assert_eq!(headers[1], pair(b"X-After", b"1"));
    }
}
