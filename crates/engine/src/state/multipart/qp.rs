// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `quotedprintable.Reader` over a `strings.Reader`, read with `io.ReadAll`: what Coraza's `addField` adds beside a
//! quoted-printable field (`coraza v3.9.0:internal/bodyprocessors/multipart.go:376-381`).
//!
//! Ported from `go1.26.1 src/mime/quotedprintable/reader.go:20-200`. Copyright 2009 The Go Authors,
//! BSD-3-Clause (D24). The value is whole in memory, so the decoder reads it by lines the way `bufio.Reader`'s
//! `ReadSlice('\n')` cuts them. Go's `rerr`, the error that comes with a line, is told after the line is decoded.
//! Coraza keeps what was decoded up to an error and drops the error, so which error it is (`io.EOF`,
//! `bufio.ErrBufferFull`, or bytes after a soft line break) makes no difference: the decoding ends after that line.

/// The size of `bufio.NewReader`'s buffer, the longest line `ReadSlice` gives.
const LINE_LIMIT: usize = 4096;

/// The decoding stopped on an error.
struct Stop;

const fn is_discarded_space(byte: u8) -> bool {
    matches!(byte, b'\n' | b'\r' | b' ' | b'\t')
}

const fn from_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'A'..=b'F' => Some(byte.wrapping_sub(b'A').wrapping_add(10)),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}

/// `readHexByte`.
fn read_hex_byte(text: &[u8]) -> Option<u8> {
    let (Some(&high), Some(&low)) = (text.first(), text.get(1)) else {
        return None;
    };
    // `hb<<4 | lb` (`reader.go:54`): the two digits share no bit, so the sum is the same.
    Some(
        from_hex(high)?
            .wrapping_mul(16)
            .wrapping_add(from_hex(low)?),
    )
}

/// The next line of `rest` as `ReadSlice('\n')` gives it over a `strings.Reader`, and whether an error comes with it:
/// `io.EOF` with the last bytes, `bufio.ErrBufferFull` with a full buffer and no `\n`.
fn read_slice(rest: &[u8]) -> (&[u8], bool) {
    let window = rest.get(..LINE_LIMIT.min(rest.len())).unwrap_or_default();
    match window.iter().position(|&byte| byte == b'\n') {
        Some(index) => (
            window.get(..index.saturating_add(1)).unwrap_or_default(),
            false,
        ),
        None => (window, true),
    }
}

/// Decodes `raw` up to its end or its first error.
pub(super) fn decode(raw: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut position = 0_usize;
    let mut work: Vec<u8> = Vec::new();
    // Each line but the last takes at least one byte.
    for _ in 0..=raw.len() {
        let (line, mut ends) = read_slice(raw.get(position..).unwrap_or_default());
        position = position.saturating_add(line.len());

        let has_lf = line.ends_with(b"\n");
        let has_cr = line.ends_with(b"\r\n");
        let kept = line
            .iter()
            .rposition(|&byte| !is_discarded_space(byte))
            .map_or(0, |index| index.saturating_add(1));
        let trimmed = line.get(..kept).unwrap_or_default();
        work.clear();
        if let Some(without) = trimmed.strip_suffix(b"=") {
            // A soft line break: only space and tab may follow before the end of the line. A line without `\n`
            // ends the decoding anyway, so the leave Go gives a soft line break at the end of the body is moot.
            let after = line.get(kept..).unwrap_or_default();
            let stripped = after
                .iter()
                .position(|&byte| byte != b' ' && byte != b'\t')
                .map_or(&[][..], |at| after.get(at..).unwrap_or_default());
            if !stripped.starts_with(b"\n") && !stripped.starts_with(b"\r\n") {
                ends = true;
            }
            work.extend_from_slice(without);
        } else {
            work.extend_from_slice(trimmed);
            if has_lf {
                work.extend_from_slice(if has_cr { b"\r\n" } else { b"\n" });
            }
        }

        if decode_line(&work, &mut bytes).is_err() || ends {
            break;
        }
    }
    bytes
}

/// Decodes one line into `out`, up to the byte `Read` fails on.
fn decode_line(line: &[u8], out: &mut Vec<u8>) -> Result<(), Stop> {
    let mut index = 0_usize;
    while let Some(&byte) = line.get(index) {
        let decoded = match byte {
            b'=' => {
                if let Some(value) =
                    read_hex_byte(line.get(index.saturating_add(1)..).unwrap_or_default())
                {
                    index = index.saturating_add(2);
                    value
                } else {
                    // An `=` that is no escape is itself, unless it ends the line.
                    let next = line.get(index.saturating_add(1)).copied();
                    if matches!(next, Some(next) if next != b'\r' && next != b'\n') {
                        b'='
                    } else {
                        return Err(Stop);
                    }
                }
            }
            b'\t' | b'\r' | b'\n' | 0x80.. => byte,
            ..b' ' | b'\x7f' => return Err(Stop),
            _ => byte,
        };
        out.push(decoded);
        index = index.saturating_add(1);
    }
    Ok(())
}
