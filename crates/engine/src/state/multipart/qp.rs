//! `quotedprintable.Reader` over a part that Go's `bufio.Reader` of 4096 bytes feeds from the part's raw reader.
//!
//! Ported from `go1.26.1 src/mime/quotedprintable/reader.go:20-200`. Copyright 2009 The Go Authors,
//! BSD-3-Clause (D24). The part is whole in memory, so the decoder reads it by lines the way `ReadSlice('\n')` cuts
//! them, and keeps Go's `rerr`: the error that comes with a line is told after the line is decoded.

use super::reader::{Ending, RawEnd};
use crate::state::gostr::quote;

/// The size of `bufio.NewReader`'s buffer, the longest line `ReadSlice` gives.
const LINE_LIMIT: usize = 4096;

/// What a part reads as, once decoded: the bytes and how the read ended.
#[derive(Debug)]
pub(super) struct Decoded {
    pub(super) bytes: Vec<u8>,
    pub(super) ending: Ending,
}

const fn is_discarded_space(byte: u8) -> bool {
    matches!(byte, b'\n' | b'\r' | b' ' | b'\t')
}

fn from_hex(byte: u8) -> Result<u8, Ending> {
    match byte {
        b'0'..=b'9' => Ok(byte.wrapping_sub(b'0')),
        b'A'..=b'F' => Ok(byte.wrapping_sub(b'A').wrapping_add(10)),
        b'a'..=b'f' => Ok(byte.wrapping_sub(b'a').wrapping_add(10)),
        _ => Err(Ending::Failed(
            format!("quotedprintable: invalid hex byte 0x{byte:02x}").into_bytes(),
        )),
    }
}

/// `readHexByte`.
fn read_hex_byte(text: &[u8]) -> Result<u8, Ending> {
    let (Some(&high), Some(&low)) = (text.first(), text.get(1)) else {
        return Err(Ending::UnexpectedEof);
    };
    Ok(from_hex(high)?.wrapping_shl(4) | from_hex(low)?)
}

/// The next line of `rest` and the error that comes with it, as `ReadSlice('\n')` gives them over a raw reader
/// that ends with `end`. `with_data` is whether the last read of the raw reader carried data and the error
/// together: it decides the line that fills the buffer to the byte.
fn read_slice(rest: &[u8], end: RawEnd, with_data: bool) -> (&[u8], Option<Ending>) {
    let window = rest.get(..LINE_LIMIT.min(rest.len())).unwrap_or_default();
    if let Some(index) = window.iter().position(|&byte| byte == b'\n') {
        return (
            rest.get(..index.saturating_add(1)).unwrap_or_default(),
            None,
        );
    }
    if rest.len() < LINE_LIMIT || (rest.len() == LINE_LIMIT && with_data) {
        return (rest, Some(end.into()));
    }
    (window, Some(Ending::Failed(b"bufio: buffer full".to_vec())))
}

/// Decodes `raw`, the bytes of a part that ended with `end`.
pub(super) fn decode(raw: &[u8], end: RawEnd, with_data: bool) -> Decoded {
    let mut bytes = Vec::with_capacity(raw.len());
    let mut position = 0_usize;
    let mut work: Vec<u8> = Vec::new();
    loop {
        let (line, mut rerr) = read_slice(raw.get(position..).unwrap_or_default(), end, with_data);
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
            // A soft line break: only space and tab may follow before the end of the line.
            let after = line.get(kept..).unwrap_or_default();
            let stripped = after
                .iter()
                .position(|&byte| byte != b' ' && byte != b'\t')
                .map_or(&[][..], |at| after.get(at..).unwrap_or_default());
            let line_end = stripped.starts_with(b"\n") || stripped.starts_with(b"\r\n");
            let end_of_body =
                stripped.is_empty() && !without.is_empty() && matches!(rerr, Some(Ending::Done));
            if !line_end && !end_of_body {
                let mut message = b"quotedprintable: invalid bytes after =: ".to_vec();
                message.extend_from_slice(&quote(stripped));
                rerr = Some(Ending::Failed(message));
            }
            work.extend_from_slice(without);
        } else {
            work.extend_from_slice(trimmed);
            if has_lf {
                work.extend_from_slice(if has_cr { b"\r\n" } else { b"\n" });
            }
        }

        if let Err(ending) = decode_line(&work, &mut bytes) {
            return Decoded { bytes, ending };
        }
        if let Some(ending) = rerr {
            return Decoded { bytes, ending };
        }
    }
}

/// Decodes one line into `out`; the error is what `Read` returns in the middle of it.
fn decode_line(line: &[u8], out: &mut Vec<u8>) -> Result<(), Ending> {
    let mut index = 0_usize;
    while let Some(&byte) = line.get(index) {
        let decoded = match byte {
            b'=' => match read_hex_byte(line.get(index.saturating_add(1)..).unwrap_or_default()) {
                Ok(value) => {
                    index = index.saturating_add(2);
                    value
                }
                Err(error) => {
                    // An `=` that is no escape is itself, unless it ends the line.
                    let next = line.get(index.saturating_add(1)).copied();
                    if matches!(next, Some(next) if next != b'\r' && next != b'\n') {
                        b'='
                    } else {
                        return Err(error);
                    }
                }
            },
            b'\t' | b'\r' | b'\n' | 0x80.. => byte,
            ..b' ' | b'\x7f' => {
                return Err(Ending::Failed(
                    format!("quotedprintable: invalid unescaped byte 0x{byte:02x} in body")
                        .into_bytes(),
                ));
            }
            _ => byte,
        };
        out.push(decoded);
        index = index.saturating_add(1);
    }
    Ok(())
}
