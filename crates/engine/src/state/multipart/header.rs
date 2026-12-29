// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The header of a part: `readMIMEHeader` of Go's `net/textproto`, as `mime/multipart` calls it.
//!
//! Ported from `go1.26.1 src/net/textproto/reader.go` (`readLineSlice` `:60-81`, `readContinuedLineSlice`
//! `:136-188`, `skipSpace` `:191-206`, `readMIMEHeader` `:516-603`, `canonicalMIMEHeaderKey` `:748-795`) and
//! `src/mime/multipart/multipart.go:169-180` (`populateHeaders`), with the limits `multipart` sets: 10 MiB of
//! memory (`maxMIMEHeaderSize`, `:348`) and 10000 header lines. Copyright 2009 The Go Authors, BSD-3-Clause (D24).

use std::borrow::Cow;
use std::collections::BTreeMap;

use super::window::Window;
use crate::state::gostr::quote;

/// `maxMIMEHeaderSize` (`multipart.go:291`).
const MAX_MEMORY: i64 = 10 << 20;
/// `maxMIMEHeaders()` (`multipart.go:301-309`) without `GODEBUG`.
const MAX_HEADERS: i64 = 10_000;
/// What `readMIMEHeader` counts for the map itself, and for each key.
const MAP_OVERHEAD: i64 = 400;
const ENTRY_OVERHEAD: i64 = 200;
/// How much of a first line that starts with white space the error quotes.
const INITIAL_LINE_LIMIT: i64 = 80;

/// Why a header could not be read.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HeaderFault {
    /// `io.EOF`: the body ended before the blank line.
    Eof,
    /// `ErrMessageTooLarge`.
    TooLarge,
    /// `textproto.ProtocolError`, with the text Go gives it.
    Protocol(Vec<u8>),
}

impl HeaderFault {
    /// The text of Go's error.
    pub(super) fn message(&self) -> Vec<u8> {
        match self {
            Self::Eof => b"EOF".to_vec(),
            Self::TooLarge => b"multipart: message too large".to_vec(),
            Self::Protocol(text) => text.clone(),
        }
    }
}

/// A header: the keys in the order they first came, each with its values in order (a Go `MIMEHeader`; its random map
/// order is the one thing not kept).
#[derive(Debug, Default)]
pub(super) struct Header {
    keys: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
    /// The place of each key in `keys`: a part may hold 10000 keys, and a scan per line is quadratic (D143). A
    /// `BTreeMap`, as a `HashMap` needs random state.
    index: BTreeMap<Vec<u8>, usize>,
}

impl Header {
    /// `Header.Get(key)` for a canonical `key`: the first value.
    pub(super) fn get(&self, key: &[u8]) -> Option<&[u8]> {
        let (_, values) = self.keys.get(*self.index.get(key)?)?;
        values.first().map(Vec::as_slice)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&[u8], &[Vec<u8>])> {
        self.keys
            .iter()
            .map(|(name, values)| (name.as_slice(), values.as_slice()))
    }

    /// The lines of the header: its values, over all its keys.
    pub(super) fn lines(&self) -> usize {
        self.keys.iter().map(|(_, values)| values.len()).sum()
    }

    fn push(&mut self, key: Vec<u8>, value: Vec<u8>) -> bool {
        if let Some((_, values)) = self.index.get(&key).and_then(|&at| self.keys.get_mut(at)) {
            values.push(value);
            false
        } else {
            self.index.insert(key.clone(), self.keys.len());
            self.keys.push((key, vec![value]));
            true
        }
    }
}

/// `textproto.Reader.readLineSlice(lim)`: one line of any length, without its end; `lim < 0` is no limit.
fn read_line_slice<'body>(
    window: &mut Window<'body>,
    lim: i64,
) -> Result<Cow<'body, [u8]>, HeaderFault> {
    let mut joined: Option<Vec<u8>> = None;
    loop {
        let (piece, more) = window.read_line().map_err(|_| HeaderFault::Eof)?;
        let held = joined.as_ref().map_or(0, Vec::len);
        if lim >= 0 && to_i64(held).saturating_add(to_i64(piece.len())) > lim {
            return Err(HeaderFault::TooLarge);
        }
        // "Avoid the copy if the first call produced a full line."
        if joined.is_none() && !more {
            return Ok(Cow::Borrowed(piece));
        }
        joined.get_or_insert_with(Vec::new).extend_from_slice(piece);
        if !more {
            return Ok(Cow::Owned(joined.unwrap_or_default()));
        }
    }
}

fn to_i64(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// `trim`: leading and trailing spaces and tabs.
fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&byte| byte != b' ' && byte != b'\t')
        .unwrap_or(bytes.len());
    let rest = bytes.get(start..).unwrap_or_default();
    let end = rest
        .iter()
        .rposition(|&byte| byte != b' ' && byte != b'\t')
        .map_or(0, |index| index.saturating_add(1));
    rest.get(..end).unwrap_or_default()
}

/// `skipSpace`: skips spaces and tabs, and counts them.
fn skip_space(window: &mut Window<'_>) -> usize {
    let mut skipped = 0_usize;
    while let Some(byte) = window.read_byte() {
        if byte != b' ' && byte != b'\t' {
            window.unread_byte();
            break;
        }
        skipped = skipped.saturating_add(1);
    }
    skipped
}

/// `readContinuedLineSlice(lim, mustHaveFieldNameColon)`: a line and the lines folded into it.
fn read_continued_line<'body>(
    window: &mut Window<'body>,
    lim: i64,
) -> Result<Cow<'body, [u8]>, HeaderFault> {
    let line = read_line_slice(window, lim)?;
    if line.is_empty() {
        return Ok(line);
    }
    // `mustHaveFieldNameColon`.
    if !line.contains(&b':') {
        let mut text = b"malformed MIME header: missing colon: ".to_vec();
        text.extend_from_slice(&quote(&line));
        return Err(HeaderFault::Protocol(text));
    }
    // "Optimistically assume that we have started to buffer the next line and it starts with an ASCII letter (the
    // next header key), or a blank line": nothing to unfold, and no byte read.
    if window.buffered() > 1 {
        let (peeked, _) = window.peek(2);
        let plain = match peeked {
            [first, ..] if first.is_ascii_alphabetic() || *first == b'\n' => true,
            [b'\r', b'\n'] => true,
            _ => false,
        };
        if plain {
            return Ok(match line {
                Cow::Borrowed(bytes) => Cow::Borrowed(trim(bytes)),
                Cow::Owned(bytes) => Cow::Owned(trim(&bytes).to_vec()),
            });
        }
    }
    let mut joined = trim(&line).to_vec();
    let mut lim = if lim < 0 { i64::MAX } else { lim };
    lim = lim.saturating_sub(to_i64(joined.len()));
    while skip_space(window) > 0 {
        joined.push(b' ');
        if to_i64(joined.len()) >= lim {
            return Err(HeaderFault::TooLarge);
        }
        let Ok(next) = read_line_slice(window, lim.saturating_sub(to_i64(joined.len()))) else {
            break;
        };
        joined.extend_from_slice(trim(&next));
    }
    Ok(Cow::Owned(joined))
}

/// `validHeaderFieldByte`: a token byte.
const fn is_field_byte(byte: u8) -> bool {
    matches!(byte, b'0'..=b'9' | b'a'..=b'z' | b'A'..=b'Z'
        | b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
}

/// `validHeaderValueByte`: visible ASCII, space, tab and everything from 0x80.
const fn is_value_byte(byte: u8) -> bool {
    matches!(byte, 0x21..=0x7e | b' ' | b'\t' | 0x80..)
}

/// `canonicalMIMEHeaderKey`: the key with the first letter and each one after a hyphen in upper case and the rest in
/// lower case; a key with a space is kept as it is. `None` for an empty key or one with an invalid byte.
fn canonical_key(key: &[u8]) -> Option<Vec<u8>> {
    if key.is_empty() {
        return None;
    }
    let mut spaced = false;
    for &byte in key {
        if is_field_byte(byte) {
            continue;
        }
        if byte == b' ' {
            spaced = true;
            continue;
        }
        return None;
    }
    if spaced {
        return Some(key.to_vec());
    }
    let mut upper = true;
    let mut out = Vec::with_capacity(key.len());
    for &byte in key {
        let byte = if upper {
            byte.to_ascii_uppercase()
        } else {
            byte.to_ascii_lowercase()
        };
        out.push(byte);
        upper = byte == b'-';
    }
    Some(out)
}

fn protocol(prefix: &[u8], line: &[u8]) -> HeaderFault {
    let mut text = prefix.to_vec();
    text.extend_from_slice(line);
    HeaderFault::Protocol(text)
}

/// `readMIMEHeader(r, maxMemory, maxHeaders)` as `populateHeaders` calls it.
///
/// # Errors
///
/// [`HeaderFault`] when Go's reader gives an error. Nothing is kept of a header that fails.
pub(super) fn read_header(window: &mut Window<'_>) -> Result<Header, HeaderFault> {
    let mut max_memory = MAX_MEMORY.saturating_sub(MAP_OVERHEAD);
    let mut max_headers = MAX_HEADERS;
    // `upcomingHeaderKeys` loads the window with `Peek(1)` first, which also reports (and so forgets) the end.
    let _ = window.peek(1);
    // "The first line cannot start with a leading space."
    if let (&[b' ' | b'\t', ..], None) = window.peek(1) {
        let line = read_line_slice(window, INITIAL_LINE_LIMIT)?;
        return Err(protocol(b"malformed MIME header initial line: ", &line));
    }
    let mut header = Header::default();
    loop {
        let line = read_continued_line(window, max_memory)?;
        if line.is_empty() {
            return Ok(header);
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            return Err(protocol(b"malformed MIME header line: ", &line));
        };
        let (key, value) = line.split_at(colon);
        // The colon is the first byte of `value`.
        let value = value.get(1..).unwrap_or_default();
        let Some(key) = canonical_key(key) else {
            return Err(protocol(b"malformed MIME header line: ", &line));
        };
        if !value.iter().all(|&byte| is_value_byte(byte)) {
            // `canonicalMIMEHeaderKey` rewrites the key inside `kv`, which the message quotes.
            let mut shown = key;
            shown.extend_from_slice(line.get(colon..).unwrap_or_default());
            return Err(protocol(b"malformed MIME header line: ", &shown));
        }
        max_headers = max_headers.saturating_sub(1);
        if max_headers < 0 {
            return Err(HeaderFault::TooLarge);
        }
        let start = value
            .iter()
            .position(|&byte| byte != b' ' && byte != b'\t')
            .unwrap_or(value.len());
        let value = value.get(start..).unwrap_or_default();
        let key_len = to_i64(key.len());
        if header.push(key, value.to_vec()) {
            max_memory = max_memory
                .saturating_sub(key_len)
                .saturating_sub(ENTRY_OVERHEAD);
        }
        max_memory = max_memory.saturating_sub(to_i64(value.len()));
        if max_memory < 0 {
            return Err(HeaderFault::TooLarge);
        }
    }
}
