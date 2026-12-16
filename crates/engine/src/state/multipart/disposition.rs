//! The name and the file name of a part, from its `Content-Disposition`.
//!
//! `FormName` is Go's `Part.FormName` (`go1.26.1 src/mime/multipart/multipart.go:74-86`); [`origin`] is Coraza's
//! `originFileName` and the helpers it calls (`coraza 4e7f9751:internal/bodyprocessors/multipart.go:285-554`).
//! `FormName` is Copyright 2009 The Go Authors, BSD-3-Clause (D24).

use std::borrow::Cow;

use super::media;
use crate::state::gostr::trim_unicode;
use crate::transform::Transformation;

/// `Part.FormName()`: the `name` of a `form-data` disposition, and empty for any other, or for one that does not
/// parse.
pub(super) fn form_name(content_disposition: &[u8]) -> Vec<u8> {
    match media::parse(content_disposition) {
        Ok(parsed) if parsed.kind == b"form-data" => parsed.param(b"name").to_vec(),
        _ => Vec::new(),
    }
}

/// What `originFileName` finds. `charset`, `language` and `hasExtended` are no variable of the profile (D2) and are
/// not kept.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Origin {
    pub(super) filename: Vec<u8>,
    /// The plain `filename` when a `filename*` picked another value.
    pub(super) alt_filename: Vec<u8>,
    /// A disposition that does not parse, or a `filename*` of no `charset'language'value` shape, or a continuation, or
    /// an escape that does not resolve.
    pub(super) malformed: bool,
    pub(super) duplicate_param: bool,
    pub(super) invalid_quoting: bool,
}

/// The segments of a parameter list: split at each `;` outside quotes (`forEachParam`, `multipart.go:493-512`).
/// The last segment comes even when it is empty.
struct Segments<'a> {
    text: &'a [u8],
    start: usize,
    index: usize,
    in_quotes: bool,
    done: bool,
}

impl<'a> Segments<'a> {
    const fn new(text: &'a [u8]) -> Self {
        Self {
            text,
            start: 0,
            index: 0,
            in_quotes: false,
            done: false,
        }
    }
}

impl<'a> Iterator for Segments<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            match self.text.get(self.index) {
                None => {
                    if self.done {
                        return None;
                    }
                    self.done = true;
                    return Some(self.text.get(self.start..).unwrap_or_default());
                }
                // An escaped character in a quoted string is never a boundary.
                Some(b'\\') if self.in_quotes => self.index = self.index.saturating_add(2),
                Some(b'"') => {
                    self.in_quotes = !self.in_quotes;
                    self.index = self.index.saturating_add(1);
                }
                Some(b';') if !self.in_quotes => {
                    let segment = self.text.get(self.start..self.index);
                    self.index = self.index.saturating_add(1);
                    self.start = self.index;
                    return Some(segment.unwrap_or_default());
                }
                Some(_) => self.index = self.index.saturating_add(1),
            }
        }
    }
}

/// `strings.Cut(segment, "=")`.
fn cut_equals(segment: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = segment.iter().position(|&byte| byte == b'=')?;
    Some((
        segment.get(..at).unwrap_or_default(),
        segment.get(at.saturating_add(1)..).unwrap_or_default(),
    ))
}

/// `findParam`: the first parameter named `key` (ASCII case aside, which is all `EqualFold` can tell for the keys it
/// is given: no letter of them has a non-ASCII fold), trimmed.
fn find_param<'a>(text: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    Segments::new(text).find_map(|segment| {
        let (name, value) = cut_equals(segment)?;
        trim_unicode(name)
            .eq_ignore_ascii_case(key)
            .then(|| trim_unicode(value))
    })
}

/// `hasFilenameContinuation`: a parameter named `filename*N` or `filename*N*`.
fn has_filename_continuation(text: &[u8]) -> bool {
    Segments::new(text).any(|segment| {
        let Some((name, _)) = cut_equals(segment) else {
            return false;
        };
        let name = trim_unicode(name);
        let name = name.strip_suffix(b"*").unwrap_or(name);
        let lowered = Transformation::Lowercase.apply(name).value;
        lowered
            .strip_prefix(b"filename*")
            .is_some_and(|digits| !digits.is_empty() && digits.iter().all(u8::is_ascii_digit))
    })
}

/// `hasDuplicateParam`.
fn has_duplicate_param(text: &[u8]) -> bool {
    let mut seen: std::collections::BTreeSet<Vec<u8>> = std::collections::BTreeSet::new();
    Segments::new(text).any(|segment| {
        let Some((name, _)) = cut_equals(segment) else {
            return false;
        };
        let lowered = Transformation::Lowercase.apply(trim_unicode(name)).value;
        !seen.insert(lowered.into_owned())
    })
}

/// `unquoteIfQuoted`: the inside of a value in double quotes, with each backslash escape resolved.
fn unquote_if_quoted(value: &[u8]) -> (Cow<'_, [u8]>, bool) {
    let [b'"', inner @ .., b'"'] = value else {
        return (Cow::Borrowed(value), false);
    };
    let mut out = Vec::with_capacity(inner.len());
    let mut index = 0_usize;
    while let Some(&byte) = inner.get(index) {
        if byte == b'\\' && index.saturating_add(1) < inner.len() {
            index = index.saturating_add(1);
        }
        out.push(inner.get(index).copied().unwrap_or(byte));
        index = index.saturating_add(1);
    }
    (Cow::Owned(out), true)
}

fn from_hex(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

/// `percentDecodeLenient`: `%XX` is decoded, a `%` that is no escape stays, and is told.
fn percent_decode_lenient(text: &[u8]) -> (Vec<u8>, bool) {
    let mut out = Vec::with_capacity(text.len());
    let mut invalid = false;
    let mut index = 0_usize;
    while let Some(&byte) = text.get(index) {
        if byte == b'%'
            && index.saturating_add(2) < text.len()
            && let Some(high) = text
                .get(index.saturating_add(1))
                .copied()
                .and_then(from_hex)
            && let Some(low) = text
                .get(index.saturating_add(2))
                .copied()
                .and_then(from_hex)
        {
            out.push(high.wrapping_shl(4) | low);
            index = index.saturating_add(3);
            continue;
        }
        out.push(byte);
        invalid |= byte == b'%';
        index = index.saturating_add(1);
    }
    (out, invalid)
}

/// The plain `filename` as `originFileName` re-reads it from the raw text, unquoted.
fn raw_plain(text: &[u8]) -> Option<Vec<u8>> {
    find_param(text, b"filename").map(|raw| unquote_if_quoted(raw).0.into_owned())
}

/// `originFileName`: the effective file name of a part, with what is wrong with its disposition.
pub(super) fn origin(content_disposition: &[u8]) -> Origin {
    let mut found = Origin::default();
    let Ok(parsed) = media::parse(content_disposition) else {
        // No disposition at all is no file name; one that is there and does not parse is worth a flag.
        if !content_disposition.is_empty() {
            found.malformed = true;
            found.duplicate_param = has_duplicate_param(content_disposition);
        }
        return found;
    };
    let plain = parsed.param(b"filename");
    found.filename = plain.to_vec();

    let Some(raw) = find_param(content_disposition, b"filename*") else {
        if has_filename_continuation(content_disposition) {
            // A continuation is not reassembled: the raw `filename` is the value, and the stdlib's reading of the
            // continuation is the other one.
            found.malformed = true;
            if let Some(raw_plain) = raw_plain(content_disposition) {
                if !plain.is_empty() && plain != raw_plain {
                    found.alt_filename = plain.to_vec();
                }
                found.filename = raw_plain;
            }
        }
        return found;
    };
    if has_filename_continuation(content_disposition) {
        found.malformed = true;
    }
    let (raw, quoted) = unquote_if_quoted(raw);
    found.invalid_quoting = quoted;
    // `strings.SplitN(raw, "'", 3)`: the value is what follows the second quote.
    let mut pieces = raw.splitn(3, |&byte| byte == b'\'');
    let (Some(_charset), Some(_language), Some(encoded)) =
        (pieces.next(), pieces.next(), pieces.next())
    else {
        found.malformed = true;
        return found;
    };
    let (filename, invalid_escape) = percent_decode_lenient(encoded);
    if let Some(raw_plain) = raw_plain(content_disposition)
        && !raw_plain.is_empty()
        && raw_plain != filename
    {
        found.alt_filename = raw_plain;
    }
    found.filename = filename;
    found.malformed |= invalid_escape;
    found
}
