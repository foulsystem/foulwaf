// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The name and the file name of a part, from its `Content-Disposition`.
//!
//! `FormName` is Go's `Part.FormName` (`go1.26.1 src/mime/multipart/multipart.go:74-86`); [`origin`] is Coraza's
//! `originFileName` and the helpers it calls (`coraza v3.9.0:internal/bodyprocessors/multipart.go:577-1160`).
//! `FormName` is Copyright 2009 The Go Authors, BSD-3-Clause (D24).

use super::media;
use super::params::{
    Segments, cut_equals, find_param, has_backslash_before_closing_quote, unquote_if_quoted,
};
use crate::state::gostr::{trim_unicode, trim_unicode_start};
use crate::transform::to_lower_bytes;

/// `Part.FormName()` and [`origin`], from one parse of the disposition (D143).
///
/// The form name is the `name` of a `form-data` disposition, and empty for any other, or for one that does not
/// parse.
pub(super) fn read(content_disposition: &[u8]) -> (Vec<u8>, Origin) {
    let parsed = media::parse(content_disposition);
    let name = match &parsed {
        Ok(media) if media.kind == b"form-data" => media.param(b"name").to_vec(),
        _ => Vec::new(),
    };
    (name, origin(content_disposition, parsed))
}

/// What `originFileName` finds (`filenameFields`, `multipart.go:577-631`). `language` is no variable of the profile
/// (D2) and is not kept.
#[derive(Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one of `filenameFields`, set apart from the others"
)]
pub(super) struct Origin {
    pub(super) filename: Vec<u8>,
    /// The other reading of the file name, when a `filename*` or a continuation picked another value.
    pub(super) alt_filename: Vec<u8>,
    /// The quoted plain `filename` read with every backslash an escape, as RFC 9110 reads it; empty when it has no
    /// backslash.
    pub(super) unescaped_filename: Vec<u8>,
    /// The charset of a `filename*` in `charset'lang'value` form (`hasExtended`), as written: for
    /// `MULTIPART_FILENAME_CHARSET`, which rule 200007 reads (D128).
    pub(super) charset: Option<Vec<u8>>,
    /// A disposition that does not parse, or that other parsers read differently: see [`origin`].
    pub(super) malformed: bool,
    pub(super) duplicate_param: bool,
    pub(super) invalid_quoting: bool,
    /// The part names a file only through `filename*` or a continuation: it is a field.
    pub(super) not_file: bool,
    /// The part is a file, and Go reads it as a field: its content is a field too.
    pub(super) also_field: bool,
}

/// `hasFilenameContinuation`: a parameter named `filename*N` or `filename*N*`.
fn has_filename_continuation(text: &[u8]) -> bool {
    Segments::new(text).any(|segment| {
        let Some((name, _)) = cut_equals(segment) else {
            return false;
        };
        let name = trim_unicode(name);
        let name = name.strip_suffix(b"*").unwrap_or(name);
        let lowered = to_lower_bytes(name);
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
        let lowered = to_lower_bytes(trim_unicode(name));
        !seen.insert(lowered.into_owned())
    })
}

/// `hasBackslashInQuotedName`: Go keeps a backslash before an ordinary character of a quoted `name`, RFC 9110 drops
/// it.
fn has_backslash_in_quoted_name(text: &[u8]) -> bool {
    find_param(text, b"name").is_some_and(|raw| raw.starts_with(b"\"") && raw.contains(&b'\\'))
}

/// `hasUnexpectedParamName`: a parameter name written other than exactly `name`, `filename` or `filename*`.
fn has_unexpected_param_name(text: &[u8]) -> bool {
    Segments::new(text).any(|segment| {
        cut_equals(segment).is_some_and(|(name, _)| {
            let start = name
                .iter()
                .position(|byte| !matches!(byte, b' ' | b'\t'))
                .unwrap_or(name.len());
            let name = name.get(start..).unwrap_or_default();
            !matches!(name, b"name" | b"filename" | b"filename*")
        })
    })
}

/// `hasSingleQuote`: a single quote outside a double-quoted value, past the two of a `filename*`'s charset and
/// language.
fn has_single_quote(text: &[u8]) -> bool {
    if !text.contains(&b'\'') {
        return false;
    }
    Segments::new(text).any(|segment| {
        let (name, value) = cut_equals(segment).unwrap_or((segment, b""));
        let value = if trim_unicode(value).starts_with(b"\"") {
            b""
        } else {
            value
        };
        // Three quotes are as many as the test tells apart.
        let quotes = value.iter().filter(|&&byte| byte == b'\'').take(3).count();
        let lowered = to_lower_bytes(trim_unicode(name));
        let extended = lowered.starts_with(b"filename") && lowered.ends_with(b"*");
        let quotes = if quotes <= 2 && extended { 0 } else { quotes };
        quotes > 0 || name.contains(&b'\'')
    })
}

/// `hasLooseParamSpacing`: a parameter written other than as `; name=value`.
fn has_loose_param_spacing(text: &[u8]) -> bool {
    // The first segment is the disposition type.
    Segments::new(text).skip(1).any(|segment| {
        let Some((name, value)) = cut_equals(segment) else {
            return true;
        };
        let Some(name) = name.strip_prefix(b" ") else {
            return true;
        };
        trim_unicode(name).len() != name.len() || trim_unicode(value).len() != value.len()
    })
}

/// `hasSpaceAfterNameEquals`: white space right after the `=` of `name`.
fn has_space_after_name_equals(text: &[u8]) -> bool {
    Segments::new(text).any(|segment| {
        cut_equals(segment).is_some_and(|(name, value)| {
            trim_unicode(name) == b"name" && trim_unicode_start(value).len() != value.len()
        })
    })
}

/// `hasEncodedWord(strings.ReplaceAll(cd, "\\", ""))`: `=?` and later `?=`, backslashes aside.
fn has_encoded_word(text: &[u8]) -> bool {
    let mut opened = false;
    let mut previous = 0_u8;
    for byte in text.iter().copied().filter(|&byte| byte != b'\\') {
        match [previous, byte] {
            [b'?', b'='] if opened => return true,
            // The `?` of `=?` does not begin the `?=` (`strings.Cut`).
            [b'=', b'?'] if !opened => {
                opened = true;
                previous = 0;
                continue;
            }
            _ => {}
        }
        previous = byte;
    }
    false
}

/// `unquotePairs`: a quoted string with every backslash an escape; empty when it is not quoted or has no
/// backslash.
fn unquote_pairs(raw: &[u8]) -> Vec<u8> {
    let [b'"', inner @ .., b'"'] = raw else {
        return Vec::new();
    };
    if !raw.contains(&b'\\') {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(inner.len());
    let mut index = 0_usize;
    while let Some(&byte) = inner.get(index) {
        if byte == b'\\' && index.saturating_add(1) < inner.len() {
            index = index.saturating_add(1);
        }
        out.push(inner.get(index).copied().unwrap_or(byte));
        index = index.saturating_add(1);
    }
    out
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

/// `isGoExtendedCharset`: a charset `mime.ParseMediaType` decodes a `filename*` in.
fn is_go_extended_charset(charset: &[u8]) -> bool {
    matches!(&*to_lower_bytes(charset), b"utf-8" | b"us-ascii")
}

/// `hasBytesOutsideCharset`: a decoded byte its charset does not allow, 0x80 and above in `us-ascii`, a C1 control
/// in `iso-8859-1`.
fn has_bytes_outside_charset(charset: &[u8], value: &[u8]) -> bool {
    let range = match &*to_lower_bytes(charset) {
        b"us-ascii" => 0x80..=0xFF,
        b"iso-8859-1" => 0x80..=0x9F,
        _ => return false,
    };
    value.iter().any(|byte| range.contains(byte))
}

/// `originFileName`: the file names of a part, with what other parsers may read differently in its disposition.
fn origin(content_disposition: &[u8], parsed: Result<media::Media, media::Error>) -> Origin {
    let mut found = Origin::default();
    let Ok(parsed) = parsed else {
        // No disposition at all is no file name; one that is there and does not parse is worth a flag.
        if !content_disposition.is_empty() {
            found.malformed = true;
            found.duplicate_param = has_duplicate_param(content_disposition);
        }
        return found;
    };
    found.invalid_quoting = has_backslash_before_closing_quote(content_disposition)
        || has_single_quote(content_disposition)
        || has_backslash_in_quoted_name(content_disposition);
    // `mime.ParseMediaType` folds the type and the parameter names; other parsers read them as written.
    if parsed.kind != b"form-data" || has_unexpected_param_name(content_disposition) {
        found.malformed = true;
    }
    if has_encoded_word(content_disposition) {
        found.malformed = true;
    }
    let raw_filename = find_param(content_disposition, b"filename");
    if raw_filename.is_some() && has_loose_param_spacing(content_disposition) {
        found.malformed = true;
    }
    if has_space_after_name_equals(content_disposition) {
        found.malformed = true;
    }
    // An unquoted value with `{`, `}` or `*`, which Werkzeug drops.
    for key in [&b"name"[..], b"filename", b"filename*"] {
        if find_param(content_disposition, key).is_some_and(|raw| {
            !raw.starts_with(b"\"") && raw.iter().any(|byte| matches!(byte, b'{' | b'}' | b'*'))
        }) {
            found.invalid_quoting = true;
        }
    }
    found.unescaped_filename = unquote_pairs(raw_filename.unwrap_or_default());
    let plain = parsed.param(b"filename");
    found.filename = plain.to_vec();
    // The plain `filename` as written, unquoted: `findParam` then `unquoteIfQuoted`.
    let raw_plain = raw_filename.map(|raw| unquote_if_quoted(raw).0);
    // `hasPlainFilename`.
    let has_plain = raw_plain.as_ref().is_some_and(|raw| !raw.is_empty());

    let Some(raw) = find_param(content_disposition, b"filename*") else {
        if has_filename_continuation(content_disposition) {
            // A continuation is not reassembled: the raw `filename` is the value, and the stdlib's reading of the
            // continuation is the other one.
            found.malformed = true;
            found.not_file = !has_plain;
            if let Some(raw_plain) = raw_plain {
                if plain != &*raw_plain {
                    found.alt_filename = plain.to_vec();
                }
                // Go read the continuation's empty value: a field. A part with no plain value is no file to begin with.
                found.also_field = plain.is_empty();
                found.filename = raw_plain.into_owned();
            }
        }
        return found;
    };
    if has_filename_continuation(content_disposition) {
        found.malformed = true;
    }
    let (raw, quoted) = unquote_if_quoted(raw);
    if quoted {
        // RFC 5987 has no quoted `ext-value`.
        found.invalid_quoting = true;
    }
    // `strings.SplitN(raw, "'", 3)`: the value is what follows the second quote.
    let mut pieces = raw.splitn(3, |&byte| byte == b'\'');
    let (Some(charset), Some(_language), Some(encoded)) =
        (pieces.next(), pieces.next(), pieces.next())
    else {
        found.malformed = true;
        found.not_file = !has_plain;
        return found;
    };
    let (filename, invalid_escape) = percent_decode_lenient(encoded);
    if let Some(raw_plain) = raw_plain
        && !raw_plain.is_empty()
        && *raw_plain != *filename
    {
        found.alt_filename = raw_plain.into_owned();
    }
    // Only a plain `filename` makes a file: PHP and python-multipart ignore `filename*`.
    if !has_plain {
        found.not_file = true;
        found.malformed = true;
    }
    if filename.is_empty() && !found.alt_filename.is_empty() {
        // Go reads the empty value: a field.
        found.also_field = is_go_extended_charset(charset);
        found.malformed = true;
    }
    if invalid_escape || has_bytes_outside_charset(charset, &filename) {
        found.malformed = true;
    }
    found.filename = filename;
    found.charset = Some(charset.to_vec());
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go's `ToLower` writes a `U+FFFD` per invalid byte (`multipart.go:978`), so these two names are both
    /// `n��` and the parameter is a duplicate, where `from_utf8_lossy` made them differ; and `n\xF0\x9F`
    /// is not `n\xF0`, which `from_utf8_lossy` made alike. The disposition does not parse either way (a parameter name
    /// is a token), so only the duplicate flag tells the two readings apart.
    #[test]
    fn parameter_names_are_duplicates_as_go_lowers_their_invalid_bytes() {
        let duplicate = |text: &[u8]| origin(text, media::parse(text)).duplicate_param;
        assert!(duplicate(b"form-data; n\xF0\x9F=1; n\xFF\xFF=2"));
        assert!(!duplicate(b"form-data; n\xF0\x9F=1; n\xF0=2"));
    }
}
