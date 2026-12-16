//! `mime.ParseMediaType`: a `Content-Type` or `Content-Disposition` value as a media type and its parameters.
//!
//! Ported from `go1.26.1 src/mime/mediatype.go` (`checkMediaTypeDisposition` `:98-118`, `ParseMediaType`
//! `:142-235`, `decode2231Enc` `:239-259`, `consumeToken` `:265-272`, `consumeValue` `:279-316`, `consumeMediaParam`
//! `:318-343`, `percentHexUnescape` `:345-378`) and `src/mime/grammar.go`. Copyright 2009 The Go Authors,
//! BSD-3-Clause (D24).
//!
//! Go's `params` map is a [`BTreeMap`]: the lookups are by name, and nothing reads the order.

use std::collections::BTreeMap;

use crate::state::gostr::{trim_unicode, trim_unicode_start};
use crate::transform::Transformation;

/// A parsed media type.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Media {
    /// The type and subtype, in lower case and trimmed.
    pub(super) kind: Vec<u8>,
    /// The parameters: the lower-case name to the value, case kept.
    pub(super) params: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Media {
    pub(super) fn param(&self, name: &[u8]) -> &[u8] {
        self.params.get(name).map_or(&[][..], Vec::as_slice)
    }
}

/// Why a value is no media type, with Go's text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Error {
    NoMediaType,
    NoSlashAfterFirstToken,
    NoTokenAfterSlash,
    UnexpectedContentAfterMediaSubtype,
    InvalidMediaParameter,
    DuplicateParamName,
}

impl Error {
    pub(super) const fn message(self) -> &'static str {
        match self {
            Self::NoMediaType => "mime: no media type",
            Self::NoSlashAfterFirstToken => "mime: expected slash after first token",
            Self::NoTokenAfterSlash => "mime: expected token after slash",
            Self::UnexpectedContentAfterMediaSubtype => {
                "mime: unexpected content after media subtype"
            }
            Self::InvalidMediaParameter => "mime: invalid media parameter",
            Self::DuplicateParamName => "mime: duplicate parameter name",
        }
    }
}

/// `isTSpecial`.
const fn is_tspecial(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')'
            | b'<'
            | b'>'
            | b'@'
            | b','
            | b';'
            | b':'
            | b'\\'
            | b'"'
            | b'/'
            | b'['
            | b']'
            | b'?'
            | b'='
    )
}

/// `isTokenChar`: visible ASCII that is no tspecial.
const fn is_token_char(byte: u8) -> bool {
    byte > b' ' && byte < 0x7f && !is_tspecial(byte)
}

/// `consumeToken`: the token at the start (maybe empty) and the rest.
fn consume_token(value: &[u8]) -> (&[u8], &[u8]) {
    let end = value
        .iter()
        .position(|&byte| !is_token_char(byte))
        .unwrap_or(value.len());
    value.split_at(end)
}

/// `checkMediaTypeDisposition`.
fn check_media_type_disposition(media_type: &[u8]) -> Result<(), Error> {
    let (kind, rest) = consume_token(media_type);
    if kind.is_empty() {
        return Err(Error::NoMediaType);
    }
    if rest.is_empty() {
        return Ok(());
    }
    let Some(rest) = rest.strip_prefix(b"/") else {
        return Err(Error::NoSlashAfterFirstToken);
    };
    let (subtype, rest) = consume_token(rest);
    if subtype.is_empty() {
        return Err(Error::NoTokenAfterSlash);
    }
    if rest.is_empty() {
        Ok(())
    } else {
        Err(Error::UnexpectedContentAfterMediaSubtype)
    }
}

/// `consumeValue`: a token or a quoted string (unquoted), and the rest; `("", value)` when there is none.
fn consume_value(value: &[u8]) -> (Vec<u8>, &[u8]) {
    let Some((&first, _)) = value.split_first() else {
        return (Vec::new(), value);
    };
    if first != b'"' {
        let (token, rest) = consume_token(value);
        return (token.to_vec(), rest);
    }
    let mut buffer = Vec::new();
    let mut index = 1_usize;
    while let Some(&byte) = value.get(index) {
        if byte == b'"' {
            return (
                buffer,
                value.get(index.saturating_add(1)..).unwrap_or_default(),
            );
        }
        // An unneeded backslash escape is a literal backslash (MSIE's full file paths).
        if byte == b'\\'
            && let Some(&next) = value.get(index.saturating_add(1))
            && is_tspecial(next)
        {
            buffer.push(next);
            index = index.saturating_add(2);
            continue;
        }
        if byte == b'\r' || byte == b'\n' {
            return (Vec::new(), value);
        }
        buffer.push(byte);
        index = index.saturating_add(1);
    }
    // No closing quote.
    (Vec::new(), value)
}

/// `consumeMediaParam`: `; name=value` at the start; `None` for no parameter there.
fn consume_media_param(value: &[u8]) -> Option<(Vec<u8>, Vec<u8>, &[u8])> {
    let rest = trim_unicode_start(value).strip_prefix(b";")?;
    let rest = trim_unicode_start(rest);
    let (name, rest) = consume_token(rest);
    if name.is_empty() {
        return None;
    }
    let rest = trim_unicode_start(rest).strip_prefix(b"=")?;
    let rest = trim_unicode_start(rest);
    let (parsed, after) = consume_value(rest);
    if parsed.is_empty() && after.len() == rest.len() {
        return None;
    }
    Some((name.to_ascii_lowercase(), parsed, after))
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' => Some(byte.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

/// `percentHexUnescape`: `None` when a `%` is not followed by two hex digits. Go's bound is `i+2 >= len(s)`, so
/// `%41` ends a string fine.
fn percent_hex_unescape(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len());
    let mut index = 0_usize;
    while let Some(&byte) = text.get(index) {
        if byte != b'%' {
            out.push(byte);
            index = index.saturating_add(1);
            continue;
        }
        let high = text
            .get(index.saturating_add(1))
            .copied()
            .and_then(hex_value)?;
        let low = text
            .get(index.saturating_add(2))
            .copied()
            .and_then(hex_value)?;
        out.push(high.wrapping_shl(4) | low);
        index = index.saturating_add(3);
    }
    Some(out)
}

/// `decode2231Enc`: `charset'language'percent-encoded`, for the two charsets Go knows.
fn decode_2231(value: &[u8]) -> Option<Vec<u8>> {
    let first = value.iter().position(|&byte| byte == b'\'')?;
    let (charset, rest) = value.split_at(first);
    let rest = rest.get(1..)?;
    let second = rest.iter().position(|&byte| byte == b'\'')?;
    let encoded = rest.get(second.saturating_add(1)..)?;
    let lowered = Transformation::Lowercase.apply(charset).value;
    if !matches!(&*lowered, b"us-ascii" | b"utf-8") {
        return None;
    }
    percent_hex_unescape(encoded)
}

/// `ParseMediaType`.
///
/// # Errors
///
/// [`Error`] with Go's text for a value that is no media type or whose parameters are not valid.
pub(super) fn parse(value: &[u8]) -> Result<Media, Error> {
    let base_len = value
        .iter()
        .position(|&byte| byte == b';')
        .unwrap_or(value.len());
    let base = value.get(..base_len).unwrap_or_default();
    // Go lowers with the Unicode `strings.ToLower`, this one is ASCII (D8): `multİpart/…` parses as multipart
    // there and not here. Unreachable through the engine: processor selection (`request.rs`) picks multipart by
    // an ASCII prefix test, so a type that differs only in a non-ASCII letter never gets this far.
    let lowered = Transformation::Lowercase.apply(base).value;
    let kind = trim_unicode(&lowered).to_vec();
    check_media_type_disposition(&kind)?;

    let mut params: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    // Base name to name to value, for the names with a `*`.
    let mut continuation: BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, Vec<u8>>> = BTreeMap::new();

    let mut rest = value.get(base_len..).unwrap_or_default();
    while !rest.is_empty() {
        rest = trim_unicode_start(rest);
        if rest.is_empty() {
            break;
        }
        let Some((name, parsed, after)) = consume_media_param(rest) else {
            if trim_unicode(rest) == b";" {
                // Trailing semicolons are no error.
                break;
            }
            return Err(Error::InvalidMediaParameter);
        };
        let target = match name.iter().position(|&byte| byte == b'*') {
            Some(star) => continuation
                .entry(name.get(..star).unwrap_or_default().to_vec())
                .or_default(),
            None => &mut params,
        };
        if target
            .get(&name)
            .is_some_and(|existing| *existing != parsed)
        {
            // Equal duplicates are allowed.
            return Err(Error::DuplicateParamName);
        }
        target.insert(name, parsed);
        rest = after;
    }

    // RFC 2231: `name*0`, `name*1*` and `name*`.
    for (key, pieces) in continuation {
        let mut single = key.clone();
        single.push(b'*');
        if let Some(piece) = pieces.get(&single) {
            if let Some(decoded) = decode_2231(piece) {
                params.insert(key, decoded);
            }
            continue;
        }
        let mut joined = Vec::new();
        let mut valid = false;
        for n in 0_usize.. {
            let mut simple = key.clone();
            simple.extend_from_slice(format!("*{n}").as_bytes());
            if let Some(piece) = pieces.get(&simple) {
                valid = true;
                joined.extend_from_slice(piece);
                continue;
            }
            simple.push(b'*');
            let Some(piece) = pieces.get(&simple) else {
                break;
            };
            valid = true;
            if n == 0 {
                if let Some(decoded) = decode_2231(piece) {
                    joined.extend_from_slice(&decoded);
                }
            } else if let Some(decoded) = percent_hex_unescape(piece) {
                joined.extend_from_slice(&decoded);
            }
        }
        if valid {
            params.insert(key, joined);
        }
    }
    Ok(Media { kind, params })
}
