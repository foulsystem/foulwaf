// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Coraza's own readings of a parameter list, beside Go's `mime.ParseMediaType` ([`super::media`]): the raw text of a
//! parameter as `findParam` gives it, and the shapes of a `Content-Type` other parsers read differently.
//!
//! Ported from `coraza v3.9.0:internal/bodyprocessors/multipart.go`: `unquoteIfQuoted` `:875-890`, `findParam`
//! `:950-960`, `hasBackslashBeforeClosingQuote` `:992-1006`, `forEachParam` `:1099-1116`,
//! `unquotedBoundaryNeedsQuoting` `:1177-1206`, `substringBoundary` `:1210-1240`.

use std::borrow::Cow;
use std::iter::Take;

use crate::state::gostr::trim_unicode;

/// The segments of a parameter list: split at each `;` outside quotes (`forEachParam`). The last segment comes even
/// when it is empty.
pub(super) struct Segments<'text> {
    text: &'text [u8],
    start: usize,
    index: usize,
    in_quotes: bool,
    done: bool,
}

impl<'text> Segments<'text> {
    /// The segments of `text`: one per `;` and the last one, so at most one more than its bytes.
    pub(super) fn new(text: &'text [u8]) -> Take<Self> {
        Self {
            text,
            start: 0,
            index: 0,
            in_quotes: false,
            done: false,
        }
        .take(text.len().saturating_add(1))
    }
}

impl<'text> Iterator for Segments<'text> {
    type Item = &'text [u8];

    fn next(&mut self) -> Option<&'text [u8]> {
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
pub(super) fn cut_equals(segment: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = segment.iter().position(|&byte| byte == b'=')?;
    Some((
        segment.get(..at).unwrap_or_default(),
        segment.get(at.saturating_add(1)..).unwrap_or_default(),
    ))
}

/// `findParam`: the first parameter named `key` (ASCII case aside, which is all `EqualFold` can tell for the keys it
/// is given: no letter of them has a non-ASCII fold), trimmed.
pub(super) fn find_param<'text>(text: &'text [u8], key: &[u8]) -> Option<&'text [u8]> {
    Segments::new(text).find_map(|segment| {
        let (name, value) = cut_equals(segment)?;
        trim_unicode(name)
            .eq_ignore_ascii_case(key)
            .then(|| trim_unicode(value))
    })
}

/// `unquoteIfQuoted`: the inside of a value in double quotes, with `\"` and `\\` unescaped; any other backslash
/// stays.
pub(super) fn unquote_if_quoted(value: &[u8]) -> (Cow<'_, [u8]>, bool) {
    let [b'"', inner @ .., b'"'] = value else {
        return (Cow::Borrowed(value), false);
    };
    let mut out = Vec::with_capacity(inner.len());
    let mut index = 0_usize;
    while let Some(&byte) = inner.get(index) {
        let next = inner.get(index.saturating_add(1)).copied();
        if byte == b'\\' && matches!(next, Some(b'"' | b'\\')) {
            index = index.saturating_add(1);
        }
        out.push(inner.get(index).copied().unwrap_or(byte));
        index = index.saturating_add(1);
    }
    (Cow::Owned(out), true)
}

/// `hasBackslashBeforeClosingQuote`: a quoted string closed right after an escaped backslash (`x="\\"`), which
/// parsers that do not read escapes end elsewhere.
pub(super) fn has_backslash_before_closing_quote(text: &[u8]) -> bool {
    let mut in_quotes = false;
    let mut index = 0_usize;
    while let Some(&byte) = text.get(index) {
        if byte == b'\\' && in_quotes {
            // An escaped character, which a closing quote is not.
            index = index.saturating_add(2);
            continue;
        }
        if byte == b'"' {
            let after_backslash =
                index.checked_sub(1).and_then(|previous| text.get(previous)) == Some(&b'\\');
            if in_quotes && after_backslash {
                return true;
            }
            in_quotes = !in_quotes;
        }
        index = index.saturating_add(1);
    }
    false
}

/// `unquotedBoundaryNeedsQuoting`: a `boundary*` parameter, or an unquoted `boundary` with a byte outside
/// `[A-Za-z0-9+_.-]`, which parsers that stop at another byte read as another boundary.
pub(super) fn unquoted_boundary_needs_quoting(content_type: &[u8]) -> bool {
    const EXTENDED: &[u8] = b"boundary*";
    let extended = Segments::new(content_type).any(|segment| {
        cut_equals(segment).is_some_and(|(name, _)| {
            trim_unicode(name)
                .get(..EXTENDED.len())
                .is_some_and(|start| start.eq_ignore_ascii_case(EXTENDED))
        })
    });
    if extended {
        return true;
    }
    find_param(content_type, b"boundary").is_some_and(|raw| {
        !raw.starts_with(b"\"")
            && raw.iter().any(|&byte| {
                !(byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'_' | b'-' | b'.'))
            })
    })
}

/// `substringBoundary`: the boundary a parser that searches the text for `boundary=` reads: after the first
/// `boundary` (any case when no lower-case one is there) and the first `=` after it, up to the closing quote, or to a
/// `,` or `;` with the blanks before it trimmed. Empty when there is none.
pub(super) fn substring_boundary(content_type: &[u8]) -> &[u8] {
    const NAME: &[u8] = b"boundary";
    let start = content_type
        .windows(NAME.len())
        .position(|window| window == NAME)
        .or_else(|| {
            content_type
                .windows(NAME.len())
                .position(|window| window.eq_ignore_ascii_case(NAME))
        });
    let Some(rest) = start.and_then(|start| content_type.get(start.saturating_add(NAME.len())..))
    else {
        return &[];
    };
    let Some(equals) = rest.iter().position(|&byte| byte == b'=') else {
        return &[];
    };
    let value = rest.get(equals.saturating_add(1)..).unwrap_or_default();
    if let Some(quoted) = value.strip_prefix(b"\"") {
        return quoted
            .iter()
            .position(|&byte| byte == b'"')
            .and_then(|end| quoted.get(..end))
            .unwrap_or_default();
    }
    let end = value
        .iter()
        .position(|&byte| matches!(byte, b',' | b';'))
        .unwrap_or(value.len());
    let value = value.get(..end).unwrap_or_default();
    let kept = value
        .iter()
        .rposition(|&byte| !matches!(byte, b' ' | b'\t'))
        .map_or(0, |last| last.saturating_add(1));
    value.get(..kept).unwrap_or_default()
}
