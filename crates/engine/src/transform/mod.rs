// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The transformations, ported byte for byte from Coraza (D55).
//!
//! Each port is the Rust twin of one Go function of Coraza's `internal/transformations` at v3.9.0;
//! its file cites the Go file and lines. A port does not improve on the Go: where Coraza's behaviour is odd, ours is
//! odd the same way, and a difference is a bug (D22). The differential tests (`tests/transform_parity.rs`) compare
//! every transformation with Coraza's through the oracle.
//!
//! This module is public so that those tests and the `transforms` fuzz target can reach it; it is not part of the
//! engine API of `ARCHITECTURE.md`.
//!
//! # What a transformation returns
//!
//! [`Transformed`] holds the output and Coraza's `changed` flag. The two are separate because Coraza's flag is not
//! "the bytes differ": `urlDecode` sets it whenever the input holds a `%` or a `+`, `cssDecode` whenever it holds a
//! backslash, and `base64Decode` always. `multiMatch` reads the flag, so it is kept as Coraza
//! computes it. The output borrows from the input when no copy was
//! needed (D7, D51).
//!
//! # No panics
//!
//! The ports run on request bytes, so indexing and arithmetic are checked here: Go's index loops are written with
//! `get`, slices and saturating arithmetic.

#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

mod base64_decode;
mod best_fit;
mod cache;
mod cmd_line;
mod compress_whitespace;
mod css_decode;
mod digest;
mod escape_seq_decode;
mod go;
mod go_case;
mod go_path;
mod html_entities;
mod html_entity_decode;
mod js_decode;
mod lowercase;
mod normalise_path;
mod normalise_path_win;
mod nulls;
mod octal;
mod remove_comments_char;
mod remove_whitespace;
mod replace_comments;
mod url_decode;
mod url_decode_uni;
mod utf8_to_unicode;

use std::borrow::Cow;

pub(crate) use cache::{IdHasher, TransformCache, ValueId};
pub(crate) use go::{fold_key, to_lower, to_lower_bytes};

use crate::operator::ByteSet;

/// What one transformation gives back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transformed<'input> {
    /// The output. Borrowed, as the whole input or a prefix of it, when no copy was needed.
    pub value: Cow<'input, [u8]>,
    /// Coraza's `changed` flag for this transformation and this input.
    pub changed: bool,
}

impl<'input> Transformed<'input> {
    /// The input as it is, with Coraza's flag unset.
    const fn unchanged(input: &'input [u8]) -> Self {
        Self {
            value: Cow::Borrowed(input),
            changed: false,
        }
    }

    /// An output whose flag is `data != transformedData` in Go: set when the bytes differ.
    fn compared(input: &[u8], value: Cow<'input, [u8]>) -> Self {
        let changed = value.as_ref() != input;
        Self { value, changed }
    }
}

/// The transformations ported: the nineteen the CRS uses plus `urlDecode` and `replaceNulls`, `t:none` aside (M0.10, M1, D55).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transformation {
    /// `lowercase`
    Lowercase,
    /// `urlDecodeUni`
    UrlDecodeUni,
    /// `urlDecode`
    UrlDecode,
    /// `removeNulls`
    RemoveNulls,
    /// `replaceNulls`
    ReplaceNulls,
    /// `compressWhitespace`
    CompressWhitespace,
    /// `removeWhitespace`
    RemoveWhitespace,
    /// `normalizePath`, also spelled `normalisePath`
    NormalizePath,
    /// `normalizePathWin`, also spelled `normalisePathWin`
    NormalizePathWin,
    /// `htmlEntityDecode`
    HtmlEntityDecode,
    /// `jsDecode`
    JsDecode,
    /// `utf8toUnicode`
    Utf8ToUnicode,
    /// `cssDecode`
    CssDecode,
    /// `cmdLine`
    CmdLine,
    /// `replaceComments`
    ReplaceComments,
    /// `escapeSeqDecode`
    EscapeSeqDecode,
    /// `hexEncode`
    HexEncode,
    /// `length`
    Length,
    /// `base64Decode`
    Base64Decode,
    /// `sha1`
    Sha1,
    /// `removeCommentsChar`
    RemoveCommentsChar,
}

impl Transformation {
    /// Every ported transformation.
    pub const ALL: [Self; 21] = [
        Self::Lowercase,
        Self::UrlDecodeUni,
        Self::UrlDecode,
        Self::RemoveNulls,
        Self::ReplaceNulls,
        Self::CompressWhitespace,
        Self::RemoveWhitespace,
        Self::NormalizePath,
        Self::NormalizePathWin,
        Self::HtmlEntityDecode,
        Self::JsDecode,
        Self::Utf8ToUnicode,
        Self::CssDecode,
        Self::CmdLine,
        Self::ReplaceComments,
        Self::EscapeSeqDecode,
        Self::HexEncode,
        Self::Length,
        Self::Base64Decode,
        Self::Sha1,
        Self::RemoveCommentsChar,
    ];

    /// The name Coraza registers (`internal/transformations/transformations.go:30-65`), in its spelling. The oracle
    /// finds the Go function by it.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Lowercase => "lowercase",
            Self::UrlDecodeUni => "urlDecodeUni",
            Self::UrlDecode => "urlDecode",
            Self::RemoveNulls => "removeNulls",
            Self::ReplaceNulls => "replaceNulls",
            Self::CompressWhitespace => "compressWhitespace",
            Self::RemoveWhitespace => "removeWhitespace",
            Self::NormalizePath => "normalizePath",
            Self::NormalizePathWin => "normalizePathWin",
            Self::HtmlEntityDecode => "htmlEntityDecode",
            Self::JsDecode => "jsDecode",
            Self::Utf8ToUnicode => "utf8toUnicode",
            Self::CssDecode => "cssDecode",
            Self::CmdLine => "cmdLine",
            Self::ReplaceComments => "replaceComments",
            Self::EscapeSeqDecode => "escapeSeqDecode",
            Self::HexEncode => "hexEncode",
            Self::Length => "length",
            Self::Base64Decode => "base64Decode",
            Self::Sha1 => "sha1",
            Self::RemoveCommentsChar => "removeCommentsChar",
        }
    }

    /// The transformation `name` stands for, ignoring ASCII case as SecLang does (Coraza lowercases the name before
    /// the lookup, `internal/transformations/transformations.go:17-27`).
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("normalisePath") {
            return Some(Self::NormalizePath);
        }
        if name.eq_ignore_ascii_case("normalisePathWin") {
            return Some(Self::NormalizePathWin);
        }
        Self::ALL
            .into_iter()
            .find(|transformation| name.eq_ignore_ascii_case(transformation.name()))
    }

    /// The transformation of a parsed `t:` action, `None` for `t:none`.
    pub(crate) const fn from_parsed(parsed: crate::seclang::Transformation) -> Option<Self> {
        use crate::seclang::Transformation as Parsed;
        match parsed {
            Parsed::Lowercase => Some(Self::Lowercase),
            Parsed::UrlDecodeUni => Some(Self::UrlDecodeUni),
            Parsed::RemoveNulls => Some(Self::RemoveNulls),
            Parsed::CompressWhitespace => Some(Self::CompressWhitespace),
            Parsed::RemoveWhitespace => Some(Self::RemoveWhitespace),
            Parsed::NormalizePath => Some(Self::NormalizePath),
            Parsed::NormalizePathWin => Some(Self::NormalizePathWin),
            Parsed::HtmlEntityDecode => Some(Self::HtmlEntityDecode),
            Parsed::JsDecode => Some(Self::JsDecode),
            Parsed::Utf8ToUnicode => Some(Self::Utf8ToUnicode),
            Parsed::CssDecode => Some(Self::CssDecode),
            Parsed::CmdLine => Some(Self::CmdLine),
            Parsed::ReplaceComments => Some(Self::ReplaceComments),
            Parsed::EscapeSeqDecode => Some(Self::EscapeSeqDecode),
            Parsed::HexEncode => Some(Self::HexEncode),
            Parsed::Length => Some(Self::Length),
            Parsed::Base64Decode => Some(Self::Base64Decode),
            Parsed::Sha1 => Some(Self::Sha1),
            Parsed::RemoveCommentsChar => Some(Self::RemoveCommentsChar),
            Parsed::None => None,
        }
    }

    /// The bytes the transformation acts on: a value that holds none of them comes back as it is, borrowed, with the flag
    /// unset. `None` for one that makes a new value of any (D268).
    fn acts_on(self) -> Option<ByteSet> {
        // `\x80` stands for every byte from 0x80, as `ByteSet` counts them.
        let bytes: &[u8] = match self {
            Self::Lowercase => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            Self::UrlDecodeUni | Self::UrlDecode => b"%+",
            Self::RemoveNulls | Self::ReplaceNulls => b"\0",
            Self::CompressWhitespace | Self::RemoveWhitespace => b"\t\n\x0b\x0c\r \x80",
            Self::NormalizePath => b"/.",
            Self::NormalizePathWin => b"/.\\: ",
            Self::HtmlEntityDecode => b"&",
            Self::JsDecode | Self::CssDecode | Self::EscapeSeqDecode => b"\\",
            Self::Utf8ToUnicode => b"\x80",
            // Not `/` and `(`, which only drop a space before them.
            Self::CmdLine => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\"'\\^ ,;\t\r\n",
            // Of `/*`, the byte that text has less.
            Self::ReplaceComments => b"*",
            // `/*`, `*/`, `<!--`, `-->`, `--` and `#`.
            Self::RemoveCommentsChar => b"*-#",
            Self::HexEncode | Self::Length | Self::Base64Decode | Self::Sha1 => return None,
        };
        Some(ByteSet::of(bytes))
    }

    /// Applies the transformation to `input`.
    #[must_use]
    pub fn apply(self, input: &[u8]) -> Transformed<'_> {
        match self {
            Self::Lowercase => lowercase::lowercase(input),
            Self::UrlDecodeUni => url_decode_uni::url_decode_uni(input),
            Self::UrlDecode => url_decode::url_decode(input),
            Self::RemoveNulls => nulls::remove_nulls(input),
            Self::ReplaceNulls => nulls::replace_nulls(input),
            Self::CompressWhitespace => compress_whitespace::compress_whitespace(input),
            Self::RemoveWhitespace => remove_whitespace::remove_whitespace(input),
            Self::NormalizePath => normalise_path::normalise_path(input),
            Self::NormalizePathWin => normalise_path_win::normalise_path_win(input),
            Self::HtmlEntityDecode => html_entity_decode::html_entity_decode(input),
            Self::JsDecode => js_decode::js_decode(input),
            Self::Utf8ToUnicode => utf8_to_unicode::utf8_to_unicode(input),
            Self::CssDecode => css_decode::css_decode(input),
            Self::CmdLine => cmd_line::cmd_line(input),
            Self::ReplaceComments => replace_comments::replace_comments(input),
            Self::EscapeSeqDecode => escape_seq_decode::escape_seq_decode(input),
            Self::HexEncode => digest::hex_encode(input),
            Self::Length => digest::length(input),
            Self::Base64Decode => base64_decode::base64_decode(input),
            Self::Sha1 => digest::sha1(input),
            Self::RemoveCommentsChar => remove_comments_char::remove_comments_char(input),
        }
    }
}

/// The transformations of a link, in order.
#[derive(Debug)]
pub(crate) struct Chain {
    pub(crate) steps: Box<[Transformation]>,
    /// The bytes any of the steps acts on, `None` when one makes a new value of any.
    acts_on: Option<ByteSet>,
}

impl Chain {
    pub(crate) fn new(steps: Box<[Transformation]>) -> Self {
        let acts_on = steps.iter().try_fold(ByteSet::default(), |all, step| {
            Some(all.union(step.acts_on()?))
        });
        Self { steps, acts_on }
    }

    /// Whether the chain leaves a value alone that holds the bytes `present` gives, which it asks for only when they
    /// decide. If no step acts on a byte of the value, the first leaves it as it is, so the next reads the same one.
    pub(crate) fn leaves_alone(&self, present: impl FnOnce() -> ByteSet) -> bool {
        self.steps.is_empty() || self.acts_on.is_some_and(|bytes| !bytes.meets(present()))
    }
}

/// Applies `chain` to `input`, each step to the output of the one before; an empty chain is `t:none`.
///
/// The output borrows from `input` as long as no step copies.
#[must_use]
pub(crate) fn apply_chain<'input>(
    chain: &[Transformation],
    input: &'input [u8],
) -> Cow<'input, [u8]> {
    let mut value = Cow::Borrowed(input);
    for step in chain {
        value = match value {
            Cow::Borrowed(bytes) => step.apply(bytes).value,
            Cow::Owned(bytes) => match step.apply(&bytes).value {
                Cow::Owned(next) => Cow::Owned(next),
                // A prefix of `bytes`, which does not outlive this arm: keep `bytes` if it is whole.
                Cow::Borrowed(prefix) if prefix.len() == bytes.len() => Cow::Owned(bytes),
                Cow::Borrowed(prefix) => Cow::Owned(prefix.to_vec()),
            },
        };
    }
    value
}

/// Where `byte` first is in `input`. `contains` reads several bytes at a time and `position` one, and most values do not
/// hold the byte a step looks for (D265).
fn find_byte(input: &[u8], byte: u8) -> Option<usize> {
    input
        .contains(&byte)
        .then(|| input.iter().position(|&found| found == byte))
        .flatten()
}

/// The value of a hex digit.
fn hex_nibble(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
}

#[cfg(test)]
mod tests;
