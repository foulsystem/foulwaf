// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The reading of `gjson` that Coraza's JSON processor does: `gjson.Parse`, ported with its quirks (D43).
//!
//! `gjson` is no validator. `Parse` looks at the first byte of what it is given and takes the token that byte starts,
//! as far as its scanner for that kind of token goes, so on a body that is not JSON the walk still reads values, and
//! those are the entries Coraza puts in `ARGS_POST` before it reports the error. The sources are `gjson v1.18.0`
//! (`gjson.go`), at the lines each function cites.
//!
//! The walk calls [`parse`] once on the body, then [`token`] at each value and each member name it finds (`coraza
//! v3.9.0:internal/bodyprocessors/json.go:409`, `:452`). A container is never parsed as a whole: `Parse` of one is
//! the rest of the slice, and the walk steps into it.

use std::borrow::Cow;

/// `json[from:to]`, clamped to the slice.
fn part(json: &[u8], from: usize, to: usize) -> &[u8] {
    let to = to.min(json.len());
    json.get(from.min(to)..to).unwrap_or_default()
}

/// `json[from:]`.
pub(super) fn rest(json: &[u8], from: usize) -> &[u8] {
    part(json, from, json.len())
}

/// What `Parse` makes of a body (`gjson.go:464-509`).
#[derive(Debug)]
pub(super) enum Root<'body> {
    /// An object or an array: the body from its `{` or `[` to the end, not to the matching close.
    Container(&'body [u8]),
    /// Any other value: what a rule sees of it.
    Scalar(Cow<'body, [u8]>),
}

/// `gjson.Parse(body)` (`gjson.go:464-509`): the first byte that is no space or control character decides. `None` is
/// a result that does not exist (`Result{}`): an empty body, or one whose first byte starts no value.
pub(super) fn parse(body: &[u8]) -> Option<Root<'_>> {
    let json = rest(body, body.iter().position(|&c| c > b' ')?);
    if matches!(json.first(), Some(b'{' | b'[')) {
        return Some(Root::Container(json));
    }
    token(json).map(|token| Root::Scalar(token.value))
}

/// A value that is no container, as `Parse` reads it.
#[derive(Debug)]
pub(super) struct Token<'body> {
    /// `Result.Raw`: the bytes the token takes.
    pub(super) raw: &'body [u8],
    /// What a rule sees: a string unescaped, `null` as nothing, every other token as written (`coraza
    /// v3.9.0:internal/bodyprocessors/json.go:321-329`).
    pub(super) value: Cow<'body, [u8]>,
}

impl Token<'_> {
    /// Whether Coraza takes the token as cut short and stops there: a string whose `Raw` is under two bytes, or does
    /// not end with a `"` (`coraza v3.9.0:internal/bodyprocessors/json.go:410`, `:453`). A string that runs to the end
    /// of the slice still passes when the slice ends with an escaped `"`.
    pub(super) fn cut(&self) -> bool {
        self.raw.first() == Some(&b'"') && (self.raw.len() < 2 || self.raw.last() != Some(&b'"'))
    }
}

/// `gjson.Parse(json)` (`gjson.go:476-503`) where `json` starts with the token's first byte. `None` when that byte
/// starts no value.
pub(super) fn token(json: &[u8]) -> Option<Token<'_>> {
    let (raw, value) = match *json.first()? {
        b'"' => tostr(json),
        // `null` needs `nu`: any other `n` is `nan`, a number.
        b'n' if json.get(1).is_none_or(|&c| c == b'u') => (tolit(json), Cow::Borrowed(&b""[..])),
        b'+' | b'-' | b'0'..=b'9' | b'i' | b'I' | b'N' | b'n' => {
            let raw = tonum(json);
            (raw, Cow::Borrowed(raw))
        }
        b't' | b'f' => {
            let raw = tolit(json);
            (raw, Cow::Borrowed(raw))
        }
        _ => return None,
    };
    Some(Token { raw, value })
}

/// Where a string that starts at `from` (after its `"`) ends: the first `"` that an even number of backslashes
/// precedes. `gjson` counts the backslashes before the quote (`tostr`, `gjson.go:602-644`); toggling on each one is
/// the same.
struct Str {
    /// The index of the closing `"`, or the length of the slice when the string is not closed.
    end: usize,
    /// A backslash comes before `end`: the content is unescaped.
    escaped: bool,
    closed: bool,
}

fn scan_string(json: &[u8], from: usize) -> Str {
    let mut pending = false;
    let mut escaped = false;
    let mut i = from;
    while let Some(c) = json.get(i).copied() {
        if pending {
            pending = false;
        } else if c == b'\\' {
            pending = true;
            escaped = true;
        } else if c == b'"' {
            return Str {
                end: i,
                escaped,
                closed: true,
            };
        }
        i = i.saturating_add(1);
    }
    Str {
        end: json.len(),
        escaped,
        closed: false,
    }
}

/// `tostr` (`gjson.go:602-644`): the `Raw` of the string `json` starts with, and its content, unescaped if it holds a
/// backslash. A string that is not closed is the whole slice.
fn tostr(json: &[u8]) -> (&[u8], Cow<'_, [u8]>) {
    let string = scan_string(json, 1);
    let raw = if string.closed {
        part(json, 0, string.end.saturating_add(1))
    } else {
        json
    };
    let content = part(json, 1, string.end);
    let value = if string.escaped {
        Cow::Owned(unescape(content))
    } else {
        Cow::Borrowed(content)
    };
    (raw, value)
}

/// `tonum` (`gjson.go:570-591`): a number runs to a byte `<= ' '`, a `,`, a `]` or a `}`.
fn tonum(json: &[u8]) -> &[u8] {
    let end = json
        .iter()
        .enumerate()
        .skip(1)
        .find(|&(_, &c)| c <= b' ' || c == b',' || c == b']' || c == b'}')
        .map_or(json.len(), |(i, _)| i);
    part(json, 0, end)
}

/// `tolit` (`gjson.go:593-600`): a run of lowercase letters, with the first byte taken whatever it is.
fn tolit(json: &[u8]) -> &[u8] {
    let end = json
        .iter()
        .enumerate()
        .skip(1)
        .find(|&(_, &c)| !c.is_ascii_lowercase())
        .map_or(json.len(), |(i, _)| i);
    part(json, 0, end)
}

/// `unescape` (`gjson.go:2247-2308`). It never fails: at a control character, a lone backslash or an escape it does
/// not know, it returns what it has so far. A `\u` that is not four hex digits is U+0000, and a surrogate that no
/// low surrogate follows is U+FFFD.
fn unescape(json: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(json.len());
    let mut i = 0;
    while let Some(c) = json.get(i).copied() {
        if c < b' ' {
            return out;
        }
        if c != b'\\' {
            out.push(c);
            i = i.saturating_add(1);
            continue;
        }
        i = i.saturating_add(1);
        match json.get(i).copied() {
            Some(b'\\') => out.push(b'\\'),
            Some(b'/') => out.push(b'/'),
            Some(b'b') => out.push(0x08),
            Some(b'f') => out.push(0x0c),
            Some(b'n') => out.push(b'\n'),
            Some(b'r') => out.push(b'\r'),
            Some(b't') => out.push(b'\t'),
            Some(b'"') => out.push(b'"'),
            Some(b'u') => {
                // `i + 5 > len`: the four digits are not all there.
                if i.saturating_add(5) > json.len() {
                    return out;
                }
                let mut code = hex4(part(json, i.saturating_add(1), i.saturating_add(5)));
                i = i.saturating_add(5);
                if (0xd800..0xe000).contains(&code)
                    && json.len().saturating_sub(i) >= 6
                    && json.get(i).copied() == Some(b'\\')
                    && json.get(i.saturating_add(1)).copied() == Some(b'u')
                {
                    code = decode_surrogates(
                        code,
                        hex4(part(json, i.saturating_add(2), i.saturating_add(6))),
                    );
                    i = i.saturating_add(6);
                }
                let c = char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER);
                out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                continue;
            }
            _ => return out,
        }
        i = i.saturating_add(1);
    }
    out
}

/// `runeit` (`gjson.go:2240-2243`): `ParseUint(digits, 16, 64)` with its error dropped, so 0 for digits that are not
/// all hex.
fn hex4(digits: &[u8]) -> u32 {
    digits
        .iter()
        .try_fold(0_u32, |code, &digit| {
            char::from(digit)
                .to_digit(16)
                .map(|digit| code.saturating_mul(16).saturating_add(digit))
        })
        .unwrap_or(0)
}

/// `utf16.DecodeRune`: the pair's code point, or U+FFFD when it is not a high surrogate and a low one.
fn decode_surrogates(high: u32, low: u32) -> u32 {
    if (0xd800..0xdc00).contains(&high) && (0xdc00..0xe000).contains(&low) {
        high.saturating_sub(0xd800)
            .saturating_mul(0x400)
            .saturating_add(low.saturating_sub(0xdc00))
            .saturating_add(0x10000)
    } else {
        0xfffd
    }
}
