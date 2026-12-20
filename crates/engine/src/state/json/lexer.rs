//! The reading of `gjson` that Coraza's JSON processor does: `gjson.Parse` and `Result.ForEach`, ported with their
//! quirks (D43).
//!
//! `gjson` is no validator. It walks the bytes it is given and takes the first thing that looks like a value, so
//! on a body that is not JSON it still yields entries, and those are the entries Coraza puts in `ARGS_POST` before
//! it reports the error. The processor's output over a malformed body is therefore a function of these loops, not
//! of the JSON grammar, and every loop here keeps the shape of its Go original, down to the byte a loop steps over
//! after a value. The sources are `gjson v1.18.0` (`gjson.go`), at the lines each function cites.
//!
//! An object or array value is not parsed when it is met: [`parse_any`] only finds where it ends (`squash`), and
//! the caller reads the slice later as an [`Items`] of its own. The slice of the root is the whole rest of the body
//! (`Parse`, `gjson.go:464-471`), not up to the matching close.

use std::borrow::Cow;

/// `json[from:to]`, clamped to the slice.
fn part(json: &[u8], from: usize, to: usize) -> &[u8] {
    let to = to.min(json.len());
    json.get(from.min(to)..to).unwrap_or_default()
}

/// `json[from:]`.
fn rest(json: &[u8], from: usize) -> &[u8] {
    part(json, from, json.len())
}

/// The key of an item, as `ForEach` hands it over (`gjson.go:227-302`).
#[derive(Debug)]
pub(super) enum Key<'a> {
    /// The name of an object member, unescaped.
    Name(Cow<'a, [u8]>),
    /// The position in an array; a root that is no container has position 0.
    Index(usize),
}

/// The value of an item.
#[derive(Debug)]
pub(super) enum Value<'a> {
    /// An object or an array, as the bytes `squash` found for it.
    Container(&'a [u8]),
    /// What a rule sees of any other value: a string unescaped, `null` as nothing, every other token as written
    /// (`json.go:276-283`).
    Scalar(Cow<'a, [u8]>),
}

/// What `ForEach` iterates: the members of one container, or the one value of a root that is not a container
/// (`gjson.go:240-243`).
#[derive(Debug)]
pub(super) enum Items<'a> {
    Container {
        json: &'a [u8],
        pos: usize,
        object: bool,
        index: usize,
    },
    Scalar(Option<Cow<'a, [u8]>>),
}

impl<'a> Items<'a> {
    /// `gjson.Parse(body)` (`gjson.go:464-511`): what the body's first token is. `None` is a result that does not
    /// exist (`Result{}`): `ForEach` iterates nothing.
    pub(super) fn root(body: &'a [u8]) -> Option<Self> {
        for (i, &c) in body.iter().enumerate() {
            if c == b'{' || c == b'[' {
                return Some(Self::container(rest(body, i)));
            }
            if c <= b' ' {
                continue;
            }
            let json = rest(body, i);
            let text = match c {
                b'+' | b'-' | b'0'..=b'9' | b'i' | b'I' | b'N' => tonum(json),
                // `nan` is a number, `null` is not.
                b'n' if json.get(1).is_some_and(|&c| c != b'u') => tonum(json),
                b'n' => return Some(Self::Scalar(Some(Cow::Borrowed(b"")))),
                b't' | b'f' => tolit(json),
                b'"' => return Some(Self::Scalar(Some(tostr(json)))),
                _ => return None,
            };
            return Some(Self::Scalar(Some(Cow::Borrowed(text))));
        }
        None
    }

    /// The items of a container value, whose slice starts at its `{` or `[`.
    pub(super) fn container(json: &'a [u8]) -> Self {
        Self::Container {
            json,
            pos: 1,
            object: json.first() == Some(&b'{'),
            index: 0,
        }
    }

    /// The next item: the body of the `ForEach` loop (`gjson.go:262-301`). `None` ends the iteration, at the end of
    /// the slice or at the first token the loop cannot read.
    pub(super) fn next_item(&mut self) -> Option<(Key<'a>, Value<'a>)> {
        let Self::Container {
            json,
            pos,
            object,
            index,
        } = self
        else {
            let Self::Scalar(value) = self else {
                return None;
            };
            return value
                .take()
                .map(|text| (Key::Index(0), Value::Scalar(text)));
        };
        // The slice ends when there is no byte at `pos` (`for i < len`).
        while let Some(byte) = json.get(*pos).copied() {
            let key = if *object {
                // Anything between two members that is no `"` is stepped over.
                if byte != b'"' {
                    *pos = pos.saturating_add(1);
                    continue;
                }
                let (end, name, escaped) = parse_string(json, pos.saturating_add(1))?;
                *pos = end;
                Key::Name(if escaped {
                    Cow::Owned(unescape(name))
                } else {
                    Cow::Borrowed(name)
                })
            } else {
                *index = index.saturating_add(1);
                Key::Index(index.saturating_sub(1))
            };
            // Go skips the bytes `<= ' '`, `,` and `:` here; `parse_any` steps over them as well, being no value.
            let (end, value) = parse_any(json, *pos)?;
            // The `for` loop's own step: it skips the byte after the value, whatever it is.
            *pos = end.saturating_add(1);
            return Some((key, value));
        }
        None
    }
}

/// Where a string that starts at `from` (after its `"`) ends: the first `"` that an even number of backslashes
/// precedes. `gjson` counts the backslashes before the quote (`parseString`, `gjson.go:688-724`); toggling on each
/// one is the same.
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

/// `parseString` (`gjson.go:688-724`): the index after the string, its content, and whether the content needs
/// unescaping. `None` when the string is not closed.
fn parse_string(json: &[u8], from: usize) -> Option<(usize, &[u8], bool)> {
    let string = scan_string(json, from);
    string.closed.then(|| {
        (
            string.end.saturating_add(1),
            part(json, from, string.end),
            string.escaped,
        )
    })
}

/// `tostr` (`gjson.go:602-643`): the value of a root that is a string. A string that is not closed is its whole
/// rest, unescaped if it holds a backslash.
fn tostr(json: &[u8]) -> Cow<'_, [u8]> {
    let string = scan_string(json, 1);
    let content = part(json, 1, string.end);
    if string.escaped {
        Cow::Owned(unescape(content))
    } else {
        Cow::Borrowed(content)
    }
}

/// `tonum` (`gjson.go:570-591`): a root number runs to a byte `<= ' '`, a `,`, a `]` or a `}`.
fn tonum(json: &[u8]) -> &[u8] {
    let end = json
        .iter()
        .enumerate()
        .skip(1)
        .find(|&(_, &c)| c <= b' ' || c == b',' || c == b']' || c == b'}')
        .map_or(json.len(), |(i, _)| i);
    part(json, 0, end)
}

/// `tolit` (`gjson.go:593-600`) and `parseLiteral` (`:738-748`): a run of lowercase letters, with the first byte
/// taken whatever it is.
fn tolit(json: &[u8]) -> &[u8] {
    let end = json
        .iter()
        .enumerate()
        .skip(1)
        .find(|&(_, &c)| !c.is_ascii_lowercase())
        .map_or(json.len(), |(i, _)| i);
    part(json, 0, end)
}

/// `parseNumber` (`gjson.go:726-736`): the number that starts at `start`, and the index after it.
fn parse_number(json: &[u8], start: usize) -> (usize, &[u8]) {
    let end = json
        .iter()
        .enumerate()
        .skip(start.saturating_add(1))
        .find(|&(_, &c)| c <= b' ' || c == b',' || c == b']' || c == b'}')
        .map_or(json.len(), |(i, _)| i);
    (end, part(json, start, end))
}

/// `parseLiteral` (`gjson.go:738-748`).
fn parse_literal(json: &[u8], start: usize) -> (usize, &[u8]) {
    let literal = tolit(rest(json, start));
    (start.saturating_add(literal.len()), literal)
}

/// `parseSquash` (`gjson.go:1047-1182`): the container that starts at `start`, as a slice. The index after it is
/// `start` plus the slice's length, so that a caller moves on by what it was given.
///
/// It counts `{`, `[` and `(` against `}`, `]` and `)` outside strings, with no regard for which is which, so
/// `[1)` is a whole container. A container that never closes runs to the end of the slice.
fn squash(json: &[u8], start: usize) -> &[u8] {
    let mut depth: usize = 1;
    let mut i = start.saturating_add(1);
    while let Some(c) = json.get(i).copied() {
        match c {
            b'"' => i = scan_string(json, i.saturating_add(1)).end.saturating_add(1),
            b'{' | b'[' | b'(' => {
                depth = depth.saturating_add(1);
                i = i.saturating_add(1);
            }
            b'}' | b']' | b')' => {
                depth = depth.saturating_sub(1);
                i = i.saturating_add(1);
                if depth == 0 {
                    return part(json, start, i);
                }
            }
            _ => i = i.saturating_add(1),
        }
    }
    rest(json, start)
}

/// `parseAny` (`gjson.go:2369-2431`) with `hit` set: the value that starts at or after `i`, and the index after it.
/// A byte that starts no value is stepped over, a `}` or a `]` included; `None` is the end of the slice, or a
/// string that is not closed.
fn parse_any(json: &[u8], start: usize) -> Option<(usize, Value<'_>)> {
    let mut i = start;
    while let Some(c) = json.get(i).copied() {
        match c {
            b'{' | b'[' => {
                let container = squash(json, i);
                return Some((
                    i.saturating_add(container.len()),
                    Value::Container(container),
                ));
            }
            b'"' => {
                let (end, content, escaped) = parse_string(json, i.saturating_add(1))?;
                let text = if escaped {
                    Cow::Owned(unescape(content))
                } else {
                    Cow::Borrowed(content)
                };
                return Some((end, Value::Scalar(text)));
            }
            b'n' if json
                .get(i.saturating_add(1))
                .copied()
                .is_some_and(|c| c != b'u') =>
            {
                let (end, number) = parse_number(json, i);
                return Some((end, Value::Scalar(Cow::Borrowed(number))));
            }
            b'n' => {
                let (end, _) = parse_literal(json, i);
                return Some((end, Value::Scalar(Cow::Borrowed(b""))));
            }
            b't' | b'f' => {
                let (end, literal) = parse_literal(json, i);
                return Some((end, Value::Scalar(Cow::Borrowed(literal))));
            }
            b'+' | b'-' | b'0'..=b'9' | b'i' | b'I' | b'N' => {
                let (end, number) = parse_number(json, i);
                return Some((end, Value::Scalar(Cow::Borrowed(number))));
            }
            _ => i = i.saturating_add(1),
        }
    }
    None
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
