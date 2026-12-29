// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The two checks Coraza runs over the whole body after the walk: the nesting count and `gjson.Valid` (`coraza
//! v3.9.0:internal/bodyprocessors/json.go:183-228`).

/// `jsonNestingExceedsLimit` (`json.go:198-228`): whether the body ever opens more than `limit` containers at once.
///
/// It is a count and nothing more: `{` and `[` add one, `}` and `]` take one (the count may go negative), and the
/// bytes of a string, an escape included, are not looked at.
pub(super) fn nesting_exceeds(body: &[u8], limit: usize) -> bool {
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let mut depth: i64 = 0;
    let mut in_string = false;
    let mut escaped = false;
    for &c in body {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == b'\\' {
                escaped = true;
            } else if c == b'"' {
                in_string = false;
            }
            continue;
        }
        match c {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > limit {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// What the validator expects of a container it is inside.
#[derive(Clone, Copy)]
enum Open {
    Object,
    Array,
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r')
}

/// `rest` without its leading spaces.
fn skip_space(mut rest: &[u8]) -> &[u8] {
    while let [c, tail @ ..] = rest
        && is_space(*c)
    {
        rest = tail;
    }
    rest
}

/// `gjson.Valid` (`gjson.go:2434-2760`): RFC 8259, with any value at the top. The Go validator recurses; this one
/// keeps its containers in a `Vec`, so a body nested a million deep costs memory and no stack (D10).
///
/// The position is the rest of the body, never an index: every step takes a suffix of it, so a step cannot stand
/// still or go back, and a container is pushed only after the byte that opens it has been consumed.
pub(super) fn is_valid(body: &[u8]) -> bool {
    let mut stack: Vec<Open> = Vec::new();
    let mut rest = skip_space(body);
    loop {
        // A value starts at `rest`.
        let [c, tail @ ..] = rest else {
            return false;
        };
        match c {
            b'{' => {
                rest = skip_space(tail);
                if let [b'}', after @ ..] = rest {
                    rest = after;
                } else {
                    stack.push(Open::Object);
                    let Some(after) = member_name(rest) else {
                        return false;
                    };
                    rest = after;
                    continue;
                }
            }
            b'[' => {
                rest = skip_space(tail);
                if let [b']', after @ ..] = rest {
                    rest = after;
                } else {
                    stack.push(Open::Array);
                    continue;
                }
            }
            b'"' => {
                let Some(after) = string_end(tail) else {
                    return false;
                };
                rest = after;
            }
            b'-' | b'0'..=b'9' => {
                let Some(after) = number_end(rest) else {
                    return false;
                };
                rest = after;
            }
            b't' => {
                let Some(after) = rest.strip_prefix(b"true") else {
                    return false;
                };
                rest = after;
            }
            b'f' => {
                let Some(after) = rest.strip_prefix(b"false") else {
                    return false;
                };
                rest = after;
            }
            b'n' => {
                let Some(after) = rest.strip_prefix(b"null") else {
                    return false;
                };
                rest = after;
            }
            _ => return false,
        }
        // The value ended where `rest` starts; close the containers it ends.
        loop {
            rest = skip_space(rest);
            let (Some(open), [c, tail @ ..]) = (stack.last().copied(), rest) else {
                return stack.is_empty() && rest.is_empty();
            };
            match (open, c) {
                (Open::Object, b',') => {
                    let Some(after) = member_name(skip_space(tail)) else {
                        return false;
                    };
                    rest = after;
                    break;
                }
                (Open::Array, b',') => {
                    rest = skip_space(tail);
                    break;
                }
                (Open::Object, b'}') | (Open::Array, b']') => {
                    stack.pop();
                    rest = tail;
                }
                _ => return false,
            }
        }
    }
}

/// An object member's name and its `:`, with the space around them; what follows, where the value starts.
fn member_name(rest: &[u8]) -> Option<&[u8]> {
    let [b'"', content @ ..] = rest else {
        return None;
    };
    let [b':', after @ ..] = skip_space(string_end(content)?) else {
        return None;
    };
    Some(skip_space(after))
}

/// `validstring`: what follows the string whose content is at the head of `rest`.
fn string_end(mut rest: &[u8]) -> Option<&[u8]> {
    loop {
        let (&c, tail) = rest.split_first()?;
        rest = tail;
        match c {
            c if c < b' ' => return None,
            b'"' => return Some(rest),
            b'\\' => {
                let (&escape, tail) = rest.split_first()?;
                rest = tail;
                match escape {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                    b'u' => {
                        for _ in 0..4 {
                            let (digit, tail) = rest.split_first()?;
                            rest = tail;
                            if !digit.is_ascii_hexdigit() {
                                return None;
                            }
                        }
                    }
                    _ => return None,
                }
            }
            _ => {}
        }
    }
}

fn skip_digits(mut rest: &[u8]) -> &[u8] {
    while let [c, tail @ ..] = rest
        && c.is_ascii_digit()
    {
        rest = tail;
    }
    rest
}

/// `validnumber`: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`, from where it starts; what follows it.
fn number_end(rest: &[u8]) -> Option<&[u8]> {
    let rest = rest.strip_prefix(b"-").unwrap_or(rest);
    let mut rest = match rest {
        [b'0', tail @ ..] => tail,
        [b'1'..=b'9', ..] => skip_digits(rest),
        _ => return None,
    };
    if let [b'.', fraction @ ..] = rest {
        if !fraction.first()?.is_ascii_digit() {
            return None;
        }
        rest = skip_digits(fraction);
    }
    if let [b'e' | b'E', exponent @ ..] = rest {
        let exponent = match exponent {
            [b'+' | b'-', tail @ ..] => tail,
            _ => exponent,
        };
        if !exponent.first()?.is_ascii_digit() {
            return None;
        }
        rest = skip_digits(exponent);
    }
    Some(rest)
}
