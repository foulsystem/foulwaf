//! The two checks Coraza runs over the whole body after the walk: the nesting count and `gjson.Valid` (`coraza
//! 4e7f9751:internal/bodyprocessors/json.go:164-215`).

/// `jsonNestingExceedsLimit` (`json.go:185-215`): whether the body ever opens more than `limit` containers at once.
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

fn skip_space(body: &[u8], mut i: usize) -> usize {
    while body.get(i).copied().is_some_and(is_space) {
        i = i.saturating_add(1);
    }
    i
}

/// `gjson.Valid` (`gjson.go:2434-2760`): RFC 8259, with any value at the top. The Go validator recurses; this one
/// keeps its containers in a `Vec`, so a body nested a million deep costs memory and no stack (D10).
pub(super) fn is_valid(body: &[u8]) -> bool {
    let mut stack: Vec<Open> = Vec::new();
    let mut i = skip_space(body, 0);
    loop {
        // A value starts at `i`.
        let Some(&c) = body.get(i) else {
            return false;
        };
        match c {
            b'{' => {
                i = skip_space(body, i.saturating_add(1));
                if body.get(i) == Some(&b'}') {
                    i = i.saturating_add(1);
                } else {
                    stack.push(Open::Object);
                    match member_name(body, i) {
                        Some(end) => i = end,
                        None => return false,
                    }
                    continue;
                }
            }
            b'[' => {
                i = skip_space(body, i.saturating_add(1));
                if body.get(i) == Some(&b']') {
                    i = i.saturating_add(1);
                } else {
                    stack.push(Open::Array);
                    continue;
                }
            }
            b'"' => match string_end(body, i.saturating_add(1)) {
                Some(end) => i = end,
                None => return false,
            },
            b'-' | b'0'..=b'9' => match number_end(body, i) {
                Some(end) => i = end,
                None => return false,
            },
            b't' => match literal_end(body, i, b"true") {
                Some(end) => i = end,
                None => return false,
            },
            b'f' => match literal_end(body, i, b"false") {
                Some(end) => i = end,
                None => return false,
            },
            b'n' => match literal_end(body, i, b"null") {
                Some(end) => i = end,
                None => return false,
            },
            _ => return false,
        }
        // The value ended at `i`; close the containers it ends.
        loop {
            i = skip_space(body, i);
            let (Some(open), Some(&c)) = (stack.last().copied(), body.get(i)) else {
                return stack.is_empty() && i >= body.len();
            };
            match (open, c) {
                (Open::Object, b',') => {
                    match member_name(body, skip_space(body, i.saturating_add(1))) {
                        Some(end) => i = end,
                        None => return false,
                    }
                    break;
                }
                (Open::Array, b',') => {
                    i = skip_space(body, i.saturating_add(1));
                    break;
                }
                (Open::Object, b'}') | (Open::Array, b']') => {
                    stack.pop();
                    i = i.saturating_add(1);
                }
                _ => return false,
            }
        }
    }
}

/// An object member's name and its `:`, with the space around them; the index where the value starts.
fn member_name(body: &[u8], i: usize) -> Option<usize> {
    if body.get(i) != Some(&b'"') {
        return None;
    }
    let end = skip_space(body, string_end(body, i.saturating_add(1))?);
    (body.get(end) == Some(&b':')).then(|| skip_space(body, end.saturating_add(1)))
}

/// `validstring`: the index after the string whose content starts at `i`.
fn string_end(body: &[u8], mut i: usize) -> Option<usize> {
    loop {
        match *body.get(i)? {
            c if c < b' ' => return None,
            b'"' => return Some(i.saturating_add(1)),
            b'\\' => {
                i = i.saturating_add(1);
                match *body.get(i)? {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                    b'u' => {
                        for _ in 0..4 {
                            i = i.saturating_add(1);
                            if !body.get(i)?.is_ascii_hexdigit() {
                                return None;
                            }
                        }
                    }
                    _ => return None,
                }
            }
            _ => {}
        }
        i = i.saturating_add(1);
    }
}

fn skip_digits(body: &[u8], mut i: usize) -> usize {
    while body.get(i).is_some_and(u8::is_ascii_digit) {
        i = i.saturating_add(1);
    }
    i
}

/// `validnumber`: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`, from the index where it starts.
fn number_end(body: &[u8], mut i: usize) -> Option<usize> {
    if body.get(i) == Some(&b'-') {
        i = i.saturating_add(1);
    }
    match body.get(i)? {
        b'0' => i = i.saturating_add(1),
        b'1'..=b'9' => i = skip_digits(body, i),
        _ => return None,
    }
    if body.get(i) == Some(&b'.') {
        i = i.saturating_add(1);
        if !body.get(i)?.is_ascii_digit() {
            return None;
        }
        i = skip_digits(body, i);
    }
    if matches!(body.get(i), Some(b'e' | b'E')) {
        i = i.saturating_add(1);
        if matches!(body.get(i), Some(b'+' | b'-')) {
            i = i.saturating_add(1);
        }
        if !body.get(i)?.is_ascii_digit() {
            return None;
        }
        i = skip_digits(body, i);
    }
    Some(i)
}

fn literal_end(body: &[u8], i: usize, literal: &[u8]) -> Option<usize> {
    let end = i.saturating_add(literal.len());
    (body.get(i..end) == Some(literal)).then_some(end)
}
