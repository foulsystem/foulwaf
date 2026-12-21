//! The cases the parity tests do not compare yet: those whose request exercises a body processor change of Coraza
//! v3.9.0 that its M2.4 area has not ported (D118).
//!
//! A cause is told by what the request holds, never by how the two engines answer it: a case that holds none is
//! compared, so a regression on it still fails, and a case is parked whether or not it would differ. Each predicate
//! names its area and the change, and is a coarse reading of Coraza's condition: it may park a case the change does
//! not reach, never leave one it does. An area deletes its predicate, and the arms that call it, as it ports the
//! changes; the tests then compare every case again.

use super::{Case, LimitAction};

/// Why a parity test does not compare a case yet, `None` when it does.
pub(super) type Parked = fn(&Case) -> Option<&'static str>;

/// Every case is compared.
pub(super) fn none(_: &Case) -> Option<&'static str> {
    None
}

/// Any of the areas' causes, for the tests whose cases go to every processor.
pub(super) fn any(case: &Case) -> Option<&'static str> {
    xml(case).or_else(|| json(case)).or_else(|| multipart(case))
}

/// The value of the request's first `Content-Type`.
fn content_type(case: &Case) -> &[u8] {
    case.headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(b"content-type"))
        .map_or(&[], |(_, value)| value.as_slice())
}

/// The processor a rule of `coraza.conf-recommended` chooses by `Content-Type` (200000, 200001, 200006), after the
/// bytes their `^[^a-z]*` skips.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ByRule {
    Xml,
    Json,
}

fn by_rule(case: &Case) -> Option<ByRule> {
    let content_type = content_type(case).to_ascii_lowercase();
    let start = content_type
        .iter()
        .position(u8::is_ascii_lowercase)
        .unwrap_or(content_type.len());
    let media = &content_type[start..];
    let xml = [
        &b"application/xml"[..],
        b"application/soap+xml",
        b"text/xml",
    ];
    if xml.iter().any(|prefix| media.starts_with(prefix)) {
        return Some(ByRule::Xml);
    }
    let suffixed = media.strip_prefix(b"application/").is_some_and(|subtype| {
        let end = subtype
            .iter()
            .position(|byte| byte.is_ascii_whitespace() || matches!(byte, b';' | b','))
            .unwrap_or(subtype.len());
        contains(&subtype[..end], b"+json")
    });
    (media.starts_with(b"application/json") || suffixed).then_some(ByRule::Json)
}

/// The bytes the processor reads, and whether `SecRequestBodyLimit` cut them; `None` when the body is refused
/// unread.
fn processed(case: &Case) -> Option<(&[u8], bool)> {
    let limit = case.limit_or_default();
    if case.body.len() <= limit {
        return Some((&case.body, false));
    }
    match case.action {
        LimitAction::Reject => None,
        LimitAction::ProcessPartial => Some((&case.body[..limit], true)),
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    find(haystack, needle).is_some()
}

/// Area 5: a case the XML processor reads (rule 200000) whose body exercises a v3.9.0 change of it. Area 5 deletes
/// each cause as it ports it.
pub(super) fn xml(case: &Case) -> Option<&'static str> {
    if by_rule(case) != Some(ByRule::Xml) {
        return None;
    }
    let (body, cut) = processed(case)?;
    let shape = XmlShape::of(body);
    if shape.internal_subset {
        return Some("area 5 xml: a DOCTYPE with an internal subset is refused");
    }
    if shape.entity {
        return Some(
            "area 5 xml: an undeclared or unterminated entity reference is refused (52e925ca)",
        );
    }
    if shape.declaration {
        return Some("area 5 xml: an XML declaration is checked (603f158c)");
    }
    if !cut && shape.open {
        return Some(
            "area 5 xml: a document that ends before its root closes sets REQBODY_ERROR (289c4012)",
        );
    }
    if !shape.root || shape.text_outside || shape.directive {
        return Some("area 5 xml: a body that is no XML document sets REQBODY_ERROR");
    }
    if shape.depth > case.json_depth_limit.unwrap_or(1024) {
        return Some("area 5 xml: element nesting is bounded (ec88d02b)");
    }
    if shape.split_text {
        return Some("area 5 xml: text cut by markup is also given joined (7270216e)");
    }
    if shape.leading_break {
        return Some("area 5 xml: a leading line break is kept in a text value (ffcf51a1)");
    }
    if shape.attribute_space {
        return Some(
            "area 5 xml: an attribute value with white space is also given normalised (068897be)",
        );
    }
    if case.arguments_limit.is_some() || shape.values >= 1000 {
        return Some("area 5 xml: XML values count against SecArgumentsLimit (97009b7e)");
    }
    None
}

/// What a scan of a body finds that a v3.9.0 change of the XML processor reads. It follows the bounds of the
/// markup only as far as these need, and errs towards finding more.
#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent finding of the scan"
)]
struct XmlShape {
    /// A `<!` directive other than a `DOCTYPE`.
    directive: bool,
    /// Markup or an element still open at the end of the body.
    open: bool,
    root: bool,
    text_outside: bool,
    internal_subset: bool,
    /// A `&` that does not start `&lt;`, `&gt;`, `&amp;`, `&apos;`, `&quot;` or a character reference.
    entity: bool,
    declaration: bool,
    /// An element holds text in more than one piece.
    split_text: bool,
    leading_break: bool,
    attribute_space: bool,
    depth: usize,
    /// The attribute and text values.
    values: usize,
}

/// The elements `xml.HTMLAutoClose` closes without an end tag.
const AUTO_CLOSE: &[&[u8]] = &[
    b"basefont",
    b"br",
    b"area",
    b"link",
    b"img",
    b"param",
    b"hr",
    b"input",
    b"col",
    b"frame",
    b"isindex",
    b"base",
    b"meta",
];

impl XmlShape {
    fn of(body: &[u8]) -> Self {
        let mut shape = Self::default();
        // The pieces of text of each open element.
        let mut open: Vec<usize> = Vec::new();
        let mut rest = body;
        while !rest.is_empty() {
            let Some(at) = rest.iter().position(|&byte| byte == b'<') else {
                shape.text(rest, &mut open);
                break;
            };
            shape.text(&rest[..at], &mut open);
            rest = &rest[at..];
            let end = if rest.starts_with(b"<?") {
                if rest.starts_with(b"<?xml") {
                    shape.declaration = true;
                }
                find(rest, b"?>").map(|end| end + 2)
            } else if rest.starts_with(b"<!--") {
                find(rest, b"-->").map(|end| end + 3)
            } else if rest.starts_with(b"<![CDATA[") {
                let end = find(rest, b"]]>").map(|end| end + 3);
                if let Some(end) = end {
                    shape.piece(&rest[9..end - 3], &mut open);
                }
                end
            } else if rest.starts_with(b"<!") {
                let end = find(rest, b">").map(|end| end + 1);
                let directive = &rest[..end.unwrap_or(rest.len())];
                shape.internal_subset |= contains(directive, b"[");
                shape.directive |= !directive[2..].starts_with(b"DOCTYPE");
                end
            } else if rest.starts_with(b"</") {
                if open.pop().is_none() {
                    shape.text_outside = true;
                }
                find(rest, b">").map(|end| end + 1)
            } else {
                shape.start_tag(rest, &mut open)
            };
            let Some(end) = end else {
                shape.open = true;
                return shape;
            };
            rest = &rest[end..];
        }
        shape.open |= !open.is_empty();
        shape
    }

    /// A start tag at the front of `rest`: its length, `None` when it does not end.
    fn start_tag(&mut self, rest: &[u8], open: &mut Vec<usize>) -> Option<usize> {
        let mut quote = None;
        let mut end = None;
        for (at, &byte) in rest.iter().enumerate().skip(1) {
            match quote {
                Some(q) if byte == q => quote = None,
                Some(_) => {
                    if matches!(byte, b'\t' | b'\r' | b'\n') {
                        self.attribute_space = true;
                    }
                    if byte == b'&' {
                        self.entity |= !is_reference(&rest[at..]);
                    }
                }
                None if matches!(byte, b'"' | b'\'') => {
                    quote = Some(byte);
                    self.values += 1;
                }
                None if byte == b'>' => {
                    end = Some(at + 1);
                    break;
                }
                None => {}
            }
        }
        let end = end?;
        let name_end = rest
            .iter()
            .skip(1)
            .position(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'>'))
            .map_or(end, |at| at + 1);
        let name = rest[1..name_end].to_ascii_lowercase();
        if name.is_empty() {
            self.open = true;
        }
        if open.is_empty() && self.root {
            self.text_outside = true;
        }
        self.root = true;
        if let Some(parent) = open.last_mut() {
            *parent += 1;
        }
        // The decoder closes such an element when a next token comes; at the end of the body none does.
        let closed = rest[..end].ends_with(b"/>")
            || (AUTO_CLOSE.contains(&name.as_slice()) && rest.len() > end);
        if !closed {
            open.push(0);
            self.depth = self.depth.max(open.len());
        }
        Some(end)
    }

    /// Character data between two pieces of markup.
    fn text(&mut self, text: &[u8], open: &mut [usize]) {
        let mut at = 0;
        while let Some(found) = text[at..].iter().position(|&byte| byte == b'&') {
            at += found;
            self.entity |= !is_reference(&text[at..]);
            at += 1;
        }
        let trimmed = text.trim_ascii_start();
        if !trimmed.is_empty()
            && text[..text.len() - trimmed.len()]
                .iter()
                .any(|byte| matches!(byte, b'\r' | b'\n'))
        {
            self.leading_break = true;
        }
        self.piece(text, open);
    }

    /// A text value: character data or a CDATA section.
    fn piece(&mut self, text: &[u8], open: &mut [usize]) {
        if text.trim_ascii().is_empty() || text == "\u{feff}".as_bytes() {
            return;
        }
        self.values += 1;
        match open.last_mut() {
            Some(pieces) => {
                *pieces += 1;
                self.split_text |= *pieces > 1;
            }
            None => self.text_outside = true,
        }
    }
}

/// Whether `rest`, which starts with `&`, starts a predefined entity or a character reference.
fn is_reference(rest: &[u8]) -> bool {
    let Some(end) = rest.iter().position(|&byte| byte == b';') else {
        return false;
    };
    let name = &rest[1..end];
    match name {
        b"lt" | b"gt" | b"amp" | b"apos" | b"quot" => true,
        [b'#', b'x', hex @ ..] => !hex.is_empty() && hex.iter().all(u8::is_ascii_hexdigit),
        [b'#', digits @ ..] => !digits.is_empty() && digits.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

/// Area 6: a case the JSON processor reads (rules 200001 and 200006) whose body exercises a v3.9.0 change of it.
/// Area 6 deletes each cause as it ports it.
pub(super) fn json(case: &Case) -> Option<&'static str> {
    if by_rule(case) != Some(ByRule::Json) {
        return None;
    }
    let (body, _) = processed(case)?;
    if holds_empty_container(body) || open_nested(body) {
        return Some("area 6 json: the name of a member holding {} or [] is recorded (ce5c6e8a)");
    }
    let depth = nesting(body);
    if case.arguments_limit.is_some() || case.json_depth_limit.is_some_and(|limit| depth >= limit) {
        return Some(
            "area 6 json: the walk under SecArgumentsLimit and the depth limit (5bd94039, 974612a5)",
        );
    }
    if body.len() < 8192 && depth.saturating_mul(depth) > body.len().saturating_mul(8) {
        return Some("area 6 json: the flatten budget floor is 64 KiB (2c0e87a4)");
    }
    if matches!(
        read_json(body),
        JsonRead::Invalid | JsonRead::InEscapedString
    ) {
        return Some(
            "area 6 json: a body that is no JSON document, or ends in a string with an escape, is walked anew (5bd94039)",
        );
    }
    None
}

/// How far a body is a JSON document, read strictly as RFC 8259.
#[derive(PartialEq, Eq)]
enum JsonRead {
    /// A JSON document, or a prefix of one that ends outside a string with an escape.
    Document,
    /// A prefix of a JSON document that ends inside a string holding an escape.
    InEscapedString,
    /// Neither.
    Invalid,
}

/// What the reader expects next.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    Value,
    /// A value, or `]`: right after `[`.
    FirstValue,
    Key,
    /// A key, or `}`: right after `{`.
    FirstKey,
    Colon,
    /// `,` or the end of the container on top.
    Next,
    /// Nothing but white space: the document is complete.
    End,
}

fn read_json(body: &[u8]) -> JsonRead {
    let mut open = Vec::new();
    let mut want = Want::Value;
    let mut at = 0;
    while at < body.len() {
        let byte = body[at];
        if matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
            at += 1;
            continue;
        }
        let close = match byte {
            b']' => Some(b'['),
            b'}' => Some(b'{'),
            _ => None,
        };
        match (want, byte) {
            (Want::FirstValue | Want::FirstKey | Want::Next, _) if close.is_some() => {
                let fits = match want {
                    Want::FirstValue => byte == b']',
                    Want::FirstKey => byte == b'}',
                    _ => true,
                };
                if !fits || open.pop() != close {
                    return JsonRead::Invalid;
                }
                at += 1;
            }
            (Want::Next, b',') => {
                want = if open.last() == Some(&b'{') {
                    Want::Key
                } else {
                    Want::Value
                };
                at += 1;
                continue;
            }
            (Want::Colon, b':') => {
                want = Want::Value;
                at += 1;
                continue;
            }
            (Want::Key | Want::FirstKey, b'"') => {
                match string_end(body, at) {
                    Ok(end) => at = end,
                    Err(read) => return read,
                }
                want = Want::Colon;
                continue;
            }
            (Want::Value | Want::FirstValue, b'{' | b'[') => {
                open.push(byte);
                want = if byte == b'{' {
                    Want::FirstKey
                } else {
                    Want::FirstValue
                };
                at += 1;
                continue;
            }
            (Want::Value | Want::FirstValue, b'"') => match string_end(body, at) {
                Ok(end) => at = end,
                Err(read) => return read,
            },
            (Want::Value | Want::FirstValue, _) => {
                let end = body[at..]
                    .iter()
                    .position(|byte| !matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'+' | b'.' | b'E'))
                    .map_or(body.len(), |end| at + end);
                if !scalar(&body[at..end], end == body.len()) {
                    return JsonRead::Invalid;
                }
                at = end;
            }
            _ => return JsonRead::Invalid,
        }
        want = if open.is_empty() {
            Want::End
        } else {
            Want::Next
        };
    }
    JsonRead::Document
}

/// Where the string that starts at `at` ends, past its closing quote; or, when the body ends inside it, how it reads.
fn string_end(body: &[u8], at: usize) -> Result<usize, JsonRead> {
    let mut escaped = false;
    let mut at = at + 1;
    while let Some(&byte) = body.get(at) {
        match byte {
            b'"' => return Ok(at + 1),
            b'\\' => {
                escaped = true;
                let hex = match body.get(at + 1) {
                    None => break,
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => 0,
                    Some(b'u') => 4,
                    Some(_) => return Err(JsonRead::Invalid),
                };
                let digits = body.get(at + 2..).unwrap_or_default();
                let digits = &digits[..digits.len().min(hex)];
                if !digits.iter().all(u8::is_ascii_hexdigit) {
                    return Err(JsonRead::Invalid);
                }
                at += 2 + hex;
            }
            0..0x20 => return Err(JsonRead::Invalid),
            _ => at += 1,
        }
    }
    Err(if escaped {
        JsonRead::InEscapedString
    } else {
        JsonRead::Document
    })
}

/// Whether a literal or a number is one, or, at the end of the body, the start of one.
fn scalar(token: &[u8], at_end: bool) -> bool {
    if [&b"true"[..], b"false", b"null"]
        .iter()
        .any(|literal| token == *literal || (at_end && literal.starts_with(token)))
    {
        return true;
    }
    // -?(0|[1-9][0-9]*)(.[0-9]+)?([eE][+-]?[0-9]+)?, any prefix of it at the end.
    let mut rest = token.strip_prefix(b"-").unwrap_or(token);
    let digits = |rest: &[u8]| rest.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let integer = digits(rest);
    if integer == 0 || (integer > 1 && rest[0] == b'0') {
        return at_end && rest.is_empty();
    }
    rest = &rest[integer..];
    if let Some(fraction) = rest.strip_prefix(b".") {
        let count = digits(fraction);
        if count == 0 {
            return at_end && fraction.is_empty();
        }
        rest = &fraction[count..];
    }
    if let Some(exponent) = rest.strip_prefix(b"e").or_else(|| rest.strip_prefix(b"E")) {
        let exponent = exponent
            .strip_prefix(b"+")
            .or_else(|| exponent.strip_prefix(b"-"))
            .unwrap_or(exponent);
        let count = digits(exponent);
        if count == 0 {
            return at_end && exponent.is_empty();
        }
        rest = &exponent[count..];
    }
    rest.is_empty()
}

/// Whether an object or an array is empty: `{` or `[`, white space, then `}`, `]` or the end of the body.
fn holds_empty_container(body: &[u8]) -> bool {
    body.iter().enumerate().any(|(at, byte)| {
        matches!(byte, b'{' | b'[')
            && body[at + 1..]
                .iter()
                .find(|byte| !matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
                .is_none_or(|byte| matches!(byte, b'}' | b']'))
    })
}

/// Whether a container inside another is still open at the end of the body: the member holding it is recorded as
/// one holding `{}` or `[]` when the body ends before its first member does.
fn open_nested(body: &[u8]) -> bool {
    let (mut depth, mut string, mut escaped) = (0_usize, false, false);
    for &byte in body {
        if string {
            match byte {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => string = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => string = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth >= 2
}

/// How deep `{` and `[` nest, strings not skipped.
fn nesting(body: &[u8]) -> usize {
    let (mut depth, mut deepest) = (0_usize, 0);
    for byte in body {
        match byte {
            b'{' | b'[' => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    deepest
}

/// Area 7: a case the multipart processor reads whose request exercises a v3.9.0 change of it. Area 7 deletes each
/// cause as it ports it.
pub(super) fn multipart(case: &Case) -> Option<&'static str> {
    if by_rule(case).is_some() {
        return None;
    }
    // `TrimSpace` trims Unicode white space, a no-break space included.
    let content_type = String::from_utf8_lossy(content_type(case));
    let media = content_type.trim_start().as_bytes();
    let lower = media.to_ascii_lowercase();
    if lower.starts_with(b"multipart/mixed") {
        return Some("area 7 multipart: multipart/mixed is read as multipart (6d10bfef)");
    }
    if !lower.starts_with(b"multipart/form-data") {
        return None;
    }
    let (body, cut) = processed(case)?;
    let Some(boundary) = plain_boundary(media) else {
        return Some("area 7 multipart: the boundary parameter is checked (e9a948a4, bab619ac)");
    };
    if case.arguments_limit.is_some() {
        return Some("area 7 multipart: parts count against SecArgumentsLimit (b527337c)");
    }
    let delimiter = [b"--", boundary.as_slice()].concat();
    let close_at = closing_line(body, &delimiter);
    if close_at.is_none() && !cut && ends_in_headers(body, &delimiter) {
        return Some(
            "area 7 multipart: a body that ends in a part's headers, with no closing delimiter, is a strict error",
        );
    }
    let close_at = close_at.unwrap_or(body.len());
    if body.windows(2).any(|pair| {
        (pair[1] == b'\n' && pair[0] != b'\r') || (pair[0] == b'\r' && pair[1] != b'\n')
    }) || body.first() == Some(&b'\n')
        || body.last() == Some(&b'\r')
    {
        return Some("area 7 multipart: a line not ended by CRLF is a strict error (43a2ba3c)");
    }
    if outside_delimiters(body, &delimiter) {
        return Some(
            "area 7 multipart: text outside the delimiters, or a line read as one, is a strict error",
        );
    }
    if stray_delimiter(body, &delimiter, close_at) {
        return Some("area 7 multipart: boundary text inside a line is a strict error (84186a8f)");
    }
    let mut parts = 0;
    for at in delimiter_lines(&body[..close_at], &delimiter) {
        parts += 1;
        // The headers start on the line after the delimiter and end at the blank line, or at the end of the body.
        let headers = &body[at + delimiter.len()..];
        let headers = &headers[..find(headers, b"\r\n\r\n").unwrap_or(headers.len())];
        if let Some(cause) = part_headers(headers.get(2..).unwrap_or_default()) {
            return Some(cause);
        }
    }
    if parts >= 1000 {
        return Some("area 7 multipart: parts count against SecArgumentsLimit (b527337c)");
    }
    None
}

/// Where the closing delimiter line starts: the delimiter, `--`, then only spaces, tabs and CRs, as Coraza's
/// `closingDelimiterWatcher` reads it (`coraza v3.9.0:internal/bodyprocessors/multipart.go:1276-1325`).
fn closing_line(body: &[u8], delimiter: &[u8]) -> Option<usize> {
    let closing = [delimiter, b"--"].concat();
    let mut at = 0;
    for line in body.split(|&byte| byte == b'\n') {
        let end = line
            .iter()
            .rposition(|byte| !matches!(byte, b' ' | b'\t' | b'\r'))
            .map_or(0, |end| end + 1);
        if line[..end] == closing {
            return Some(at);
        }
        at += line.len() + 1;
    }
    None
}

/// The boundary of a `Content-Type` whose only parameter is one `boundary`, quoted or not; `None` for any other.
fn plain_boundary(media: &[u8]) -> Option<Vec<u8>> {
    let params = media.get(b"multipart/form-data".len()..)?;
    let params = params.strip_prefix(b";")?.trim_ascii_start();
    // Trailing spaces and tabs only: a trailing CR or LF fails Coraza's boundary checks.
    let end = params
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(0, |at| at + 1);
    let params = &params[..end];
    let (name, value) = params.split_at_checked(b"boundary=".len())?;
    if !name.eq_ignore_ascii_case(b"boundary=") {
        return None;
    }
    let value = match value.strip_prefix(b"\"") {
        Some(quoted) => quoted.strip_suffix(b"\"")?,
        None => value,
    };
    let plain = !value.is_empty()
        && value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b' '));
    plain.then(|| value.to_vec())
}

/// Whether `--boundary` appears anywhere but at the start of a delimiter line before the closing one.
fn stray_delimiter(body: &[u8], delimiter: &[u8], close_at: usize) -> bool {
    let mut at = 0;
    while let Some(found) = find(&body[at..], delimiter) {
        let start = at + found;
        let line_start = start == 0 || body[..start].ends_with(b"\r\n");
        let after = &body[start + delimiter.len()..];
        // A delimiter the body ends in is cut, not stray.
        let ends = after.is_empty()
            || after.starts_with(b"\r\n")
            || (start == close_at && after.starts_with(b"--"));
        if start > close_at || !line_start || !ends {
            return true;
        }
        at = start + delimiter.len();
    }
    false
}

/// What makes one part's header block strict under v3.9.0, `None` for a block of plain lines.
fn part_headers(block: &[u8]) -> Option<&'static str> {
    let mut names: Vec<Vec<u8>> = Vec::new();
    for line in block.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.starts_with(b" ") || line.starts_with(b"\t") {
            return Some(
                "area 7 multipart: a folded part header line is a strict error (076ec372)",
            );
        }
        if line.len() + 2 >= 4096 {
            return Some("area 7 multipart: a long part header line is a strict error (fa032167)");
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            return Some("area 7 multipart: a part header line with no name is a strict error");
        };
        let name = line[..colon].to_ascii_lowercase();
        let value = line[colon + 1..].trim_ascii();
        if name.contains(&b' ') || name.contains(&b'\t') {
            return Some("area 7 multipart: a part header name with a space is refused (d11adfe0)");
        }
        if name == b"content-transfer-encoding" {
            return Some(
                "area 7 multipart: a Content-Transfer-Encoding part header is a strict error",
            );
        }
        if names.contains(&name) {
            return Some("area 7 multipart: a repeated part header is a strict error");
        }
        let lower = value.to_ascii_lowercase();
        if contains(&lower, b"multipart/") && contains(&lower, b"boundary") {
            return Some("area 7 multipart: a nested multipart part is a strict error");
        }
        if name == b"content-disposition" {
            if contains(&lower, b"filename") {
                return Some("area 7 multipart: FILES is keyed by the field name (83390772)");
            }
            if !plain_disposition(value) {
                return Some(
                    "area 7 multipart: Content-Disposition parameters are read as net/http reads them (28458f5d, \
                     5af46c07, 3447bf6f, bf45e6e4)",
                );
            }
        }
        names.push(name);
    }
    None
}

/// Whether a `Content-Disposition` is `form-data; name="…"`, the name quoted with no `"`, `\` or `'` in it.
fn plain_disposition(value: &[u8]) -> bool {
    let Some(rest) = value.strip_prefix(b"form-data;") else {
        return false;
    };
    let rest = rest.strip_prefix(b" ").unwrap_or(rest);
    rest.strip_prefix(b"name=\"")
        .and_then(|name| name.strip_suffix(b"\""))
        .is_some_and(|name| !name.iter().any(|byte| matches!(byte, b'"' | b'\\' | b'\'')))
}

/// Whether the body ends after a delimiter line and before the blank line that ends that part's headers.
fn ends_in_headers(body: &[u8], delimiter: &[u8]) -> bool {
    delimiter_lines(body, delimiter)
        .next_back()
        .is_some_and(|at| !contains(&body[at + delimiter.len()..], b"\r\n\r\n"))
}

/// Where each line that is `delimiter` and CRLF starts.
fn delimiter_lines(body: &[u8], delimiter: &[u8]) -> impl DoubleEndedIterator<Item = usize> {
    let line = [delimiter, b"\r\n"].concat();
    (0..body.len()).filter(move |&at| {
        body[at..].starts_with(&line) && (at == 0 || body[..at].ends_with(b"\r\n"))
    })
}

/// Whether Coraza's `delimiterScanner` flags the body
/// (`coraza v3.9.0:internal/bodyprocessors/multipart_delimiter_scanner.go:56-122`): a non-blank line before the first delimiter line or
/// after the closing one, a delimiter line after the closing one, a line that is the delimiter once trimmed but no
/// delimiter line, or a part ended by a bare LF in a body whose first delimiter line ends in CRLF.
fn outside_delimiters(body: &[u8], delimiter: &[u8]) -> bool {
    let closing = [delimiter, b"--"].concat();
    let (mut started, mut closed, mut crlf, mut previous_bare_lf) = (false, false, false, false);
    let mut lines = body.split(|&byte| byte == b'\n').peekable();
    while let Some(raw) = lines.next() {
        let terminated = lines.peek().is_some();
        if !terminated && raw.is_empty() {
            break;
        }
        let cr = raw.last() == Some(&b'\r');
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        let previous = previous_bare_lf;
        previous_bare_lf = terminated && !cr;
        let rest = line.strip_prefix(delimiter);
        let rest = rest.map(|rest| {
            rest.strip_prefix(b"--")
                .map_or((rest, false), |rest| (rest, true))
        });
        match rest {
            Some((rest, last)) if rest.iter().all(|byte| matches!(byte, b' ' | b'\t')) => {
                if closed || (started && crlf && previous) {
                    return true;
                }
                if !started {
                    started = true;
                    crlf = cr;
                }
                closed |= last;
            }
            _ => {
                let stripped = line.trim_ascii();
                if stripped == delimiter
                    || stripped == closing.as_slice()
                    || ((!started || closed) && !stripped.is_empty())
                {
                    return true;
                }
            }
        }
    }
    false
}
