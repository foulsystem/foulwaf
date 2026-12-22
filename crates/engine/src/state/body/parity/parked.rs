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
    xml(case)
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
