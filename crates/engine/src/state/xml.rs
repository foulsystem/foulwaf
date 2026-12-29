// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `xml` body processor: the text and the attribute values of a request body (D43, D65, D126).
//!
//! It is a port of `readXMLCut` and `decodeXML` of Coraza (`coraza v3.9.0:internal/bodyprocessors/xml.go:56-458`)
//! over a port of the decoder of Go's `encoding/xml` that Coraza configures (go1.26.1 `src/encoding/xml/xml.go`):
//! `Strict = false`, `AutoClose = HTMLAutoClose`, `Entity = HTMLEntity` and no `CharsetReader`. A parser that reads
//! a document otherwise than the one Coraza reads is an evasion (D43), and Go's decoder is lenient where a conforming
//! one is not, so the port keeps the decoder's quirks instead of mapping onto another parser:
//!
//! - an attribute without a value is its own name (`<input disabled>`), and one with no quotes ends at the first
//!   byte that is no letter, digit, `_`, `:` or `-`;
//! - an end tag that does not match the open element closes it anyway, and the next token then closes the one it
//!   names; the elements of [`tables::AUTO_CLOSE`] (`br`, `img`, ...) close themselves at the next token;
//! - a reference that is no `lt`, `gt`, `amp`, `apos`, `quot` or HTML name, or is malformed, stays as written;
//! - `<!DOCTYPE ...>` and `<!ENTITY ...>` are read and skipped, **never interpreted**: no entity is ever defined,
//!   so no document expands into more than it holds (billion laughs, quadratic blowup) and no external one is read.
//!
//! # What is read
//!
//! [`read`] gives, in the order of the document:
//!
//! - **attributes** (`XML://@*`): the value of every attribute of every start tag, those with an empty value too;
//!   then, when a value holds a tab, CR or LF, the values that differ once each of them, and each CRLF, is one
//!   space, as an XML parser normalises them (`xml.go:76-91`, `:94-120`);
//! - **content** (`XML:/*`): every run of text (a text node, a CDATA section, the part between two tags, comments
//!   or processing instructions) with the white space around it trimmed, unless nothing is left; and, where the
//!   reader of the body sees the text otherwise, that text too ([`Walk::flush`], [`Walk::close`]).
//!
//! The names of the elements and of the attributes are read and never kept: Coraza keeps neither.
//!
//! # Failure
//!
//! A malformed document fails the whole read with the message of Go's decoder, as Coraza passes it on: no attribute
//! and no content is kept, and `REQBODY_ERROR` is 1. The message is Go's, byte for byte, but for the `%q` of a
//! version or an encoding, which approximates `strconv.Quote` ([`quote`]). Coraza refuses more than the decoder
//! does: a `DOCTYPE` with an internal subset, a reference that XML does not declare, an XML declaration that is
//! malformed or names an encoding other than UTF-8, and nesting deeper than `SecRequestBodyJsonDepthLimit`.
//!
//! A body with no root element, or with text outside it, is no document ([`Ending::NotDocument`]): what was read
//! is kept, and it fails all the same.
//!
//! # A cut body
//!
//! A document that ends inside a token, or with an element open (`unexpected EOF`), or inside a reference, is
//! tolerated only when the body was cut ([`Cut`]): what was read before it is kept, and what the token held is not.
//! Two failures a body the integration cut (D35) can cause are ones Coraza does not tolerate: the end of a CDATA
//! section that never came, and a UTF-8 sequence cut in two at the end of the text. For such a body [`read`] treats
//! them as the end of the document too; any other failure is a property of the prefix.
//!
//! # Cost
//!
//! The values are bounded by `SecArgumentsLimit`, attributes and text counted together: past it the read ends
//! ([`Ending::Truncated`]). A start tag is cut where it begins one attribute too many ([`Guard`]), since the decoder
//! builds the whole list of a tag before it returns the tag. The walk is a loop over a pull of tokens, with a stack
//! of open elements; no recursion, so no body makes it overflow (D10), and the stack is bounded by the depth limit.

mod tables;
#[cfg(test)]
mod tests;

use std::fmt::Write as _;
use std::num::NonZeroUsize;

use super::gostr::quote;

use self::tables::{AUTO_CLOSE, FIRST, HTML_ENTITY, SECOND};
use crate::deadline::Deadline;

/// How the body came to [`read`] (`cutByLimit`, `xml.go:26-30`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cut {
    /// `INBOUND_DATA_ERROR` is 0: the document must end where the body does.
    Whole,
    /// `INBOUND_DATA_ERROR` is 1, as `SecRequestBodyLimit` sets it under `ProcessPartial`: an end that comes too
    /// soon ends the read.
    Limit,
    /// The integration cut the body (D35): as [`Cut::Limit`], and the end of the body inside a CDATA section or a
    /// UTF-8 sequence ends the read too.
    Integration,
}

/// The bounds of [`read`] (`RequestBodyRecursionLimit` and `ArgumentLimit`, `coraza v3.9.0:internal/corazawaf/
/// transaction.go:1444-1445`).
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// `SecRequestBodyJsonDepthLimit`: the elements open at once.
    pub(crate) depth: NonZeroUsize,
    /// `SecArgumentsLimit`: the attribute values and the text values together.
    pub(crate) values: NonZeroUsize,
}

/// How a read that did not fail ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Ending {
    /// The body was read to its end, or to where [`Cut`] lets it end.
    #[default]
    Complete,
    /// The body holds more values than [`Limits::values`]: those past it are dropped, and the rest of the body is not
    /// read, nor checked (`ARGUMENTS_LIMIT_REACHED`).
    Truncated,
    /// The body has no root element, or text outside it: what was read is kept, and the body fails with
    /// `body is not an XML document` (`errNotXMLDocument`, `xml.go:24`, `:454-456`).
    NotDocument,
}

/// What [`read`] found in a document that did not fail.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Parsed {
    /// `XML://@*`.
    pub(crate) attributes: Vec<Vec<u8>>,
    /// `XML:/*`.
    pub(crate) content: Vec<Vec<u8>>,
    pub(crate) ending: Ending,
}

/// Why a document is rejected: the message of Go's decoder, or of Coraza's checks.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Error {
    /// The message as `Error()` of Go's error gives it (`XML syntax error on line 3: unexpected end element </b>`).
    /// Bytes, not text: a name in it may hold what is no UTF-8.
    pub(crate) message: Vec<u8>,
}

impl Error {
    fn new(parts: &[&[u8]]) -> Self {
        Self {
            message: parts.concat(),
        }
    }
}

/// `readXMLCut` (`xml.go:56-92`): the attributes and the content of `body`. The read ends once `deadline` passed
/// (D85), with what it read so far, which the caller drops; each token is a step.
///
/// # Errors
///
/// [`Error`] when the decoder or Coraza's checks reject the document.
pub(crate) fn read(
    body: &[u8],
    cut: Cut,
    limits: Limits,
    deadline: &mut Deadline,
) -> Result<Parsed, Error> {
    let mut parsed = decode(body, cut, limits.depth, Some(limits.values), deadline)?;
    // The caller drops a stopped read: the checks of the whole body would only spend the time the deadline saves.
    if deadline.passed() {
        return Ok(parsed);
    }
    if parsed.ending != Ending::Complete {
        return Ok(parsed);
    }
    check_references(body, cut != Cut::Whole)?;
    let breaks = |value: &Vec<u8>| {
        value
            .iter()
            .any(|byte| matches!(byte, b'\t' | b'\r' | b'\n'))
    };
    if !parsed.attributes.iter().any(breaks) {
        return Ok(parsed);
    }
    // Without a limit, and with the shape of the first read, white space being all that differs: the second read
    // ends as the first did, and only its attributes count.
    let normalized = decode(&normalize_space(body), cut, limits.depth, None, deadline)?;
    for (index, value) in normalized.attributes.into_iter().enumerate() {
        // `index` is past the values added here: there are as many normalised ones as read ones.
        if parsed.attributes.get(index) == Some(&value) {
            continue;
        }
        if parsed.attributes.len().saturating_add(parsed.content.len()) >= limits.values.get() {
            parsed.ending = Ending::Truncated;
            return Ok(parsed);
        }
        parsed.attributes.push(value);
    }
    Ok(parsed)
}

/// `normalizeSpaceReader` (`xml.go:94-120`): each tab, CR, LF and CRLF of `body` is one space.
fn normalize_space(body: &[u8]) -> Vec<u8> {
    let mut normalized = Vec::with_capacity(body.len());
    let mut after_cr = false;
    for &byte in body {
        let skip = byte == b'\n' && after_cr;
        after_cr = byte == b'\r';
        if !skip {
            normalized.push(if matches!(byte, b'\t' | b'\r' | b'\n') {
                b' '
            } else {
                byte
            });
        }
    }
    normalized
}

/// `checkXMLRefs` (`xml.go:489-533`): every `&` outside comments, CDATA sections, processing instructions and
/// declarations starts a reference XML declares; one that does not end is accepted only when the body was `cut`.
fn check_references(body: &[u8], cut: bool) -> Result<(), Error> {
    let mut at = 0_usize;
    while let Some(rest) = body.get(at..).filter(|rest| !rest.is_empty()) {
        at = at.saturating_add(1);
        if rest.starts_with(b"&") {
            let Some(end) = rest.iter().position(|&byte| byte == b';') else {
                return if cut {
                    Ok(())
                } else {
                    Err(Error::new(&[b"xml: unterminated entity reference"]))
                };
            };
            if !declared(rest.get(1..end).unwrap_or_default()) {
                return Err(Error::new(&[b"xml: undeclared entity reference"]));
            }
            at = at.saturating_add(end);
            continue;
        }
        let end: &[u8] = if rest.starts_with(b"<!--") {
            b"-->"
        } else if rest.starts_with(b"<![CDATA[") {
            b"]]>"
        } else if rest.starts_with(b"<?") {
            b"?>"
        } else if rest.starts_with(b"<!") {
            b">"
        } else {
            continue;
        };
        // The end is looked for from the byte after `<`: `<!-->` is a whole comment.
        let Some(found) = find(rest.get(1..).unwrap_or_default(), end) else {
            return Ok(());
        };
        at = at.saturating_add(found).saturating_add(end.len());
    }
    Ok(())
}

/// `declaredXMLRef` (`xml.go:535-549`): the five references XML predefines, and the character references.
fn declared(name: &[u8]) -> bool {
    match name {
        b"lt" | b"gt" | b"amp" | b"apos" | b"quot" => true,
        [b'#', b'x', hex @ ..] => !hex.is_empty() && hex.iter().all(u8::is_ascii_hexdigit),
        [b'#', digits @ ..] => !digits.is_empty() && digits.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

/// `bytes.Index`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The white space `checkXMLDecl` skips.
fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// `checkXMLDecl` (`xml.go:460-487`): the `name="value"` pairs of an XML declaration, white space allowed around
/// `=`, and an encoding that is UTF-8.
fn check_declaration(mut declaration: &[u8]) -> Result<(), Error> {
    let malformed = || Error::new(&[b"xml: malformed XML declaration"]);
    loop {
        let start = declaration.iter().position(|&byte| !is_blank(byte));
        let Some(rest) = start.and_then(|start| declaration.get(start..)) else {
            return Ok(());
        };
        let mut pair = rest.splitn(2, |&byte| byte == b'=');
        let name = pair.next().unwrap_or_default();
        let value = pair.next().ok_or_else(malformed)?;
        let name = name
            .iter()
            .rposition(|&byte| !is_blank(byte))
            .and_then(|last| name.get(..=last))
            .unwrap_or_default();
        let value = value
            .iter()
            .position(|&byte| !is_blank(byte))
            .and_then(|first| value.get(first..))
            .unwrap_or_default();
        let Some((&quote_byte, quoted)) = value
            .split_first()
            .filter(|&(&quote_byte, _)| quote_byte == b'"' || quote_byte == b'\'')
        else {
            return Err(malformed());
        };
        if name.iter().any(|&byte| is_blank(byte)) {
            return Err(malformed());
        }
        let mut quoted = quoted.splitn(2, |&byte| byte == quote_byte);
        let value = quoted.next().unwrap_or_default();
        declaration = quoted.next().ok_or_else(malformed)?;
        if name == b"encoding" && !value.eq_ignore_ascii_case(b"utf-8") {
            return Err(Error::new(&[
                b"xml: unsupported XML encoding ",
                &quote(value),
                b", only UTF-8 is supported",
            ]));
        }
    }
}

/// `decodeXML` (`xml.go:312-458`): one read of `body`, keeping at most `limit` values, attributes and text
/// together; `None` keeps them all, and lets the decoder read every start tag whole.
fn decode(
    body: &[u8],
    cut: Cut,
    depth: NonZeroUsize,
    limit: Option<NonZeroUsize>,
    deadline: &mut Deadline,
) -> Result<Parsed, Error> {
    let mut walk = Walk::new(body, depth, limit);
    while !walk.truncated && !deadline.step(1) {
        let room = limit.map(|limit| limit.get().saturating_sub(walk.values()));
        walk.decoder.begin(room);
        // Coraza also ends the read when the guard ended the input and the decoder returns no token (`:372-376`).
        // The guard ends it only between two attributes, where `>` closes the tag, and that tag holds one value more
        // than the room: the walk is truncated before the decoder reads again, so the check is left out.
        let token = match walk.decoder.token() {
            Ok(token) => token,
            Err(Halt::End) => return walk.finish(),
            Err(Halt::Fault(fault)) => match fault.kind {
                Kind::UnexpectedEof if cut != Cut::Whole => return walk.finish(),
                Kind::Cut if cut == Cut::Integration => return walk.finish(),
                Kind::UnexpectedEof | Kind::Cut | Kind::Other => {
                    return Err(Error {
                        message: fault.message,
                    });
                }
            },
        };
        walk.take(token)?;
    }
    walk.end()
}

/// The text directly inside an open element (`ownText`, `xml.go:325-332`). Coraza also counts the texts that hold
/// more than white space, and joins only past one (`pieces`, `:407`): `tight` implies two, the texts on either side
/// of the cut, so the count is left out.
#[derive(Debug, Default)]
struct Own {
    joined: Vec<u8>,
    /// Markup cut the text with no white space on either side.
    tight: bool,
    ends_space: bool,
    after_text: bool,
}

/// The state of `decodeXML` around the decoder.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one of the variables of `decodeXML`"
)]
struct Walk<'body> {
    decoder: Decoder<'body>,
    depth: NonZeroUsize,
    limit: Option<NonZeroUsize>,
    attributes: Vec<Vec<u8>>,
    content: Vec<Vec<u8>>,
    /// A value was dropped for the limit (`room`, `xml.go:318-324`).
    truncated: bool,
    open: Vec<Own>,
    /// The texts since the last start or end tag (`text`), and how many (`tokens`).
    text: Vec<u8>,
    texts: usize,
    root: bool,
    outside: bool,
    /// A directive held `[`: a `DOCTYPE` with an internal subset (`xml.go:442-447`).
    subset: bool,
}

impl<'body> Walk<'body> {
    fn new(body: &'body [u8], depth: NonZeroUsize, limit: Option<NonZeroUsize>) -> Self {
        Self {
            decoder: Decoder::new(body),
            depth,
            limit,
            attributes: Vec::new(),
            content: Vec::new(),
            truncated: false,
            open: Vec::new(),
            text: Vec::new(),
            texts: 0,
            root: false,
            outside: false,
            subset: false,
        }
    }

    fn values(&self) -> usize {
        self.attributes.len().saturating_add(self.content.len())
    }

    /// `room`: whether one more value can be kept; once not, the read is truncated.
    fn room(&mut self) -> bool {
        if self.limit.is_some_and(|limit| self.values() >= limit.get()) {
            self.truncated = true;
        }
        !self.truncated
    }

    /// The `switch` of `decodeXML` on a token (`xml.go:383-448`).
    fn take(&mut self, token: Token) -> Result<(), Error> {
        match token {
            Token::Declaration { start, end } => {
                check_declaration(self.decoder.input.get(start..end).unwrap_or_default())?;
            }
            Token::Start { attributes, .. } => {
                self.flush();
                self.root = true;
                self.open.push(Own::default());
                if self.open.len() > self.depth.get() {
                    return Err(Error::new(&[
                        b"max recursion reached while reading xml object",
                    ]));
                }
                for value in attributes {
                    if !self.room() {
                        break;
                    }
                    self.attributes.push(value);
                }
            }
            Token::End(_) => {
                self.flush();
                self.close();
            }
            Token::Text(text) => self.character_data(&text),
            Token::Directive { subset } => self.subset |= subset,
            Token::Other => {}
        }
        Ok(())
    }

    /// `flushText` (`xml.go:350-363`): a text cut by comments, CDATA sections or processing instructions is also
    /// given joined, and so is one with a line break in front, which the trimmed value drops and the reader of the
    /// body may take as a command separator; trimmed at the end only, and once.
    fn flush(&mut self) {
        let mut text = std::mem::take(&mut self.text);
        // Every text is UTF-8: the decoder checked it.
        let joined = std::str::from_utf8(&text)
            .unwrap_or_default()
            .trim_end_matches(char::is_whitespace);
        let leading_break = joined
            .chars()
            .take_while(|c| c.is_whitespace())
            .any(|c| matches!(c, '\r' | '\n'));
        if !joined.is_empty()
            && (self.texts > 1 || leading_break)
            && self.content.last().map(Vec::as_slice) != Some(joined.as_bytes())
            && self.room()
        {
            self.content.push(joined.as_bytes().to_vec());
        }
        text.clear();
        self.text = text;
        self.texts = 0;
    }

    /// An end tag closes the element on top (`xml.go:404-414`): a text of its own that markup cut with no white
    /// space on either side, so that the value a reader of the body sees joins the pieces, is also given joined.
    fn close(&mut self) {
        let Some(own) = self.open.pop() else {
            return;
        };
        if own.tight {
            let joined = trim(&own.joined);
            if self.content.last().map(Vec::as_slice) != Some(joined) && self.room() {
                self.content.push(joined.to_vec());
            }
        }
    }

    /// Character data or a CDATA section (`xml.go:415-441`).
    fn character_data(&mut self, text: &[u8]) {
        self.text.extend_from_slice(text);
        self.texts = self.texts.saturating_add(1);
        let trimmed = trim(text);
        if !trimmed.is_empty() {
            if self.room() {
                self.content.push(trimmed.to_vec());
            }
            if self.open.is_empty() && trimmed != "\u{feff}".as_bytes() {
                self.outside = true;
            }
        }
        if let Some(own) = self.open.last_mut() {
            let characters = std::str::from_utf8(text).unwrap_or_default();
            if let (Some(first), Some(last)) =
                (characters.chars().next(), characters.chars().next_back())
            {
                if own.after_text && !own.ends_space && !first.is_whitespace() {
                    own.tight = true;
                }
                own.ends_space = last.is_whitespace();
                own.after_text = true;
            }
            own.joined.extend_from_slice(text);
        }
    }

    /// The input ended, or ends here: the last text is flushed (`xml.go:450`).
    fn finish(mut self) -> Result<Parsed, Error> {
        self.flush();
        self.end()
    }

    /// What `decodeXML` returns (`xml.go:451-457`).
    fn end(self) -> Result<Parsed, Error> {
        if self.subset {
            return Err(Error::new(&[
                b"xml: DOCTYPE with an internal subset is not supported",
            ]));
        }
        let ending = if self.truncated {
            Ending::Truncated
        } else if !self.root || self.outside {
            Ending::NotDocument
        } else {
            Ending::Complete
        };
        Ok(Parsed {
            attributes: self.attributes,
            content: self.content,
            ending,
        })
    }
}

/// `startTagGuard` (`xml.go:122-310`): ends the input inside a start tag that begins one attribute more than the
/// values the walk can still keep, plus one to tell it the limit is passed. It follows the decoder's reading of a
/// start tag in non-strict mode, and only in a token that starts there.
#[derive(Clone, Copy, Debug)]
struct Guard {
    tag: Tag,
    /// The attributes begun in the current start tag.
    begun: usize,
    /// The values the walk can still keep.
    room: usize,
}

/// Where the guard is in a start tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tag {
    /// Not in a start tag.
    None,
    /// The next byte is the first of a token.
    First,
    /// After `<`.
    Second,
    Name,
    /// Where an attribute, `/` or `>` may follow.
    Between,
    AttributeName,
    /// After an attribute name: `=` or the next attribute.
    AfterName,
    /// After `=`: a quoted or an unquoted value.
    AfterEquals,
    Quoted(u8),
    Unquoted,
}

impl Guard {
    /// `overflows` (`xml.go:228-299`): follows `byte` through the start tag; whether it begins an attribute past
    /// `room + 1`.
    fn overflows(&mut self, byte: u8) -> bool {
        loop {
            match self.tag {
                Tag::None => return false,
                Tag::First => {
                    self.tag = if byte == b'<' { Tag::Second } else { Tag::None };
                    return false;
                }
                Tag::Second => {
                    if matches!(byte, b'/' | b'?' | b'!') {
                        self.tag = Tag::None;
                        return false;
                    }
                    self.tag = Tag::Name;
                }
                Tag::Name => {
                    if is_guard_name_byte(byte) {
                        return false;
                    }
                    self.tag = Tag::Between;
                }
                Tag::Between => {
                    if byte == b'>' {
                        self.tag = Tag::None;
                    } else if is_guard_name_byte(byte) {
                        if self.begun > self.room {
                            return true;
                        }
                        self.begun = self.begun.saturating_add(1);
                        self.tag = Tag::AttributeName;
                    }
                    return false;
                }
                Tag::AttributeName => {
                    if is_guard_name_byte(byte) {
                        return false;
                    }
                    self.tag = Tag::AfterName;
                }
                Tag::AfterName => {
                    if is_blank(byte) {
                        return false;
                    }
                    if byte == b'=' {
                        self.tag = Tag::AfterEquals;
                        return false;
                    }
                    self.tag = Tag::Between;
                }
                Tag::AfterEquals => {
                    if is_blank(byte) {
                        return false;
                    }
                    if byte == b'"' || byte == b'\'' {
                        self.tag = Tag::Quoted(byte);
                        return false;
                    }
                    self.tag = Tag::Unquoted;
                }
                Tag::Quoted(quote) => {
                    if byte == quote {
                        self.tag = Tag::Between;
                    }
                    return false;
                }
                Tag::Unquoted => {
                    // The bytes the decoder takes into an unquoted value.
                    if byte != b'.' && byte.is_ascii() && is_guard_name_byte(byte) {
                        return false;
                    }
                    self.tag = Tag::Between;
                }
            }
        }
    }
}

/// `isXMLNameByte` (`xml.go:301-305`): what the decoder takes into a name, any byte outside ASCII included.
fn is_guard_name_byte(byte: u8) -> bool {
    !byte.is_ascii() || is_name_byte(byte)
}

/// How a fault is treated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// `SyntaxError{Msg: "unexpected EOF"}`: the one a [`Cut`] body tolerates (`isUnexpectedEOFXMLSyntaxError`,
    /// `xml.go:551-554`).
    UnexpectedEof,
    /// A failure the cut of a body by the integration can cause.
    Cut,
    Other,
}

#[derive(Debug)]
struct Fault {
    message: Vec<u8>,
    kind: Kind,
}

/// Why a step of the decoder stopped.
#[derive(Debug)]
enum Halt {
    /// `io.EOF` with nothing left open: the document is read.
    End,
    Fault(Fault),
}

type Step<T> = Result<T, Halt>;

/// A name in the input: the bytes `start..end`, with the position of the colon that splits the namespace prefix
/// from the local part (`nsname`, `xml.go:1168-1182`). Not kept as text: the input is the owner.
#[derive(Clone, Copy, Debug)]
struct Name {
    start: usize,
    end: usize,
    colon: Option<usize>,
}

impl Name {
    /// `nsname` splitting: more than one colon is no name; an empty prefix or local part leaves the whole name as
    /// the local part.
    fn split(input: &[u8], start: usize, end: usize) -> Option<Self> {
        let raw = input.get(start..end)?;
        let mut colons = raw
            .iter()
            .enumerate()
            .filter(|&(_, &byte)| byte == b':')
            .map(|(offset, _)| offset);
        let first = colons.next();
        if colons.next().is_some() {
            return None;
        }
        let colon = first
            .filter(|&offset| offset > 0 && offset.saturating_add(1) < raw.len())
            .map(|offset| start.saturating_add(offset));
        Some(Self { start, end, colon })
    }

    fn space<'body>(&self, input: &'body [u8]) -> &'body [u8] {
        match self.colon {
            Some(colon) => input.get(self.start..colon).unwrap_or_default(),
            None => b"",
        }
    }

    fn local<'body>(&self, input: &'body [u8]) -> &'body [u8] {
        let start = self
            .colon
            .map_or(self.start, |colon| colon.saturating_add(1));
        input.get(start..self.end).unwrap_or_default()
    }
}

/// An element Go's decoder has open, or the namespace declarations of one (`stkStart`, `stkNs`, `xml.go:166-171`).
///
/// A declaration is an empty range: no name is. Declarations stay on the stack under their element and leave with
/// it, except where a mismatched end tag makes the decoder skip the cleaning (`popElement`, `xml.go:478-521`): then
/// the next end tag finds one on top and fails, so the stack has to keep them.
#[derive(Clone, Copy, Debug)]
struct Frame {
    start: usize,
    end: usize,
    /// The element is one of [`tables::AUTO_CLOSE`] (`autoClose`, `xml.go:522-541`). Known when the element is
    /// pushed, so that a token costs a flag read, whatever the length of the name on top of the stack.
    auto_close: bool,
}

impl Frame {
    const NAMESPACE: Self = Self {
        start: 0,
        end: 0,
        auto_close: false,
    };

    fn is_element(self) -> bool {
        self.end > self.start
    }
}

/// A token as far as the walk needs to tell them apart.
#[derive(Debug)]
enum Token {
    Start {
        name: Name,
        /// The value of each attribute, in order.
        attributes: Vec<Vec<u8>>,
        /// How many of them declare a namespace (`xmlns` or `xmlns:prefix`).
        declarations: usize,
    },
    End(Name),
    /// Character data or a CDATA section, the references resolved.
    Text(Vec<u8>),
    /// `<?xml ...?>`: the input from after the target and its white space to before `?>`.
    Declaration {
        start: usize,
        end: usize,
    },
    /// `<!...>`, other than a comment or a CDATA section: whether `[` is among the bytes Go gives as its body.
    Directive {
        subset: bool,
    },
    /// A comment or another processing instruction.
    Other,
}

struct Decoder<'body> {
    input: &'body [u8],
    at: usize,
    /// `d.line`, for the messages.
    line: usize,
    /// The text being read, which `text` leaves for its caller.
    buf: Vec<u8>,
    stack: Vec<Frame>,
    /// `d.needClose` and `d.toClose`: an end tag still to hand out.
    need_close: Option<Name>,
    /// `d.nextToken`: the token an automatic close set aside.
    next: Option<Token>,
    /// The bytes handed out, past those read again (`read` of the guard).
    high: usize,
    /// Set for the token being read when the walk keeps a limited number of values.
    guard: Option<Guard>,
    /// Where the guard ended the input: the byte there reads as `>`, and none follows.
    cut: Option<usize>,
}

impl<'body> Decoder<'body> {
    fn new(input: &'body [u8]) -> Self {
        Self {
            input,
            at: 0,
            line: 1,
            buf: Vec::new(),
            stack: Vec::new(),
            need_close: None,
            next: None,
            high: 0,
            guard: None,
            cut: None,
        }
    }

    /// `begin` of the guard (`xml.go:163-173`): the next token is read from here, and the walk can keep `room`
    /// more values (`None`: any number, and no guard). The token starts at the next byte, or at a `<` read ahead
    /// and given back. Coraza also checks that the byte read ahead is `<` (`:168`): the decoder gives back no other
    /// byte between two tokens, only the `<` that ends a text, so the check is left out.
    fn begin(&mut self, room: Option<usize>) {
        let tag = if self.high == self.at {
            Tag::First
        } else if self.high == self.at.saturating_add(1) {
            Tag::Second
        } else {
            Tag::None
        };
        self.guard = room.map(|room| Guard {
            tag,
            begun: 0,
            room,
        });
    }

    /// `getc`: the next byte, `None` at the end. A byte handed out for the first time goes through the guard,
    /// which may end the input there (`ReadByte`, `xml.go:175-195`). The cut lies inside the input, so the end of
    /// the input ends the read whichever byte stands there. Its callers that loop treat a read that did not move
    /// past a byte as the end (`self.at != at`): each read moves, so the loops are bounded by the input.
    fn getc(&mut self) -> Option<u8> {
        if self.cut.is_some_and(|cut| self.at > cut) {
            return None;
        }
        let mut byte = *self.input.get(self.at)?;
        if self.cut == Some(self.at) {
            byte = b'>';
        }
        if self.at == self.high {
            if let Some(guard) = &mut self.guard
                && guard.overflows(byte)
            {
                self.cut = Some(self.at);
                byte = b'>';
            }
            self.high = self.high.saturating_add(1);
        }
        self.at = self.at.saturating_add(1);
        if byte == b'\n' {
            self.line = self.line.saturating_add(1);
        }
        Some(byte)
    }

    /// `ungetc`: the last byte read is read again.
    fn ungetc(&mut self, byte: u8) {
        self.at = self.at.saturating_sub(1);
        if byte == b'\n' {
            self.line = self.line.saturating_sub(1);
        }
    }

    /// `mustgetc`: the end of the input is `unexpected EOF`.
    fn mustgetc(&mut self) -> Step<u8> {
        let at = self.at;
        self.getc()
            .filter(|_| self.at != at)
            .ok_or_else(|| self.unexpected_eof())
    }

    fn unexpected_eof(&self) -> Halt {
        self.syntax(Kind::UnexpectedEof, &[b"unexpected EOF"])
    }

    /// `syntaxError`: `XML syntax error on line N: ` and the parts of the message (`xml.go:31-33`).
    fn syntax(&self, kind: Kind, parts: &[&[u8]]) -> Halt {
        let mut message = format!("XML syntax error on line {}: ", self.line).into_bytes();
        for part in parts {
            message.extend_from_slice(part);
        }
        Halt::Fault(Fault { message, kind })
    }

    fn fail(&self, parts: &[&[u8]]) -> Halt {
        self.syntax(Kind::Other, parts)
    }

    /// `space`: skips the white space of XML.
    fn space(&mut self) {
        while let Some(byte) = self.getc() {
            if !matches!(byte, b' ' | b'\r' | b'\n' | b'\t') {
                self.ungetc(byte);
                return;
            }
        }
    }

    /// `Token` (`xml.go:197-278`): reads one token and opens or closes the element it starts or ends.
    fn token(&mut self) -> Step<Token> {
        let mut token = match self.next.take() {
            Some(token) => token,
            None => match self.raw_token() {
                Ok(token) => token,
                // `d.stk != nil`: anything open, even a namespace declaration, makes the end an error.
                Err(Halt::End) if !self.stack.is_empty() => return Err(self.unexpected_eof()),
                Err(halt) => return Err(halt),
            },
        };
        if let Some(name) = self.auto_close(&token) {
            self.next = Some(token);
            token = Token::End(name);
        }
        match &token {
            Token::Start {
                name, declarations, ..
            } => {
                self.stack
                    .extend(std::iter::repeat_n(Frame::NAMESPACE, *declarations));
                self.stack.push(Frame {
                    start: name.start,
                    end: name.end,
                    auto_close: self.closes_itself(name),
                });
            }
            Token::End(name) => self.pop_element(*name)?,
            Token::Text(_) | Token::Declaration { .. } | Token::Directive { .. } | Token::Other => {
            }
        }
        Ok(token)
    }

    /// `popElement` in non-strict mode (`xml.go:478-521`).
    fn pop_element(&mut self, closing: Name) -> Step<()> {
        let local = closing.local(self.input);
        let open = match self.stack.pop() {
            Some(frame) if frame.is_element() => {
                Name::split(self.input, frame.start, frame.end).unwrap_or(closing)
            }
            _ => {
                return Err(self.fail(&[b"unexpected end element </", local, b">"]));
            }
        };
        if open.local(self.input) != local {
            // Not strict: the end tag closes the element it found, and closes again, for the element it names.
            self.need_close = Some(closing);
            return Ok(());
        }
        let (open_space, closing_space) = (open.space(self.input), closing.space(self.input));
        if open_space != closing_space {
            let shown: &[u8] = if closing_space.is_empty() {
                b"\"\""
            } else {
                closing_space
            };
            return Err(self.fail(&[
                b"element <",
                open.local(self.input),
                b"> in space ",
                open_space,
                b" closed by </",
                local,
                b"> in space ",
                shown,
            ]));
        }
        while self.stack.last().is_some_and(|frame| !frame.is_element()) {
            self.stack.pop();
        }
        Ok(())
    }

    /// Whether the local part of `name` is one of [`tables::AUTO_CLOSE`] (the loop head of `autoClose`).
    fn closes_itself(&self, name: &Name) -> bool {
        let local = name.local(self.input);
        AUTO_CLOSE
            .iter()
            .any(|automatic| equal_fold(automatic.as_bytes(), local))
    }

    /// `autoClose` (`xml.go:522-541`): the end tag to invent, when the element on top is one of
    /// [`tables::AUTO_CLOSE`] and `token` is not its end. Go answers this per token from the name on top; the
    /// answer for a name is a property of the element, kept in its [`Frame`] (a name can be as long as the body).
    fn auto_close(&self, token: &Token) -> Option<Name> {
        let top = self
            .stack
            .last()
            .copied()
            .filter(|frame| frame.is_element() && frame.auto_close)?;
        let open = Name::split(self.input, top.start, top.end)?;
        let local = open.local(self.input);
        match token {
            Token::End(end) if equal_fold(end.local(self.input), local) => None,
            _ => Some(open),
        }
    }

    /// `rawToken` (`xml.go:551-851`). A token read from the input moves past one byte at least; one that did not
    /// ends the input, which bounds the tokens by the input.
    fn raw_token(&mut self) -> Step<Token> {
        if let Some(name) = self.need_close.take() {
            return Ok(Token::End(name));
        }
        let at = self.at;
        let token = self.read_token()?;
        (self.at != at).then_some(token).ok_or(Halt::End)
    }

    /// The token at the read position: text, or markup from `<`.
    fn read_token(&mut self) -> Step<Token> {
        let first = self.getc().ok_or(Halt::End)?;
        if first != b'<' {
            self.ungetc(first);
            self.text(None, false)?;
            return Ok(Token::Text(std::mem::take(&mut self.buf)));
        }
        match self.mustgetc()? {
            b'/' => self.end_tag(),
            b'?' => self.processing_instruction(),
            b'!' => self.bang(),
            other => {
                self.ungetc(other);
                self.start_tag()
            }
        }
    }

    /// `</name>`.
    fn end_tag(&mut self) -> Step<Token> {
        let Some(name) = self.nsname()? else {
            return Err(self.fail(&[b"expected element name after </"]));
        };
        self.space();
        if self.mustgetc()? != b'>' {
            return Err(self.fail(&[
                b"invalid characters between </",
                name.local(self.input),
                b" and >",
            ]));
        }
        Ok(Token::End(name))
    }

    /// `<?target data?>`.
    fn processing_instruction(&mut self) -> Step<Token> {
        let Some(target) = self.name()? else {
            return Err(self.fail(&[b"expected target name after <?"]));
        };
        let target_is_xml = self.input.get(target.0..target.1) == Some(b"xml");
        self.space();
        let start = self.at;
        let mut previous = 0_u8;
        loop {
            let byte = self.mustgetc()?;
            if previous == b'?' && byte == b'>' {
                break;
            }
            previous = byte;
        }
        if !target_is_xml {
            return Ok(Token::Other);
        }
        let end = self.at.saturating_sub(2);
        Self::check_version(self.input.get(start..end).unwrap_or_default())?;
        Ok(Token::Declaration { start, end })
    }

    /// The version and the encoding of `<?xml ...?>` (`xml.go:627-653`): no `CharsetReader`, so any encoding but
    /// UTF-8 is an error.
    fn check_version(data: &[u8]) -> Step<()> {
        let version = proc_inst(b"version", data);
        if !version.is_empty() && version != b"1.0" {
            return Err(plain(&[
                b"xml: unsupported version ",
                &quote(version),
                b"; only version 1.0 is supported",
            ]));
        }
        let encoding = proc_inst(b"encoding", data);
        if !encoding.is_empty() && !encoding.eq_ignore_ascii_case(b"utf-8") {
            return Err(plain(&[
                b"xml: encoding ",
                &quote(encoding),
                b" declared but Decoder.CharsetReader is nil",
            ]));
        }
        Ok(())
    }

    /// `<!`: a comment, a CDATA section or a directive.
    fn bang(&mut self) -> Step<Token> {
        match self.mustgetc()? {
            b'-' => {
                if self.mustgetc()? != b'-' {
                    return Err(self.fail(&[b"invalid sequence <!- not part of <!--"]));
                }
                let (mut before, mut last) = (0_u8, 0_u8);
                loop {
                    let byte = self.mustgetc()?;
                    if before == b'-' && last == b'-' {
                        if byte != b'>' {
                            return Err(
                                self.fail(&[b"invalid sequence \"--\" not allowed in comments"])
                            );
                        }
                        return Ok(Token::Other);
                    }
                    (before, last) = (last, byte);
                }
            }
            b'[' => {
                for &wanted in b"CDATA[" {
                    if self.mustgetc()? != wanted {
                        return Err(self.fail(&[b"invalid <![ sequence"]));
                    }
                }
                self.text(None, true)?;
                Ok(Token::Text(std::mem::take(&mut self.buf)))
            }
            _ => self.directive(),
        }
    }

    /// `<!DOCTYPE ...>` and the like (`xml.go:730-780`): read to the closing `>`, which quotes and comments in it
    /// do not count for, and thrown away but for whether a `[` opens an internal subset.
    fn directive(&mut self) -> Step<Token> {
        // The byte after `<!` was read already and is not looked at: `<!>` does not end the directive. It is no
        // `[`, which starts a CDATA section.
        let mut quote = 0_u8;
        let mut depth = 0_usize;
        let mut subset = false;
        loop {
            let mut byte = self.mustgetc()?;
            if quote == 0 && byte == b'>' && depth == 0 {
                return Ok(Token::Directive { subset });
            }
            // `HandleB`: a byte that was read ahead is handled again from here. Each byte it sees is one of the
            // directive Go gives; a comment is not.
            loop {
                subset |= byte == b'[';
                if byte == quote {
                    quote = 0;
                } else if quote != 0 {
                    // In quotes, nothing is special.
                } else if byte == b'\'' || byte == b'"' {
                    quote = byte;
                } else if byte == b'>' {
                    depth = depth.saturating_sub(1);
                } else if byte == b'<'
                    && let Some(ahead) = self.directive_comment()?
                {
                    depth = depth.saturating_add(1);
                    byte = ahead;
                    continue;
                }
                break;
            }
        }
    }

    /// After a `<` in a directive: skips `!-- ... -->` if it follows; otherwise the byte that was not `!--`, to be
    /// handled as one of the directive's.
    fn directive_comment(&mut self) -> Step<Option<u8>> {
        for &wanted in b"!--" {
            let byte = self.mustgetc()?;
            if byte != wanted {
                return Ok(Some(byte));
            }
        }
        let (mut before, mut last) = (0_u8, 0_u8);
        loop {
            let byte = self.mustgetc()?;
            if before == b'-' && last == b'-' && byte == b'>' {
                return Ok(None);
            }
            (before, last) = (last, byte);
        }
    }

    /// `<name attr="value" ...>` or `<name .../>`.
    fn start_tag(&mut self) -> Step<Token> {
        let Some(name) = self.nsname()? else {
            return Err(self.fail(&[b"expected element name after <"]));
        };
        let mut attributes = Vec::new();
        let mut declarations = 0_usize;
        loop {
            self.space();
            let byte = self.mustgetc()?;
            if byte == b'/' {
                if self.mustgetc()? != b'>' {
                    return Err(self.fail(&[b"expected /> in element"]));
                }
                self.need_close = Some(name);
                break;
            }
            if byte == b'>' {
                break;
            }
            self.ungetc(byte);
            let Some(attribute) = self.nsname()? else {
                return Err(self.fail(&[b"expected attribute name in element"]));
            };
            self.space();
            let byte = self.mustgetc()?;
            let value = if byte == b'=' {
                self.space();
                self.attribute_value()?
            } else {
                // Not strict: no value is the name.
                self.ungetc(byte);
                attribute.local(self.input).to_vec()
            };
            let space = attribute.space(self.input);
            let local = attribute.local(self.input);
            if space == b"xmlns" || (space.is_empty() && local == b"xmlns") {
                declarations = declarations.saturating_add(1);
            }
            attributes.push(value);
        }
        Ok(Token::Start {
            name,
            attributes,
            declarations,
        })
    }

    /// `attrval` (`xml.go:853-887`).
    fn attribute_value(&mut self) -> Step<Vec<u8>> {
        let byte = self.mustgetc()?;
        if byte == b'"' || byte == b'\'' {
            self.text(Some(byte), false)?;
            return Ok(self.buf.clone());
        }
        // Not strict: no quotes, and the value ends at the first byte that is not one of these.
        self.ungetc(byte);
        let start = self.at;
        loop {
            let byte = self.mustgetc()?;
            if !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'-')) {
                self.ungetc(byte);
                break;
            }
        }
        Ok(self.input.get(start..self.at).unwrap_or_default().to_vec())
    }

    /// `nsname`: a name split at its colon, or `None` where `name` found none or it holds two colons.
    fn nsname(&mut self) -> Step<Option<Name>> {
        Ok(self
            .name()?
            .and_then(|(start, end)| Name::split(self.input, start, end)))
    }

    /// `name`: the bytes of a name, which `isName` has checked. `None` where no name starts.
    fn name(&mut self) -> Step<Option<(usize, usize)>> {
        let start = self.at;
        if !self.read_name()? {
            return Ok(None);
        }
        let end = self.at;
        let raw = self.input.get(start..end).unwrap_or_default();
        if !is_name(raw) {
            return Err(self.fail(&[b"invalid XML name: ", raw]));
        }
        Ok(Some((start, end)))
    }

    /// `readName`: advances over a name, which ends at the first single byte that no name holds. Bytes of
    /// multi-byte characters are all taken; [`is_name`] checks them.
    fn read_name(&mut self) -> Step<bool> {
        let byte = self.mustgetc()?;
        if byte < 0x80 && !is_name_byte(byte) {
            self.ungetc(byte);
            return Ok(false);
        }
        loop {
            let byte = self.mustgetc()?;
            if byte < 0x80 && !is_name_byte(byte) {
                self.ungetc(byte);
                return Ok(true);
            }
        }
    }

    /// `text` (`xml.go:989-1155`): reads to the next `<` (or, in a quoted string, the closing quote; or, in a
    /// CDATA section, `]]>`) into `buf`, with references resolved and `\r` as `\n`.
    fn text(&mut self, quote: Option<u8>, cdata: bool) -> Step<()> {
        self.buf.clear();
        let (mut before, mut last) = (0_u8, 0_u8);
        let mut trunc = 0_usize;
        let mut at_end = false;
        loop {
            let at = self.at;
            let Some(byte) = self.getc().filter(|_| self.at != at) else {
                if cdata {
                    return Err(self.syntax(Kind::Cut, &[b"unexpected EOF in CDATA section"]));
                }
                at_end = true;
                break;
            };
            if quote.is_none() && before == b']' && last == b']' && byte == b'>' {
                if cdata {
                    trunc = 2;
                    break;
                }
                return Err(self.fail(&[b"unescaped ]]> not in CDATA section"]));
            }
            if byte == b'<' && !cdata {
                if quote.is_some() {
                    return Err(self.fail(&[b"unescaped < inside quoted string"]));
                }
                self.ungetc(b'<');
                break;
            }
            if quote == Some(byte) {
                break;
            }
            if byte == b'&' && !cdata {
                self.reference()?;
                (before, last) = (0, 0);
                continue;
            }
            // `\r` and `\r\n` are `\n`.
            if byte == b'\r' {
                self.buf.push(b'\n');
            } else if !(last == b'\r' && byte == b'\n') {
                self.buf.push(byte);
            }
            (before, last) = (last, byte);
        }
        self.buf.truncate(self.buf.len().saturating_sub(trunc));
        self.check_characters(at_end)
    }

    /// A `&` was read: resolves the reference after it into `buf`, or leaves it as written (`xml.go:1030-1119`).
    fn reference(&mut self) -> Step<()> {
        let from = self.buf.len();
        self.buf.push(b'&');
        let mut resolved = None;
        let mut byte = self.mustgetc()?;
        if byte == b'#' {
            self.buf.push(byte);
            byte = self.mustgetc()?;
            let mut radix = 10;
            if byte == b'x' {
                radix = 16;
                self.buf.push(byte);
                byte = self.mustgetc()?;
            }
            let digits = self.buf.len();
            while byte.is_ascii_digit() || (radix == 16 && byte.is_ascii_hexdigit()) {
                self.buf.push(byte);
                byte = self.mustgetc()?;
            }
            if byte == b';' {
                let number = self.buf.get(digits..).unwrap_or_default();
                resolved = std::str::from_utf8(number)
                    .ok()
                    .and_then(|digits| u64::from_str_radix(digits, radix).ok())
                    .and_then(|code| u32::try_from(code).ok())
                    .filter(|&code| code <= 0x0010_FFFF)
                    // `string(rune(n))` of a surrogate is U+FFFD.
                    .map(|code| char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER));
                self.buf.push(b';');
            } else {
                self.ungetc(byte);
            }
        } else {
            self.ungetc(byte);
            let start = self.at;
            let _ = self.read_name()?;
            self.buf
                .extend_from_slice(self.input.get(start..self.at).unwrap_or_default());
            byte = self.mustgetc()?;
            if byte == b';' {
                let name = self.buf.get(from.saturating_add(1)..).unwrap_or_default();
                resolved = entity(name);
                self.buf.push(b';');
            } else {
                self.ungetc(byte);
            }
        }
        if let Some(character) = resolved {
            self.buf.truncate(from);
            let mut encoded = [0_u8; 4];
            self.buf
                .extend_from_slice(character.encode_utf8(&mut encoded).as_bytes());
        }
        Ok(())
    }

    /// The last of `text` (`xml.go:1121-1141`): the characters of `buf` are UTF-8 and in the range XML allows.
    ///
    /// `at_end`: the text went to the end of the input, so an incomplete sequence at the end of `buf` may be a
    /// cut, not an error.
    fn check_characters(&self, at_end: bool) -> Step<()> {
        let (valid, error) = match std::str::from_utf8(&self.buf) {
            Ok(text) => (text, None),
            Err(error) => (
                std::str::from_utf8(self.buf.get(..error.valid_up_to()).unwrap_or_default())
                    .unwrap_or_default(),
                Some(error),
            ),
        };
        if let Some(character) = valid.chars().find(|&c| !in_character_range(c)) {
            return Err(
                self.fail(&[format!("illegal character code {}", unicode(character)).as_bytes()])
            );
        }
        match error {
            None => Ok(()),
            Some(error) => {
                let kind = if at_end && error.error_len().is_none() {
                    Kind::Cut
                } else {
                    Kind::Other
                };
                Err(self.syntax(kind, &[b"invalid UTF-8"]))
            }
        }
    }
}

/// A failure that is no syntax error: Go's `fmt.Errorf` of the decoder.
fn plain(parts: &[&[u8]]) -> Halt {
    Halt::Fault(Fault {
        message: parts.concat(),
        kind: Kind::Other,
    })
}

/// `%U`: `U+` and at least four capital hexadecimal digits.
fn unicode(character: char) -> String {
    let mut out = String::from("U+");
    // Writing to a string cannot fail.
    let _ = write!(out, "{:04X}", u32::from(character));
    out
}

/// `isInCharacterRange` (`xml.go:1157-1166`).
fn in_character_range(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\r' | ' '..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..)
}

/// The five references every XML reader knows, then the HTML ones (`xml.go:1105-1118`). `name` is what lies
/// between the `&` and the `;`; one that is no name resolves to nothing.
fn entity(name: &[u8]) -> Option<char> {
    if !is_name(name) {
        return None;
    }
    let known = match name {
        b"lt" => Some('<'),
        b"gt" => Some('>'),
        b"amp" => Some('&'),
        b"apos" => Some('\''),
        b"quot" => Some('"'),
        _ => None,
    };
    known.or_else(|| {
        let name = std::str::from_utf8(name).ok()?;
        HTML_ENTITY
            .binary_search_by(|(known, _)| (*known).cmp(name))
            .ok()
            .and_then(|index| HTML_ENTITY.get(index))
            .map(|&(_, character)| character)
    })
}

/// `isNameByte` (`xml.go:1229-1234`).
fn is_name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':' | b'.' | b'-')
}

/// `isName` (`xml.go:1236-1282`): UTF-8, and the first character a letter, `_` or `:`.
fn is_name(name: &[u8]) -> bool {
    let Ok(name) = std::str::from_utf8(name) else {
        return false;
    };
    let mut characters = name.chars();
    let Some(first) = characters.next() else {
        return false;
    };
    in_table(&FIRST, first) && characters.all(|c| in_table(&FIRST, c) || in_table(&SECOND, c))
}

/// `unicode.Is` of one of the 16-bit range tables of `xml.go`: `(lo, hi, stride)`, sorted by `lo`.
fn in_table(table: &[(u16, u16, u16)], character: char) -> bool {
    let Ok(code) = u16::try_from(u32::from(character)) else {
        return false;
    };
    let index = table.partition_point(|&(low, ..)| low <= code);
    index
        .checked_sub(1)
        .and_then(|index| table.get(index))
        .is_some_and(|&(low, high, stride)| {
            code <= high
                && code
                    .checked_sub(low)
                    .and_then(|past| past.checked_rem(stride))
                    == Some(0)
        })
}

/// `strings.EqualFold` for the names `auto_close` compares: the simple folding of ASCII, and of the two
/// characters outside ASCII that fold into it (`K` KELVIN SIGN and `ſ` LONG S).
fn equal_fold(left: &[u8], right: &[u8]) -> bool {
    fn fold(character: char) -> char {
        match character {
            '\u{212A}' => 'k',
            '\u{017F}' => 's',
            other => other.to_ascii_lowercase(),
        }
    }
    match (std::str::from_utf8(left), std::str::from_utf8(right)) {
        (Ok(left), Ok(right)) => left.chars().map(fold).eq(right.chars().map(fold)),
        _ => false,
    }
}

/// `strings.TrimSpace` (Coraza's `xml.go:408`, `:418`). Go trims `unicode.IsSpace`, which is the `White_Space`
/// property, as Rust's `char::is_whitespace` is. The text is valid UTF-8 (`text` checked it).
fn trim(text: &[u8]) -> &[u8] {
    std::str::from_utf8(text).map_or(text, |text| {
        text.trim_matches(char::is_whitespace).as_bytes()
    })
}

/// `procInst` (`xml.go:2049-2076`): the value of `param` in the text of a processing instruction, or empty.
fn proc_inst<'text>(param: &[u8], text: &'text [u8]) -> &'text [u8] {
    let mut wanted = param.to_vec();
    wanted.push(b'=');
    let mut index = 0_usize;
    let mut separator = 0_u8;
    while index < text.len() {
        let Some(rest) = text.get(index..) else {
            return b"";
        };
        let Some(found) = rest
            .windows(wanted.len())
            .position(|window| window == wanted)
        else {
            return b"";
        };
        // The byte after `param=`.
        let after = found.saturating_add(wanted.len());
        let Some(&quote) = rest.get(after) else {
            return b"";
        };
        index = index.saturating_add(after).saturating_add(1);
        if quote == b'\'' || quote == b'"' {
            separator = quote;
            break;
        }
    }
    if separator == 0 {
        return b"";
    }
    let value = text.get(index..).unwrap_or_default();
    value
        .iter()
        .position(|&byte| byte == separator)
        .and_then(|end| value.get(..end))
        .unwrap_or_default()
}
