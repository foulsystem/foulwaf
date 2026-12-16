//! The `xml` body processor: the text and the attribute values of a request body (D43, D65).
//!
//! It is a port of `readXML` of Coraza (`coraza 4e7f9751:internal/bodyprocessors/xml.go:33-65`) over a port of the
//! decoder of Go's `encoding/xml` that Coraza configures (go1.26.1 `src/encoding/xml/xml.go`): `Strict = false`,
//! `AutoClose = HTMLAutoClose`, `Entity = HTMLEntity` and no `CharsetReader`. A parser that reads a document otherwise
//! than the one Coraza reads is an evasion (D43), and Go's decoder is lenient where a conforming one is not, so the
//! port keeps the decoder's quirks instead of mapping onto another parser:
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
//! - **content** (`XML:/*`): every run of text (a text node, a CDATA section, the part between two tags, comments
//!   or processing instructions) with the white space around it trimmed, unless nothing is left.
//!
//! The names of the elements and of the attributes are read and never kept: Coraza keeps neither.
//!
//! # Failure
//!
//! A malformed document fails the whole read with the message of Go's decoder, as Coraza passes it on
//! (`xml.go:41-43`): no attribute and no content is kept, and `REQBODY_ERROR` is 1. The message is Go's, byte for
//! byte, but for the `%q` of a version or an encoding, which approximates `strconv.Quote` ([`quote`]).
//!
//! The one failure Coraza tolerates is a document that ends inside a token, or with an element open
//! (`unexpected EOF`, `xml.go:62-65`): what was read before it is kept, and what the token held is not.
//!
//! # A cut body
//!
//! Two failures a body the integration cut (D35) can cause are ones Coraza does not tolerate: the end of a CDATA
//! section that never came, and a UTF-8 sequence cut in two at the end of the text. For a cut body [`read`] treats
//! them as the end of the document, as it does `unexpected EOF`; any other failure is a property of the prefix.
//!
//! # Cost
//!
//! The walk is a loop over a pull of tokens, with a stack of open elements; no recursion, so no body makes it
//! overflow (D10). The stack holds 24 bytes per open element and Coraza has no depth limit: a body is bounded by
//! `SecRequestBodyLimit` alone, and so is this stack.

mod tables;
#[cfg(test)]
mod tests;

use std::fmt::Write as _;

use self::tables::{AUTO_CLOSE, FIRST, HTML_ENTITY, SECOND};

/// What [`read`] found in a well-formed (or tolerated) document.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Parsed {
    /// `XML://@*`.
    pub(crate) attributes: Vec<Vec<u8>>,
    /// `XML:/*`.
    pub(crate) content: Vec<Vec<u8>>,
}

/// Why a document is rejected: the message of Go's decoder.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Error {
    /// The message as `Error()` of Go's error gives it (`XML syntax error on line 3: unexpected end element </b>`).
    /// Bytes, not text: a name in it may hold what is no UTF-8.
    pub(crate) message: Vec<u8>,
}

/// `readXML`: the attributes and the content of `body`. `cut`: the integration cut the body short (D35), so the
/// failures a cut causes end the read as `unexpected EOF` does.
///
/// # Errors
///
/// [`Error`] when Go's decoder rejects the document, other than by its end coming too soon.
pub(crate) fn read(body: &[u8], cut: bool) -> Result<Parsed, Error> {
    let mut decoder = Decoder::new(body);
    loop {
        match decoder.token() {
            Ok(()) => {}
            Err(Halt::End) => break,
            Err(Halt::Fault(fault)) => match fault.kind {
                Kind::UnexpectedEof => break,
                Kind::Cut if cut => break,
                Kind::Cut | Kind::Other => {
                    return Err(Error {
                        message: fault.message,
                    });
                }
            },
        }
    }
    Ok(Parsed {
        attributes: decoder.attributes,
        content: decoder.content,
    })
}

/// How a fault is treated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// `SyntaxError{Msg: "unexpected EOF"}`: the one `readXML` tolerates.
    UnexpectedEof,
    /// A failure the cut of a body can cause.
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

    fn space<'i>(&self, input: &'i [u8]) -> &'i [u8] {
        match self.colon {
            Some(colon) => input.get(self.start..colon).unwrap_or_default(),
            None => b"",
        }
    }

    fn local<'i>(&self, input: &'i [u8]) -> &'i [u8] {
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
    /// Text (already kept), a comment, a processing instruction or a directive.
    Other,
}

struct Decoder<'a> {
    input: &'a [u8],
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
    attributes: Vec<Vec<u8>>,
    content: Vec<Vec<u8>>,
}

impl<'a> Decoder<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            at: 0,
            line: 1,
            buf: Vec::new(),
            stack: Vec::new(),
            need_close: None,
            next: None,
            attributes: Vec::new(),
            content: Vec::new(),
        }
    }

    /// `getc`: the next byte, `None` at the end.
    fn getc(&mut self) -> Option<u8> {
        let byte = *self.input.get(self.at)?;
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
        self.getc().ok_or_else(|| self.unexpected_eof())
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

    /// `Token` (`xml.go:197-278`): reads one token and acts on it. A start tag adds its attribute values, a text
    /// adds its content, and an end tag closes an element.
    fn token(&mut self) -> Step<()> {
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
        match token {
            Token::Start {
                name,
                attributes,
                declarations,
            } => {
                self.stack
                    .extend(std::iter::repeat_n(Frame::NAMESPACE, declarations));
                self.stack.push(Frame {
                    start: name.start,
                    end: name.end,
                    auto_close: self.closes_itself(&name),
                });
                self.attributes.extend(attributes);
            }
            Token::End(name) => self.pop_element(name)?,
            Token::Other => {}
        }
        Ok(())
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

    /// `rawToken` (`xml.go:551-851`).
    fn raw_token(&mut self) -> Step<Token> {
        if let Some(name) = self.need_close.take() {
            return Ok(Token::End(name));
        }
        let first = self.getc().ok_or(Halt::End)?;
        if first != b'<' {
            self.ungetc(first);
            self.text(None, false)?;
            self.keep_text();
            return Ok(Token::Other);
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

    /// Keeps the text `text` left in the buffer, trimmed, if anything is left (`xml.go:53-56`).
    fn keep_text(&mut self) {
        let trimmed = trim(&self.buf);
        if !trimmed.is_empty() {
            self.content.push(trimmed.to_vec());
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
        if target_is_xml {
            let data = self
                .input
                .get(start..self.at.saturating_sub(2))
                .unwrap_or_default();
            Self::check_declaration(data)?;
        }
        Ok(Token::Other)
    }

    /// The version and the encoding of `<?xml ...?>` (`xml.go:627-653`): no `CharsetReader`, so any encoding but
    /// UTF-8 is an error.
    fn check_declaration(data: &[u8]) -> Step<()> {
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
                self.keep_text();
                Ok(Token::Other)
            }
            _ => self.directive(),
        }
    }

    /// `<!DOCTYPE ...>` and the like (`xml.go:730-780`): read to the closing `>`, which quotes and comments in it
    /// do not count for, and thrown away.
    fn directive(&mut self) -> Step<Token> {
        // The byte after `<!` was read already and is not looked at: `<!>` does not end the directive.
        let mut quote = 0_u8;
        let mut depth = 0_usize;
        loop {
            let mut byte = self.mustgetc()?;
            if quote == 0 && byte == b'>' && depth == 0 {
                return Ok(Token::Other);
            }
            // `HandleB`: a byte that was read ahead is handled again from here.
            loop {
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
            let Some(byte) = self.getc() else {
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

/// `strings.TrimSpace` (`xml.go:54`). Go trims `unicode.IsSpace`, which is the `White_Space` property, as Rust's
/// `char::is_whitespace` is. The text is valid UTF-8 (`text` checked it).
fn trim(text: &[u8]) -> &[u8] {
    std::str::from_utf8(text).map_or(text, |text| {
        text.trim_matches(char::is_whitespace).as_bytes()
    })
}

/// `procInst` (`xml.go:2049-2076`): the value of `param` in the text of a processing instruction, or empty.
fn proc_inst<'s>(param: &[u8], text: &'s [u8]) -> &'s [u8] {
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

/// `strconv.Quote` (`%q`) of bytes: an invalid byte is `\xNN`, a character that is not printable is escaped.
///
/// It approximates `IsPrint`: a character is printable here if it is no control character and no white space but
/// the space itself. Go also escapes unassigned code points and format characters, which this does not (D65).
fn quote(text: &[u8]) -> Vec<u8> {
    let mut out = String::from("\"");
    let mut rest = text;
    while !rest.is_empty() {
        let (valid, bad) = match std::str::from_utf8(rest) {
            Ok(valid) => (valid, 0),
            Err(error) => (
                std::str::from_utf8(rest.get(..error.valid_up_to()).unwrap_or_default())
                    .unwrap_or_default(),
                // A sequence cut by the end (`None`) is invalid up to the end: Go prints each of its bytes.
                error
                    .error_len()
                    .unwrap_or_else(|| rest.len().saturating_sub(error.valid_up_to())),
            ),
        };
        for character in valid.chars() {
            escape(&mut out, character);
        }
        let skipped = valid.len().saturating_add(bad);
        for &byte in rest.get(valid.len()..skipped).unwrap_or_default() {
            let _ = write!(out, "\\x{byte:02x}");
        }
        rest = rest.get(skipped..).unwrap_or_default();
    }
    out.push('"');
    out.into_bytes()
}

/// `appendEscapedRune` of `strconv` for the quote `"`.
fn escape(out: &mut String, character: char) {
    match character {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\u{7}' => out.push_str("\\a"),
        '\u{8}' => out.push_str("\\b"),
        '\u{c}' => out.push_str("\\f"),
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        '\u{b}' => out.push_str("\\v"),
        ' ' => out.push(' '),
        other if other.is_control() || other.is_whitespace() => {
            let code = u32::from(other);
            // Writing to a string cannot fail.
            let _ = if code < 0x80 {
                write!(out, "\\x{code:02x}")
            } else if code < 0x1_0000 {
                write!(out, "\\u{code:04x}")
            } else {
                write!(out, "\\U{code:08x}")
            };
        }
        other => out.push(other),
    }
}
