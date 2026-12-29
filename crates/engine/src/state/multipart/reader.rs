// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `multipart.Reader`: the parts of a body, as Go cuts them.
//!
//! Ported from `go1.26.1 src/mime/multipart/multipart.go`: `NewReader` `:119-128`, `partReader.Read` `:194-227`,
//! `scanUntilBoundary` `:239-281`, `matchAfterPrefix` `:295-323`, `nextPart` `:384-442`, `isFinalBoundary`
//! `:447-454`, `isBoundaryDelimiterLine` `:456-477`. Copyright 2009 The Go Authors, BSD-3-Clause (D24).
//!
//! The body is whole in memory, so a part is not a stream here: [`Reader::next_part`] reads its header and then
//! runs `partReader.Read` to the end, as Coraza does for every part it opens, and gives the part's bytes as a slice
//! of the body with the way the read ended.

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};

use super::header::{Header, HeaderFault, read_header};
use super::window::{Fault, Window};
use crate::state::gostr::quote;

/// How the raw bytes of a part end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RawEnd {
    /// `io.EOF`: the boundary that follows.
    Eof,
    /// `io.ErrUnexpectedEOF`: the body ended inside the part.
    UnexpectedEof,
    /// `bufio.ErrBufferFull`: a boundary longer than the window cannot be told from the content.
    BufferFull,
}

/// How reading a part to its end finished, as the caller of `io.ReadAll` sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Ending {
    /// `nil`: the part was read whole.
    Done,
    /// `io.ErrUnexpectedEOF`.
    UnexpectedEof,
    /// Any other error, with its text.
    Failed(Vec<u8>),
}

impl From<RawEnd> for Ending {
    fn from(end: RawEnd) -> Self {
        match end {
            RawEnd::Eof => Self::Done,
            RawEnd::UnexpectedEof => Self::UnexpectedEof,
            RawEnd::BufferFull => Self::Failed(b"bufio: buffer full".to_vec()),
        }
    }
}

/// The raw bytes of a part, undecoded.
#[derive(Debug)]
pub(super) struct RawBody<'body> {
    pub(super) bytes: &'body [u8],
    pub(super) end: RawEnd,
}

/// A part: its header and its body.
#[derive(Debug)]
pub(super) struct Part<'body> {
    pub(super) header: Header,
    pub(super) body: RawBody<'body>,
}

/// Why `NextPart` gave no part.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum NextError {
    /// `io.EOF` itself: the last boundary, or a body that ended in a header.
    Eof,
    /// `fmt.Errorf("multipart: NextPart: %w", io.EOF)`: the body ended between parts.
    WrappedEof,
    /// A header `net/textproto` called malformed. `at_end`: it is the last line of a body that does not end in a line
    /// end, which is how a cut leaves one.
    Malformed { message: Vec<u8>, at_end: bool },
    /// Any other error, with its text.
    Failed(Vec<u8>),
}

pub(super) struct Reader<'body> {
    window: Window<'body>,
    /// `dashBoundary`: `--boundary`.
    dash_boundary: Vec<u8>,
    /// `dashBoundaryDash`: `--boundary--`.
    dash_boundary_dash: Vec<u8>,
    /// `nl`: the line end, `\r\n` until the first boundary line ends in `\n` alone.
    nl: &'static [u8],
    /// `nlDashBoundary`: `"\r\n--boundary"` or `"\n--boundary"`, and the search for it in the window; both change
    /// with [`Self::nl`], in [`Self::set_nl`].
    nl_dash_boundary: Vec<u8>,
    finder: Option<AhoCorasick>,
    parts_read: usize,
    /// How much of the body the window had taken in when the last `NextPart` returned, before the part's body was
    /// read: what the readers below the window had seen then.
    pulled: usize,
}

impl<'body> Reader<'body> {
    pub(super) fn new(body: &'body [u8], boundary: &[u8]) -> Self {
        let mut dash_boundary = b"--".to_vec();
        dash_boundary.extend_from_slice(boundary);
        let mut dash_boundary_dash = dash_boundary.clone();
        dash_boundary_dash.extend_from_slice(b"--");
        let mut reader = Self {
            window: Window::new(body),
            dash_boundary,
            dash_boundary_dash,
            nl: b"\r\n",
            nl_dash_boundary: Vec::new(),
            finder: None,
            parts_read: 0,
            pulled: 0,
        };
        reader.set_nl(b"\r\n");
        reader
    }

    /// How much of the body the window had taken in when the last [`Self::next_part`] returned, before it read the
    /// part's body.
    pub(super) const fn pulled(&self) -> usize {
        self.pulled
    }

    /// Ends the lines with `nl`, and searches for the boundary after it.
    fn set_nl(&mut self, nl: &'static [u8]) {
        self.nl = nl;
        self.nl_dash_boundary = [nl, &self.dash_boundary].concat();
        self.finder = finder(&self.nl_dash_boundary);
    }

    /// `isFinalBoundary`: `^--boundary--[ \t]*(\r\n)?$`.
    fn is_final_boundary(&self, line: &[u8]) -> bool {
        let Some(rest) = line.strip_prefix(self.dash_boundary_dash.as_slice()) else {
            return false;
        };
        let rest = skip_lwsp(rest);
        rest.is_empty() || rest == self.nl
    }

    /// `isBoundaryDelimiterLine`. On the first part, a line that ends in `\n` alone switches the reader to bare
    /// line ends, whether or not it was a boundary line that matched.
    fn is_boundary_delimiter_line(&mut self, line: &[u8]) -> bool {
        let Some(rest) = line.strip_prefix(self.dash_boundary.as_slice()) else {
            return false;
        };
        let rest = skip_lwsp(rest);
        if self.parts_read == 0 && rest == b"\n" {
            self.set_nl(b"\n");
        }
        rest == self.nl
    }

    /// `NextPart`, with the part's body read to its end.
    ///
    /// # Errors
    ///
    /// [`NextError`], with Go's text.
    pub(super) fn next_part(&mut self) -> Result<Part<'body>, NextError> {
        let header = self.next_header();
        self.pulled = self.window.pulled();
        let header = header?;
        let body = self.read_body();
        Ok(Part { header, body })
    }

    /// `NextPart` up to the part's header.
    fn next_header(&mut self) -> Result<Header, NextError> {
        if self.dash_boundary == b"--" {
            return Err(NextError::Failed(b"multipart: boundary is empty".to_vec()));
        }
        let mut expect_new_part = false;
        loop {
            let (line, fault) = self.window.read_slice(b'\n');
            if fault == Some(Fault::Eof) && self.is_final_boundary(line) {
                return Err(NextError::Eof);
            }
            match fault {
                Some(Fault::Eof) => return Err(NextError::WrappedEof),
                Some(Fault::BufferFull) => {
                    return Err(NextError::Failed(
                        b"multipart: NextPart: bufio: buffer full".to_vec(),
                    ));
                }
                None => {}
            }
            if self.is_boundary_delimiter_line(line) {
                self.parts_read = self.parts_read.saturating_add(1);
                return match read_header(&mut self.window) {
                    Ok(header) => Ok(header),
                    Err(HeaderFault::Eof) => Err(NextError::Eof),
                    Err(HeaderFault::TooLarge) => {
                        Err(NextError::Failed(HeaderFault::TooLarge.message()))
                    }
                    Err(fault @ HeaderFault::Protocol(_)) => {
                        let body = self.window.source();
                        let at_end = self.window.position() == body.len() && !body.ends_with(b"\n");
                        Err(NextError::Malformed {
                            message: fault.message(),
                            at_end,
                        })
                    }
                };
            }
            if self.is_final_boundary(line) {
                return Err(NextError::Eof);
            }
            if expect_new_part {
                return Err(NextError::Failed(quoted(
                    b"multipart: expecting a new Part; got line ",
                    line,
                )));
            }
            if self.parts_read == 0 {
                continue;
            }
            // The line end between the body of the previous part and its boundary.
            if line == self.nl {
                expect_new_part = true;
                continue;
            }
            return Err(NextError::Failed(quoted(
                b"multipart: unexpected line in Next(): ",
                line,
            )));
        }
    }

    /// Runs `partReader.Read` until it gives its error, and returns what it gave.
    fn read_body(&mut self) -> RawBody<'body> {
        let Self {
            window,
            dash_boundary,
            nl_dash_boundary,
            finder,
            ..
        } = self;
        read_part_body(window, |held, total, read_err| {
            scan_until_boundary(
                held,
                dash_boundary,
                nl_dash_boundary,
                finder.as_ref(),
                total,
                read_err,
            )
        })
    }
}

/// The loop of `partReader.Read` over the window, with `scan` for `scanUntilBoundary`: it takes what the window holds,
/// how much of the body it has given, and the error the window's last read gave, and says how many bytes are body and
/// what ends them.
///
/// Go's loop has no way out but the error of the scan, and a scan that gives neither bytes nor error, or more bytes
/// than the window holds, takes no step. `scanUntilBoundary` never does; this loop ends the part with the error of
/// the read in the first case, and with `UnexpectedEof` in the second, so that a scan that did would end it, not hang
/// the agent (D10).
pub(super) fn read_part_body<'body>(
    window: &mut Window<'body>,
    scan: impl Fn(&[u8], usize, Option<RawEnd>) -> (usize, Option<RawEnd>),
) -> RawBody<'body> {
    let start = window.position();
    let mut total = 0_usize;
    let mut read_err: Option<RawEnd> = None;
    let end = loop {
        // `for p.n == 0 && p.err == nil`.
        let (count, err) = loop {
            let (count, err) = scan(window.held(), total, read_err);
            if count != 0 || err.is_some() {
                break (count, err);
            }
            if let Some(end) = read_err {
                break (0, Some(end));
            }
            // "Force buffered I/O to read more into buffer."
            let wanted = window.buffered().saturating_add(1);
            read_err = window.peek(wanted).1.map(|fault| match fault {
                Fault::Eof => RawEnd::UnexpectedEof,
                Fault::BufferFull => RawEnd::BufferFull,
            });
        };
        let taken = count.min(window.buffered());
        window.consume(taken);
        total = total.saturating_add(taken);
        if let Some(end) = err {
            break end;
        }
        if taken == 0 {
            break RawEnd::UnexpectedEof;
        }
    };
    RawBody {
        bytes: window
            .source()
            .get(start..start.saturating_add(total))
            .unwrap_or_default(),
        end,
    }
}

fn quoted(prefix: &[u8], line: &[u8]) -> Vec<u8> {
    let mut text = prefix.to_vec();
    text.extend_from_slice(&quote(line));
    text
}

/// `skipLWSPChar`.
fn skip_lwsp(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&byte| byte != b' ' && byte != b'\t')
        .unwrap_or(bytes.len());
    bytes.get(start..).unwrap_or_default()
}

/// How `matchAfterPrefix` decides.
enum Match {
    /// `+1`: the buffer is the boundary.
    Yes,
    /// `-1`: it is not.
    No,
    /// `0`: more input decides.
    Unknown,
}

/// `matchAfterPrefix`: `buf` starts with `prefix`.
fn match_after_prefix(buf: &[u8], prefix_len: usize, read_err: Option<RawEnd>) -> Match {
    if buf.len() == prefix_len {
        return if read_err.is_some() {
            Match::Yes
        } else {
            Match::Unknown
        };
    }
    let c = buf.get(prefix_len).copied();
    if matches!(c, Some(b' ' | b'\t' | b'\r' | b'\n')) {
        return Match::Yes;
    }
    // "\n--boundary--": after the prefix, a second `-`; with only one `-`, more input decides.
    if c == Some(b'-') {
        if buf.len() == prefix_len.saturating_add(1) {
            return if read_err.is_some() {
                Match::No
            } else {
                Match::Unknown
            };
        }
        if buf.get(prefix_len.saturating_add(1)) == Some(&b'-') {
            return Match::Yes;
        }
    }
    Match::No
}

/// `scanUntilBoundary`: how many bytes of `buf` are part of the body, and the error that follows them.
fn scan_until_boundary(
    buf: &[u8],
    dash_boundary: &[u8],
    nl_dash_boundary: &[u8],
    finder: Option<&AhoCorasick>,
    total: usize,
    read_err: Option<RawEnd>,
) -> (usize, Option<RawEnd>) {
    if total == 0 {
        // At the start of the body, `--boundary` is accepted.
        if buf.starts_with(dash_boundary) {
            match match_after_prefix(buf, dash_boundary.len(), read_err) {
                Match::No => return (dash_boundary.len(), None),
                Match::Unknown => return (0, None),
                Match::Yes => return (0, Some(RawEnd::Eof)),
            }
        }
        if dash_boundary.starts_with(buf) {
            return (0, read_err);
        }
    }
    if let Some(index) = finder
        .and_then(|finder| finder.find(buf))
        .map(|found| found.start())
    {
        let from = buf.get(index..).unwrap_or_default();
        match match_after_prefix(from, nl_dash_boundary.len(), read_err) {
            Match::No => return (index.saturating_add(nl_dash_boundary.len()), None),
            Match::Unknown => return (index, None),
            Match::Yes => return (index, Some(RawEnd::Eof)),
        }
    }
    if nl_dash_boundary.starts_with(buf) {
        return (0, read_err);
    }
    // What is before the last `\n` is body, and so is what follows it if that is no start of a boundary.
    if let Some(index) = buf
        .iter()
        .rposition(|&byte| Some(&byte) == nl_dash_boundary.first())
        && nl_dash_boundary.starts_with(buf.get(index..).unwrap_or_default())
    {
        return (index, None);
    }
    (buf.len(), read_err)
}

/// `bytes.Index`, as an automaton: a search of the body takes time linear in it however long `needle` is, where
/// comparing at every byte takes the product of the two (D143). `None` when the automaton cannot be built, which
/// only a needle of gigabytes does.
pub(super) fn finder(needle: &[u8]) -> Option<AhoCorasick> {
    AhoCorasick::builder()
        .kind(Some(AhoCorasickKind::ContiguousNFA))
        .match_kind(MatchKind::LeftmostFirst)
        .build([needle])
        .ok()
}
