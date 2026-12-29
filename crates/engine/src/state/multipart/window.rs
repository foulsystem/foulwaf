// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The buffered reader of Go's `bufio` over a body in memory, as `mime/multipart` uses it.
//!
//! The multipart reader's answers depend on the window, not only on the bytes: a line longer than the window is
//! `bufio: buffer full`, and so is a boundary that is cut at the window's edge. So the window is ported with its
//! state (`go1.26.1 src/bufio/bufio.go`: `fill` `:99-127`, `Peek` `:143-175`, `ReadByte` `:267-283`, `ReadSlice`
//! `:348-394`, `ReadLine` `:405-440`) over the source Coraza gives it, a reader of the body buffer in memory
//! (`coraza v3.9.0:internal/corazawaf/body_buffer.go:104-132`), which hands out what is asked for and ends with a
//! read of zero bytes.
//!
//! The window is never a copy: the bytes it holds are `data[start..end]`, so every slice it returns borrows the body.
//!
//! Ported from Go `bufio`, Copyright 2009 The Go Authors, BSD-3-Clause (D24).

/// `peekBufferSize` of `mime/multipart` (`multipart.go:46`), the size of the window.
pub(super) const SIZE: usize = 4096;

/// What a read of the window reports besides bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    /// `io.EOF`.
    Eof,
    /// `bufio.ErrBufferFull`.
    BufferFull,
}

/// A `bufio.Reader` of [`SIZE`] bytes over `data`.
#[derive(Debug)]
pub(super) struct Window<'body> {
    data: &'body [u8],
    /// The first byte not read yet (`b.r`), as an offset in `data`.
    start: usize,
    /// The end of what the window holds (`b.w`).
    end: usize,
    /// The source ended and the end was not reported yet (`b.err`).
    eof: bool,
}

impl<'body> Window<'body> {
    pub(super) const fn new(data: &'body [u8]) -> Self {
        Self {
            data,
            start: 0,
            end: 0,
            eof: false,
        }
    }

    /// `b.Buffered()`.
    pub(super) const fn buffered(&self) -> usize {
        self.end.saturating_sub(self.start)
    }

    /// The whole body.
    pub(super) const fn source(&self) -> &'body [u8] {
        self.data
    }

    /// Where the next read starts in the body.
    pub(super) const fn position(&self) -> usize {
        self.start
    }

    /// How much of the body the window took in (`b.w` as a position in the body): what the readers below it saw.
    pub(super) const fn pulled(&self) -> usize {
        self.end
    }

    fn slice(&self, from: usize, to: usize) -> &'body [u8] {
        self.data.get(from..to).unwrap_or_default()
    }

    /// What the window holds, as `Peek(Buffered())` gives it.
    pub(super) fn held(&self) -> &'body [u8] {
        self.slice(self.start, self.end)
    }

    /// `b.fill()`: the window slides to the start of its buffer, and one read tops it up.
    fn fill(&mut self) {
        let room = SIZE.saturating_sub(self.buffered());
        let wanted = room.min(self.data.len().saturating_sub(self.end));
        if wanted == 0 {
            self.eof = true;
        } else {
            self.end = self.end.saturating_add(wanted);
        }
    }

    /// `b.readErr()`.
    fn take_error(&mut self) -> Option<Fault> {
        std::mem::take(&mut self.eof).then_some(Fault::Eof)
    }

    /// `b.Peek(n)`.
    pub(super) fn peek(&mut self, n: usize) -> (&'body [u8], Option<Fault>) {
        while self.buffered() < n && self.buffered() < SIZE && !self.eof {
            self.fill();
        }
        if n > SIZE {
            return (self.held(), Some(Fault::BufferFull));
        }
        let available = self.buffered();
        if available < n {
            let fault = self.take_error().unwrap_or(Fault::BufferFull);
            return (self.held(), Some(fault));
        }
        (self.slice(self.start, self.start.saturating_add(n)), None)
    }

    /// `b.ReadByte()`; the error is not told apart, as no caller needs it.
    pub(super) fn read_byte(&mut self) -> Option<u8> {
        while self.start == self.end {
            if self.eof {
                self.eof = false;
                return None;
            }
            self.fill();
        }
        let byte = self.data.get(self.start).copied();
        self.start = self.start.saturating_add(1);
        byte
    }

    /// `b.UnreadByte()` after a `ReadByte` that gave a byte.
    pub(super) fn unread_byte(&mut self) {
        self.start = self.start.saturating_sub(1);
    }

    /// Takes `count` of the bytes held, as a `Read` that finds them in the buffer does.
    pub(super) fn consume(&mut self, count: usize) {
        self.start = self.start.saturating_add(count).min(self.end);
    }

    /// `b.ReadSlice(delim)`: up to and including the first `delim`; without one, what the window holds with the
    /// reason it stopped.
    pub(super) fn read_slice(&mut self, delim: u8) -> (&'body [u8], Option<Fault>) {
        let mut scanned = 0_usize;
        loop {
            let from = self.start.saturating_add(scanned);
            if let Some(index) = self
                .slice(from, self.end)
                .iter()
                .position(|&byte| byte == delim)
            {
                let line_end = from.saturating_add(index).saturating_add(1);
                let line = self.slice(self.start, line_end);
                self.start = line_end;
                return (line, None);
            }
            if self.eof {
                let line = self.held();
                self.start = self.end;
                return (line, self.take_error());
            }
            if self.buffered() >= SIZE {
                let line = self.held();
                self.start = self.end;
                return (line, Some(Fault::BufferFull));
            }
            scanned = self.buffered();
            self.fill();
        }
    }

    /// `b.ReadLine()`: a line without its end. `more` is `isPrefix`: the line went past the window, and what
    /// follows is its rest. `Err` is the end of the input with nothing read.
    pub(super) fn read_line(&mut self) -> Result<(&'body [u8], bool), Fault> {
        let (line, fault) = self.read_slice(b'\n');
        if fault == Some(Fault::BufferFull) {
            // "\r\n" straddling the window: the "\r" goes back, for the next call to pair with its "\n".
            let line = match line.split_last() {
                Some((b'\r', rest)) => {
                    self.start = self.start.saturating_sub(1);
                    rest
                }
                _ => line,
            };
            return Ok((line, true));
        }
        if line.is_empty() {
            return Err(fault.unwrap_or(Fault::Eof));
        }
        let line = line
            .strip_suffix(b"\n")
            .map_or(line, |rest| rest.strip_suffix(b"\r").unwrap_or(rest));
        Ok((line, false))
    }
}
