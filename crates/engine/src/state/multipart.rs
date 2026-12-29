// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `multipart` body processor: a `multipart/*` body read as Coraza reads it.
//!
//! This is `ProcessRequest` of `coraza v3.9.0:internal/bodyprocessors/multipart.go:27-351`, over a port of the
//! reader it calls, Go's `mime/multipart` (D68). What a part is, where it ends and what its header says are the
//! standard library's, so the port is of the library, quirks included; around it, Coraza flags every shape of the
//! body that other parsers read differently (D128).
//!
//! # Layout
//!
//! - `window`: `bufio.Reader`, because the reader's answers depend on its 4096-byte window.
//! - `header`: `net/textproto`'s `readMIMEHeader`.
//! - `media`: `mime.ParseMediaType`.
//! - `params`: Coraza's own readings of a parameter list.
//! - `disposition`: `FormName` and Coraza's `originFileName`.
//! - `reader`: `multipart.Reader`, read with `NextRawPart`: the bytes as sent.
//! - `lines`: the scanners Coraza puts between the body and the reader.
//! - `qp`: `quotedprintable.Reader`, for a field marked `Content-Transfer-Encoding: quoted-printable`.
//!
//! # What it fills
//!
//! `ARGS_POST` (the form name and the content of each field, up to `SecArgumentsLimit`, and its decoding too when
//! it is quoted-printable), `FILES` (each file name, under the form name), `FILES_NAMES` (the form name of each file
//! part, under itself), `FILES_COMBINED_SIZE`, `MULTIPART_PART_HEADERS` (`Key: value` of every header of every
//! part, under the part's form name), `MULTIPART_FILENAME_CHARSET` (the charset of each `filename*`, under the form
//! name), `ARGUMENTS_LIMIT_REACHED`, `MULTIPART_DUPLICATE_PART_HEADER`, `MULTIPART_FILE_LIMIT_EXCEEDED`,
//! `MULTIPART_INVALID_QUOTING` and `MULTIPART_STRICT_ERROR`. Coraza fills more (`MULTIPART_NAME`,
//! `MULTIPART_FILENAME`, `FILES_SIZES`, ...); no rule of the profile reads them (D2). **`REQUEST_BODY` stays
//! unset**, as in Coraza.
//!
//! File content is never kept: Coraza copies it to a temporary file, and only its size counts here (D10). A field's
//! content is copied, because the values of `ARGS_POST` are owned (D57).

mod disposition;
mod header;
mod lines;
mod media;
mod params;
mod qp;
mod reader;
mod window;

#[cfg(test)]
mod tests;

use std::num::NonZeroUsize;
use std::rc::Rc;

use self::header::Header;
use self::reader::{Ending, NextError, Part, Reader};
use super::entries::{Name, SharedName};
use crate::deadline::Deadline;

/// The limits the configuration sets on a body's parts.
#[derive(Clone, Copy, Debug)]
pub(super) struct Limits {
    /// `SecArgumentsLimit`: the fields past it are dropped.
    pub(super) arguments: NonZeroUsize,
    /// `SecUploadFileLimit`, `None` when it is 0: the file parts past it are read and checked, set
    /// `MULTIPART_FILE_LIMIT_EXCEEDED` (`coraza v3.9.0:internal/bodyprocessors/multipart.go:227-233`), and are not
    /// stored (D225).
    pub(super) files: Option<NonZeroUsize>,
}

/// What the parts a body may have are multiplied by to give the header lines it may have (D225). The product is one
/// budget for the whole body, which a single part may use up, and no cap of a part. A browser sends one or two lines
/// for a field and two or three for a file (`Content-Disposition`, `Content-Type`, sometimes
/// `Content-Transfer-Encoding`); sixteen times the parts leave room for five times that in every part.
const LINES_PER_PART: usize = 16;

/// `go1.26.1:mime/multipart/formdata.go:117-120`'s error for a form of more parts than it allows, and `:158-160`'s for
/// more file headers: the body is too large.
const TOO_LARGE: &[u8] = b"multipart: message too large";

impl Limits {
    /// The parts of a body: the fields and the files its limits allow, as many files as fields when
    /// `SecUploadFileLimit` is 0. A body of more is a body error (D225): a part is a field or a file, and a field past
    /// `SecArgumentsLimit` or a file past `SecUploadFileLimit` is one already.
    fn parts(self) -> usize {
        let arguments = self.arguments.get();
        arguments.saturating_add(self.files.map_or(arguments, NonZeroUsize::get))
    }

    /// The header lines of a body, all its parts together: [`LINES_PER_PART`] times [`Self::parts`], whichever
    /// parts hold them.
    fn header_lines(self) -> usize {
        self.parts().saturating_mul(LINES_PER_PART)
    }
}

/// What the processor found, whole or up to the point it failed. Everything a part is filed under its form name
/// points at one copy of the name (D233).
#[derive(Debug, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is a variable of its own, set apart from the others"
)]
pub(super) struct Parsed {
    /// `ARGS_POST`: the form name and the content of each field.
    pub(super) fields: Vec<(Rc<SharedName>, Vec<u8>)>,
    /// `FILES`: the form name and a file name of each file part within `SecUploadFileLimit`.
    pub(super) files: Vec<(Rc<SharedName>, Vec<u8>)>,
    /// `FILES_NAMES`: the form name of each file part within `SecUploadFileLimit`.
    pub(super) files_names: Vec<Rc<SharedName>>,
    /// `MULTIPART_PART_HEADERS`: the form name of each part and its `Key: value` lines, which are as many as 10000: the
    /// name is kept once for them all (D143). Go's map gives a part's headers in a random order; they come here in
    /// the order they were read. A file part past `SecUploadFileLimit` has none here (D225).
    pub(super) part_headers: Vec<(Rc<SharedName>, Vec<Vec<u8>>)>,
    /// `MULTIPART_FILENAME_CHARSET`: the form name of the part and the charset its `filename*` declares.
    pub(super) filename_charsets: Vec<(Rc<SharedName>, Vec<u8>)>,
    /// `FILES_COMBINED_SIZE`, once a part was read: the content of every part, the file parts past
    /// `SecUploadFileLimit` included (D231).
    pub(super) combined_size: Option<u64>,
    /// `ARGUMENTS_LIMIT_REACHED` is `1`: a field past `SecArgumentsLimit` was dropped.
    pub(super) arguments_limit_reached: bool,
    /// `MULTIPART_FILE_LIMIT_EXCEEDED` is `1`: a file part came past `SecUploadFileLimit`.
    pub(super) file_limit_exceeded: bool,
    /// `MULTIPART_STRICT_ERROR` is `1`.
    pub(super) strict_error: bool,
    /// `MULTIPART_DUPLICATE_PART_HEADER` is `1`.
    pub(super) duplicate_part_header: bool,
    /// `MULTIPART_INVALID_QUOTING` is `1`.
    pub(super) invalid_quoting: bool,
    /// The error `ProcessRequest` returned.
    pub(super) error: Option<Vec<u8>>,
}

/// What the integration tells the reader about the body's end.
#[derive(Clone, Copy, Debug)]
pub(super) struct Cut {
    /// `INBOUND_DATA_ERROR` is `1`: the body went past `SecRequestBodyLimit`, or the integration cut it.
    pub(super) flagged: bool,
    /// The integration cut it (D35).
    pub(super) by_integration: bool,
}

/// A header the integration cut in the middle of a line (D35). Only this shape is a cut's doing: a cut line has
/// no colon yet, and any other malformed header is reported, as a cut does not make one.
fn is_cut_header(error: &NextError, cut: Cut) -> bool {
    cut.by_integration
        && matches!(
            error,
            NextError::Malformed { at_end: true, message }
                if message.starts_with(b"malformed MIME header: missing colon: ")
        )
}

/// `isNestedMultipart`: a part header says the part is a multipart body with a boundary.
fn is_nested_multipart(key: &[u8], value: &[u8]) -> bool {
    use crate::state::gostr::trim_unicode;
    use crate::transform::to_lower_bytes;

    if !trim_unicode(key).eq_ignore_ascii_case(b"Content-Type") {
        return false;
    }
    let lowered = to_lower_bytes(value);
    contains(&lowered, b"multipart/") && contains(&lowered, b"boundary")
}

/// `bytes.Contains`, for a needle of a few bytes; an empty one is in every haystack.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// The fields of the body, counted against `SecArgumentsLimit` (`addCountedField`, `multipart.go:87-97`).
struct Fields {
    limit: NonZeroUsize,
    counted: usize,
}

impl Fields {
    /// Counts one field, and tells whether `SecArgumentsLimit` has room for it: one past it sets
    /// `ARGUMENTS_LIMIT_REACHED`.
    fn count(&mut self, parsed: &mut Parsed) -> bool {
        if self.counted >= self.limit.get() {
            parsed.arguments_limit_reached = true;
            return false;
        }
        self.counted = self.counted.saturating_add(1);
        true
    }

    /// `addCountedField` and `addField` (`multipart.go:373-385`): a quoted-printable value is added decoded too, when
    /// that differs; the decoding keeps what it read up to an error.
    fn add(
        &mut self,
        parsed: &mut Parsed,
        name: &Rc<SharedName>,
        value: &[u8],
        quoted_printable: bool,
    ) {
        if !self.count(parsed) {
            return;
        }
        parsed.fields.push((Rc::clone(name), value.to_vec()));
        if quoted_printable {
            let decoded = qp::decode(value);
            if decoded != value {
                parsed.fields.push((Rc::clone(name), decoded));
            }
        }
    }
}

/// `ProcessRequest`. Once `deadline` passed (D85) the read ends between two parts, and what it gives is partial.
pub(super) fn read(
    body: &[u8],
    content_type: &[u8],
    cut: Cut,
    limits: Limits,
    deadline: &mut Deadline,
) -> Parsed {
    let mut parsed = Parsed::default();
    let media = match media::parse(content_type) {
        Ok(media) => media,
        Err(error) => {
            parsed.strict_error = true;
            parsed.error = Some(error.message().as_bytes().to_vec());
            return parsed;
        }
    };
    if !media.kind.starts_with(b"multipart/") {
        parsed.error = Some(b"not a multipart body".to_vec());
        return parsed;
    }
    if params::has_backslash_before_closing_quote(content_type)
        || params::unquoted_boundary_needs_quoting(content_type)
    {
        parsed.invalid_quoting = true;
        parsed.strict_error = true;
    }
    let boundary = media.param(b"boundary");
    // A parser that finds the boundary by searching the text frames the body otherwise.
    if params::substring_boundary(content_type) != boundary {
        parsed.strict_error = true;
    }
    let mut delimiter = b"--".to_vec();
    delimiter.extend_from_slice(boundary);
    // The scanners whose answer Coraza reads once the body went through them whole, however the read ends
    // (`multipart.go:57-71`).
    if lines::folded_header(body, &delimiter) || lines::stray_delimiter(body, &delimiter) {
        parsed.strict_error = true;
    }
    let mut fields = Fields {
        limit: limits.arguments,
        counted: 0,
    };
    let tally = Tally {
        file_limit: limits.files,
        max_parts: limits.parts(),
        max_lines: limits.header_lines(),
        ..Tally::default()
    };
    match read_parts(
        &mut parsed,
        &mut fields,
        tally,
        body,
        &delimiter,
        cut,
        deadline,
    ) {
        // A framing line ends in `\n` alone next to `\r\n` lines (`multipart.go:338-349`), read once the parts are.
        Ok(()) => {
            if lines::mixed_line_ends(body, &delimiter) {
                parsed.strict_error = true;
            }
        }
        // Every error the processor returns sets `MULTIPART_STRICT_ERROR`.
        Err(message) => {
            parsed.strict_error = true;
            parsed.error = Some(message);
        }
    }
    parsed
}

/// `flagUnexpectedEOF` (`multipart.go:562-567`): a body that ends inside a part, unless it was cut.
const fn flag_unexpected_eof(parsed: &mut Parsed, cut: Cut) {
    parsed.strict_error |= !cut.flagged;
}

/// The loop of `ProcessRequest` (`multipart.go:99-337`): `Err` is the error it returns. Each part counts as one step
/// of the deadline, and each header line of it as one more (D85), stored or not: a part of ten thousand lines is as
/// much work as ten thousand parts of none.
fn read_parts(
    parsed: &mut Parsed,
    fields: &mut Fields,
    mut tally: Tally,
    body: &[u8],
    delimiter: &[u8],
    cut: Cut,
    deadline: &mut Deadline,
) -> Result<(), Vec<u8>> {
    // The delimiter is `--` and the boundary.
    let boundary = delimiter.get(2..).unwrap_or_default();
    let too_long = lines::header_line_too_long(body, delimiter);
    let mut reader = Reader::new(body, boundary);
    // Each part takes in at least its delimiter line, so the reader ends the loop before this bound does.
    for _ in 0..=body.len() {
        let next = reader.next_part();
        // The line check has seen what the reader took in, every header line of the part included.
        if too_long.is_some_and(|at| at < reader.pulled()) {
            parsed.strict_error = true;
        }
        let part = match next {
            Ok(part) => part,
            Err(NextError::Eof) => {
                // One `--boundary` per part and the closing one: more is text a parser may read as a delimiter.
                if !boundary.is_empty()
                    && lines::count(body, delimiter) > tally.parts.saturating_add(1)
                {
                    parsed.strict_error = true;
                }
                // The end of the body inside a header block is an `io.EOF` too, and no closing delimiter.
                let mut closing = delimiter.to_vec();
                closing.extend_from_slice(b"--");
                if !lines::closing_seen(body, &closing) {
                    flag_unexpected_eof(parsed, cut);
                }
                return Ok(());
            }
            // A body cut inside a boundary line is the end of what was buffered, not a malformed one.
            Err(NextError::WrappedEof) if cut.flagged => return Ok(()),
            Err(ref error) if is_cut_header(error, cut) => return Ok(()),
            Err(NextError::WrappedEof) => return Err(b"multipart: NextPart: EOF".to_vec()),
            Err(NextError::Malformed { message, .. } | NextError::Failed(message)) => {
                return Err(message);
            }
        };
        tally.parts = tally.parts.saturating_add(1);
        tally.lines = tally.lines.saturating_add(part.header.lines());
        // Before anything of the part is kept, so that what a body holds is bounded by the caps (D225).
        if tally.parts > tally.max_parts || tally.lines > tally.max_lines {
            return Err(TOO_LARGE.to_vec());
        }
        if read_part(parsed, fields, &part, &mut tally, cut)? {
            return Ok(());
        }
        if deadline.step(part.header.lines().saturating_add(1)) {
            return Ok(());
        }
    }
    Ok(())
}

/// What the loop counts across parts.
#[derive(Default)]
struct Tally {
    parts: usize,
    /// The header lines of the parts.
    lines: usize,
    /// [`Limits::parts`].
    max_parts: usize,
    /// [`Limits::header_lines`].
    max_lines: usize,
    /// `SecUploadFileLimit`.
    file_limit: Option<NonZeroUsize>,
    /// The file parts within it.
    files: usize,
    /// `FILES_COMBINED_SIZE`.
    size: u64,
}

/// What becomes of a part once it is checked (D225).
enum Fate {
    /// The part is recorded in the collections, under its form name: one copy of it for all it is filed under (D233).
    Stored(Rc<SharedName>),
    /// A file part past `SecUploadFileLimit`: checked and counted as any other, its size included, and recorded in no
    /// collection.
    Skipped,
}

/// Checks the headers of a part and, when the part is [`Fate::Stored`], records them under its form name
/// (`multipart.go:136-160`); tells whether one makes the body a strict error. `Err` is the error the loop returns.
fn read_headers(parsed: &mut Parsed, header: &Header, fate: &Fate) -> Result<bool, Vec<u8>> {
    let stored = matches!(fate, Fate::Stored(_));
    let mut duplicate_header = false;
    let mut invalid_header_name = false;
    let mut nested_multipart = false;
    let mut lines = Vec::new();
    for (key, values) in header.iter() {
        duplicate_header |= values.len() > 1;
        // `net/textproto` takes a space in a header name; other parsers read the line as part of a value.
        invalid_header_name |= key.contains(&b' ');
        for value in values {
            nested_multipart |= is_nested_multipart(key, value);
            if stored {
                let mut line = key.to_vec();
                line.extend_from_slice(b": ");
                line.extend_from_slice(value);
                lines.push(line);
            }
        }
    }
    if let Fate::Stored(name) = fate {
        parsed.part_headers.push((Rc::clone(name), lines));
    }
    if invalid_header_name {
        return Err(b"multipart: invalid part header name (contains a space)".to_vec());
    }
    parsed.duplicate_part_header |= duplicate_header;
    Ok(duplicate_header || nested_multipart)
}

/// One part, after its header (`multipart.go:136-336`): `Ok(true)` ends the loop, `Err` is the error it returns.
///
/// A file part past `SecUploadFileLimit` is checked as any other, so that every flag and error of the body is the one
/// Coraza gives it, and nothing of it is stored (D225): no header line, no charset, no field, no file name. Its size
/// counts in `FILES_COMBINED_SIZE` (D231).
fn read_part(
    parsed: &mut Parsed,
    fields: &mut Fields,
    part: &Part<'_>,
    tally: &mut Tally,
    cut: Cut,
) -> Result<bool, Vec<u8>> {
    let disposition = part.header.get(b"Content-Disposition").unwrap_or_default();
    let (name, origin) = disposition::read(disposition);
    let filename = if origin.filename.is_empty() {
        &origin.alt_filename
    } else {
        &origin.filename
    };
    let is_file = !filename.is_empty() && !origin.not_file;
    let fate = if is_file
        && tally
            .file_limit
            .is_some_and(|limit| tally.files >= limit.get())
    {
        Fate::Skipped
    } else {
        Fate::Stored(Name::shared(name))
    };
    let header_strict = read_headers(parsed, &part.header, &fate)?;
    parsed.duplicate_part_header |= origin.duplicate_param;
    parsed.invalid_quoting |= origin.invalid_quoting;
    if let Fate::Stored(name) = &fate
        && let Some(charset) = &origin.charset
    {
        parsed
            .filename_charsets
            .push((Rc::clone(name), charset.clone()));
    }
    // Go decodes a quoted-printable part, and other readers may decode any transfer encoding.
    let transfer_encoding = part.header.get(b"Content-Transfer-Encoding");
    let quoted_printable =
        transfer_encoding.is_some_and(|value| value.eq_ignore_ascii_case(b"quoted-printable"));
    if header_strict
        || origin.duplicate_param
        || origin.malformed
        || origin.invalid_quoting
        || transfer_encoding.is_some()
    {
        parsed.strict_error = true;
    }

    match fate {
        Fate::Skipped => {
            parsed.file_limit_exceeded = true;
            parsed.strict_error = true;
        }
        Fate::Stored(_) if is_file => tally.files = tally.files.saturating_add(1),
        Fate::Stored(_) => {}
    }
    let last = match Ending::from(part.body.end) {
        Ending::Done => false,
        Ending::UnexpectedEof => {
            flag_unexpected_eof(parsed, cut);
            true
        }
        Ending::Failed(message) => return Err(message),
    };
    // The size of a file part past the limit counts too, as in Coraza (`multipart.go:278-289`, D231).
    let content = part.body.bytes;
    tally.size = tally
        .size
        .saturating_add(u64::try_from(content.len()).unwrap_or(u64::MAX));
    parsed.combined_size = Some(tally.size);
    let Fate::Stored(name) = fate else {
        // Go reads the part as a field too: Coraza counts it against `SecArgumentsLimit` (`multipart.go:290-294`), and
        // `ARGUMENTS_LIMIT_REACHED` is its flag.
        if origin.also_field {
            fields.count(parsed);
        }
        return Ok(last);
    };
    if !is_file {
        fields.add(parsed, &name, content, quoted_printable);
        return Ok(last);
    }
    // Go reads the part as a field too: its content is one.
    if origin.also_field {
        fields.add(parsed, &name, content, quoted_printable);
    }
    // The content of a file is not kept, its size counts; each reading of its name is filed under the form name.
    parsed.files.push((Rc::clone(&name), filename.clone()));
    if !origin.alt_filename.is_empty() && origin.alt_filename != *filename {
        parsed
            .files
            .push((Rc::clone(&name), origin.alt_filename.clone()));
    }
    let unescaped = &origin.unescaped_filename;
    if !unescaped.is_empty() && *unescaped != origin.filename && *unescaped != origin.alt_filename {
        parsed.files.push((Rc::clone(&name), unescaped.clone()));
    }
    parsed.files_names.push(name);
    Ok(last)
}
