//! The `multipart` body processor: a `multipart/form-data` body read as Coraza reads it.
//!
//! This is `ProcessRequest` of `coraza 4e7f9751:internal/bodyprocessors/multipart.go:22-203`, over a port of the
//! reader it calls, Go's `mime/multipart` (D68). Coraza keeps no parser of its own: what a part is, where it ends,
//! what its header says and which errors a body raises are the standard library's, so the port is of the library,
//! quirks included.
//!
//! # Layout
//!
//! - `window`: `bufio.Reader`, because the reader's answers depend on its 4096-byte window.
//! - `header`: `net/textproto`'s `readMIMEHeader`.
//! - `media`: `mime.ParseMediaType`.
//! - `disposition`: `FormName` and Coraza's `originFileName`.
//! - `reader`: `multipart.Reader`.
//! - `qp`: `quotedprintable.Reader`, for a part marked `Content-Transfer-Encoding: quoted-printable`.
//!
//! # What it fills
//!
//! `ARGS_POST` (a part with no file name: its form name and its content), `FILES` (each file name, with the
//! plain one too when `filename*` chose another), `FILES_NAMES` (the form name of each file part),
//! `FILES_COMBINED_SIZE`, `MULTIPART_PART_HEADERS` (`Key: value` of every header of every part, under the part's
//! form name), `MULTIPART_DUPLICATE_PART_HEADER`, `MULTIPART_INVALID_QUOTING` and `MULTIPART_STRICT_ERROR`. Coraza
//! fills more (`MULTIPART_NAME`, `MULTIPART_FILENAME`, `FILES_SIZES`, ...); no rule of the profile reads them (D2).
//! **`REQUEST_BODY` stays unset**, as in Coraza.
//!
//! File content is never kept: Coraza copies it to a temporary file, and only its size counts here (D10). A field's
//! content is copied, because the values of `ARGS_POST` are owned (D57).

mod disposition;
mod header;
mod media;
mod qp;
mod reader;
mod window;

#[cfg(test)]
mod tests;

use std::borrow::Cow;

use self::reader::{Ending, NextError, Reader};

/// What the processor found, whole or up to the point it failed.
#[derive(Debug, Default)]
pub(super) struct Parsed {
    /// `ARGS_POST`: the form name and the content of each field.
    pub(super) fields: Vec<(Vec<u8>, Vec<u8>)>,
    /// `FILES`: each file name.
    pub(super) files: Vec<Vec<u8>>,
    /// `FILES_NAMES`: the form name of each file part.
    pub(super) files_names: Vec<Vec<u8>>,
    /// `MULTIPART_PART_HEADERS`: the form name of the part and `Key: value`. Go's map gives a part's headers in a
    /// random order; they come here in the order they were read.
    pub(super) part_headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// `FILES_COMBINED_SIZE`, once a part was read.
    pub(super) combined_size: Option<u64>,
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

/// `ProcessRequest`.
pub(super) fn read(body: &[u8], content_type: &[u8], cut: Cut) -> Parsed {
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
    let mut reader = Reader::new(body, media.param(b"boundary"));
    let mut total = 0_u64;
    loop {
        let mut part = match reader.next_part() {
            Ok(part) => part,
            Err(NextError::Eof) => break,
            // A body cut inside a boundary line is the end of what was buffered, not a malformed one.
            Err(NextError::WrappedEof) if cut.flagged => break,
            Err(NextError::WrappedEof) => {
                return fail(parsed, b"multipart: NextPart: EOF".to_vec());
            }
            Err(ref error) if is_cut_header(error, cut) => break,
            Err(NextError::Malformed { message, .. } | NextError::Failed(message)) => {
                return fail(parsed, message);
            }
        };
        let quoted_printable = part
            .header
            .get(b"Content-Transfer-Encoding")
            .is_some_and(|value| value.eq_ignore_ascii_case(b"quoted-printable"));
        if quoted_printable {
            part.header.delete(b"Content-Transfer-Encoding");
        }
        let disposition = part.header.get(b"Content-Disposition").unwrap_or_default();
        let name = disposition::form_name(disposition);

        let mut duplicate_header = false;
        for (key, values) in part.header.iter() {
            duplicate_header |= values.len() > 1;
            for value in values {
                let mut line = key.to_vec();
                line.extend_from_slice(b": ");
                line.extend_from_slice(value);
                parsed.part_headers.push((name.clone(), line));
            }
        }
        let origin = disposition::origin(disposition);
        if duplicate_header || origin.duplicate_param {
            parsed.duplicate_part_header = true;
        }
        if origin.invalid_quoting {
            parsed.invalid_quoting = true;
        }
        if duplicate_header || origin.duplicate_param || origin.malformed || origin.invalid_quoting
        {
            parsed.strict_error = true;
        }

        let (content, ending): (Cow<'_, [u8]>, Ending) = if quoted_printable {
            let decoded = qp::decode(part.body.bytes, part.body.end, part.body.last_read_had_data);
            (Cow::Owned(decoded.bytes), decoded.ending)
        } else {
            (Cow::Borrowed(part.body.bytes), part.body.end.into())
        };
        let filename = if origin.filename.is_empty() {
            &origin.alt_filename
        } else {
            &origin.filename
        };
        let size = u64::try_from(content.len()).unwrap_or(u64::MAX);
        let mut last = false;
        match ending {
            Ending::Done => {}
            Ending::UnexpectedEof => {
                last = true;
                if !cut.flagged {
                    parsed.strict_error = true;
                }
            }
            Ending::Failed(message) => return fail(parsed, message),
        }
        total = total.saturating_add(size);
        if filename.is_empty() {
            // A field.
            parsed.fields.push((name, content.into_owned()));
        } else {
            // A file: its size counts, its content is not kept.
            parsed.files.push(filename.clone());
            if !origin.alt_filename.is_empty() && origin.alt_filename != *filename {
                parsed.files.push(origin.alt_filename.clone());
            }
            parsed.files_names.push(name);
        }
        parsed.combined_size = Some(total);
        if last {
            break;
        }
    }
    parsed
}

/// The processor returned `message`: `MULTIPART_STRICT_ERROR` is set, as every error of the reader sets it.
fn fail(mut parsed: Parsed, message: Vec<u8>) -> Parsed {
    parsed.strict_error = true;
    parsed.error = Some(message);
    parsed
}
