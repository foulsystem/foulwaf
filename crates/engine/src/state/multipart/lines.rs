// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The scanners Coraza puts between the body and the multipart reader. Each passes the bytes through and notes a
//! shape of the body that other parsers read differently, for `MULTIPART_STRICT_ERROR`.
//!
//! Ported from `coraza v3.9.0:internal/bodyprocessors/multipart.go`: `boundaryCounter` `:395-435`, `lineEndings`
//! `:437-548`, `closingDelimiterWatcher` `:1276-1325`; `multipart_line_check.go:11-55`,
//! `multipart_header_folding.go:11-61` and `multipart_delimiter_scanner.go:11-122`.
//!
//! The body is whole in memory, and Coraza drains it through every scanner before it reads their answer, save the
//! line check's, which it reads after each part's header: [`header_line_too_long`] gives where in the body its
//! answer turns, and the caller compares that with how far the reader had read.

use super::reader::finder;

/// `maxPartHeaderLine`: the length, line end included, from which a part header line is flagged.
const MAX_PART_HEADER_LINE: usize = 4096;

/// The lines of `body` that end in `\n`, without it. The last line, when it has no `\n`, is not one.
fn terminated_lines(body: &[u8]) -> impl Iterator<Item = &[u8]> {
    body.split_inclusive(|&byte| byte == b'\n')
        .filter_map(|line| line.strip_suffix(b"\n"))
}

/// `bytes.Trim(text, set)`.
fn trim<'text>(text: &'text [u8], set: &[u8]) -> &'text [u8] {
    let start = text
        .iter()
        .position(|byte| !set.contains(byte))
        .unwrap_or(text.len());
    let end = text
        .iter()
        .rposition(|byte| !set.contains(byte))
        .map_or(0, |last| last.saturating_add(1));
    text.get(start..end).unwrap_or_default()
}

/// `boundaryCounter.count`: the occurrences of `marker` in `body`, none overlapping another.
pub(super) fn count(body: &[u8], marker: &[u8]) -> usize {
    if marker.is_empty() {
        return 0;
    }
    finder(marker).map_or(0, |finder| finder.find_iter(body).count())
}

/// `closingDelimiterWatcher.seen`: a line is `delimiter` (`--boundary--`) followed by white space, of which only
/// the first 64 bytes are looked at; the last line counts without its line end.
pub(super) fn closing_seen(body: &[u8], delimiter: &[u8]) -> bool {
    let room = delimiter.len().saturating_add(65);
    body.split(|&byte| byte == b'\n').any(|line| {
        let kept = line.get(..room).unwrap_or(line);
        let end = kept
            .iter()
            .rposition(|byte| !b" \t\r".contains(byte))
            .map_or(0, |last| last.saturating_add(1));
        kept.get(..end) == Some(delimiter)
    })
}

/// `partHeaderLineChecker`: where in `body` `tooLong` is set, when it is: a line of a part's header block, or a
/// line that begins with `dash` (`--boundary`), reaches [`MAX_PART_HEADER_LINE`] bytes. A header block opens after
/// any line that begins with `dash` and closes at the first empty line.
pub(super) fn header_line_too_long(body: &[u8], dash: &[u8]) -> Option<usize> {
    let mut in_headers = false;
    let mut line_len = 0_usize;
    // `start`, the first `dash.len()` bytes of the line, as its length and whether it agrees with `dash` so far.
    let mut start_len = 0_usize;
    let mut start_agrees = true;
    for (index, &byte) in body.iter().enumerate() {
        line_len = line_len.saturating_add(1);
        if byte != b'\n' && start_len < dash.len() {
            start_agrees &= dash.get(start_len) == Some(&byte);
            start_len = start_len.saturating_add(1);
        }
        let starts_with_dash = start_agrees && start_len == dash.len();
        if line_len >= MAX_PART_HEADER_LINE && (in_headers || starts_with_dash) {
            return Some(index);
        }
        if byte != b'\n' {
            continue;
        }
        // A `start` of one byte is the byte before the line end.
        let previous = index.checked_sub(1).and_then(|before| body.get(before));
        let empty = start_len == 0 || (start_len == 1 && previous == Some(&b'\r'));
        if in_headers && empty {
            in_headers = false;
        } else if starts_with_dash {
            in_headers = true;
        }
        line_len = 0;
        start_len = 0;
        start_agrees = true;
    }
    None
}

/// Whether `line` (without its `\n`) is a delimiter line to `lineEndings`, and if so whether it is the closing one:
/// `delimiter`, at most two dashes, blanks, and carriage returns last (`delimByte`).
fn delimiter_line(line: &[u8], delimiter: &[u8]) -> Option<bool> {
    let rest = line.strip_prefix(delimiter)?;
    let mut dashes = 0_u8;
    let mut blank = false;
    let mut cr = false;
    for &byte in rest {
        if byte == b'\r' {
            cr = true;
        } else if cr {
            return None;
        } else if byte == b'-' && !blank && dashes < 2 {
            dashes = dashes.saturating_add(1);
        } else if matches!(byte, b' ' | b'\t') {
            blank = true;
        } else {
            return None;
        }
    }
    (dashes != 1).then_some(dashes == 2)
}

/// Where `lineEndings` is in the body.
#[derive(Clone, Copy)]
enum Section {
    Preamble,
    Headers,
    Content,
    Epilogue,
}

/// `lineEndings`: a framing line (a delimiter line, a part header line, or the empty line that closes a header
/// block) ends in `\n` alone, and some line ends in `\r\n`. `delimiter` is `--boundary`.
pub(super) fn mixed_line_ends(body: &[u8], delimiter: &[u8]) -> bool {
    let mut section = Section::Preamble;
    let mut saw_bare_lf = false;
    let mut saw_crlf = false;
    for line in terminated_lines(body) {
        let framing = match section {
            Section::Preamble | Section::Content => {
                delimiter_line(line, delimiter).is_some_and(|closing| {
                    section = if closing {
                        Section::Epilogue
                    } else {
                        Section::Headers
                    };
                    true
                })
            }
            Section::Headers => {
                if line.is_empty() || line == b"\r" {
                    section = Section::Content;
                }
                true
            }
            Section::Epilogue => false,
        };
        if line.last() == Some(&b'\r') {
            saw_crlf = true;
        } else if framing {
            saw_bare_lf = true;
        }
    }
    saw_bare_lf && saw_crlf
}

/// `headerFoldingScanner.folded`: a line of a part's header block begins with a space or a tab, which
/// `mime/multipart` joins to the line before. `delimiter` is `--boundary`.
pub(super) fn folded_header(body: &[u8], delimiter: &[u8]) -> bool {
    let mut in_header = false;
    for line in terminated_lines(body) {
        // The scanner keeps the first 4096 bytes of a line; one with more overflows.
        let (kept, overflow) = line
            .split_at_checked(MAX_PART_HEADER_LINE)
            .map_or((line, false), |(kept, rest)| (kept, !rest.is_empty()));
        let kept = kept.strip_suffix(b"\r").unwrap_or(kept);
        if in_header {
            if kept.is_empty() && !overflow {
                in_header = false;
            } else if matches!(kept.first(), Some(b' ' | b'\t')) {
                return true;
            }
            continue;
        }
        in_header = !overflow
            && kept
                .strip_prefix(delimiter)
                .is_some_and(|rest| trim(rest, b" \t").is_empty());
    }
    false
}

/// `delimiterScanner.flagged`: text before the first delimiter line or after the closing one, a line that is a
/// delimiter once white space is stripped but not to `mime/multipart`, a delimiter line after the closing one, or
/// a part ended by `\n` alone in a body whose first delimiter line ends in `\r\n`. `delimiter` is `--boundary`.
pub(super) fn stray_delimiter(body: &[u8], delimiter: &[u8]) -> bool {
    let mut closing = delimiter.to_vec();
    closing.extend_from_slice(b"--");
    let mut started = false;
    let mut closed = false;
    let mut crlf = false;
    let mut previous_bare_lf = false;
    let mut lines = body.split(|&byte| byte == b'\n').peekable();
    while let Some(line) = lines.next() {
        // `split` gives the text after the last `\n` too; `finish` reads it when it is not empty.
        let terminated = lines.peek().is_some();
        if !terminated && line.is_empty() {
            break;
        }
        let cr = line.last() == Some(&b'\r');
        let prev_lf = previous_bare_lf;
        previous_bare_lf = terminated && !cr;
        if line.len() > MAX_PART_HEADER_LINE {
            continue;
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let (is_delimiter, is_final) = match line.strip_prefix(delimiter) {
            Some(rest) => {
                let (is_final, rest) = rest
                    .strip_prefix(b"--")
                    .map_or((false, rest), |rest| (true, rest));
                (trim(rest, b" \t").is_empty(), is_final)
            }
            None => (false, false),
        };
        if !is_delimiter {
            let stripped = trim(line, b" \t\x0b\x0c\r");
            if stripped == delimiter || stripped == closing.as_slice() {
                return true;
            }
            if (!started || closed) && !stripped.is_empty() {
                return true;
            }
            continue;
        }
        if closed {
            return true;
        }
        if !started {
            started = true;
            crlf = cr;
        } else if crlf && prev_lf {
            return true;
        }
        closed = is_final;
    }
    false
}
