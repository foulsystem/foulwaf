// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Physical lines to logical lines: comments, blank lines and `\` continuations.
//!
//! Follows `coraza v3.9.0:internal/seclang/parser.go:136-212` (`parseString`; behaviour only, D24): every physical
//! line is trimmed (`:145`), so a continuation line loses its indentation; a `#` line is skipped (`:161-165`); a
//! trailing `\` joins the next line (`:189-191`); a continuation open at the end of the source still yields its
//! logical line (`:207-210`).
//!
//! The line number kept is the first physical line (Coraza keeps the last; D53). Three v3.9.0 rules differ here, and
//! none changes a CRS file or `coraza.conf-recommended` (D132): a blank line ends a pending continuation there
//! (`:151-159`) and is skipped here; a `#` line that continues a quoted `SecRule` operator is text there (`:163`);
//! an indented continuation line after a word gets one blank there (`:167-173`), none here.

/// A directive's text and the 1-based number of the physical line it starts on.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Logical {
    pub(super) line: u32,
    pub(super) text: String,
}

pub(super) fn logical(source: &str) -> Vec<Logical> {
    let mut lines = Vec::new();
    let mut text = String::new();
    let mut start = 0;
    let mut continuing = false;
    for (index, raw) in source.split('\n').enumerate() {
        let number = u32::try_from(index).map_or(u32::MAX, |index| index.saturating_add(1));
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !continuing {
            start = number;
        }
        continuing = if let Some(head) = line.strip_suffix('\\') {
            text.push_str(head);
            true
        } else {
            text.push_str(line);
            lines.push(Logical {
                line: start,
                text: std::mem::take(&mut text),
            });
            false
        };
    }
    if continuing {
        lines.push(Logical { line: start, text });
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(source: &str) -> Vec<(u32, String)> {
        logical(source)
            .into_iter()
            .map(|l| (l.line, l.text))
            .collect()
    }

    #[test]
    fn a_continuation_joins_its_lines_and_loses_their_indentation() {
        let source = "SecRule A \"@rx x\" \\\n    \"id:1,\\\n    pass\"\nSecMarker m\n";
        assert_eq!(
            texts(source),
            [
                (1, "SecRule A \"@rx x\" \"id:1,pass\"".to_owned()),
                (4, "SecMarker m".to_owned())
            ]
        );
    }

    #[test]
    fn comments_and_blank_lines_inside_a_continuation_are_skipped() {
        assert_eq!(texts("a \\\n# note\n\n b\n"), [(1, "a b".to_owned())]);
    }

    #[test]
    fn a_continuation_open_at_the_end_still_yields_its_line() {
        assert_eq!(texts("a \\"), [(1, "a ".to_owned())]);
    }

    #[test]
    fn carriage_returns_are_trimmed() {
        assert_eq!(
            texts("a\r\n# c\r\nb\r\n"),
            [(1, "a".to_owned()), (3, "b".to_owned())]
        );
    }
}
