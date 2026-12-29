// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `cmdLine`: the normalisation `ModSecurity`'s `t:cmdLine` does against command-line evasion.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/cmd_line.go:23-97`; see `NOTICE` (D24).
//!
//! Go copies the input into a new buffer once a byte needs a change. Here the copy starts at the first byte whose
//! output differs from the input, so that a value that only holds candidate characters (`/etc/passwd` has two `/`) is
//! not copied. Coraza's flag is exactly "the output differs from the input", so the two agree.

use super::Transformed;

/// Coraza's `cmdLine` (`cmd_line.go:23-31`): deletes `\`, `"`, `'` and `^`; turns `,`, `;` and whitespace into one
/// space; deletes a space before `/` and `(`; lowercases. The flag is set when a byte was removed, replaced or
/// lowercased (`:39`, `:47`, `:53-54`, `:60`, `:65`, `:75`), which a candidate character alone does not do.
pub(super) fn cmd_line(input: &[u8]) -> Transformed<'_> {
    let Some(pos) = input.iter().position(|&byte| needs_transform(byte)) else {
        return Transformed::unchanged(input);
    };
    // `None` while the output so far is `input[..i]`: Go's `ret` is a copy of it from `pos` on.
    let mut copy: Option<Vec<u8>> = None;
    let mut space = false;
    for (i, &byte) in input.iter().enumerate().skip(pos) {
        match byte {
            // Removed (:45-47). `space` stays as it is.
            b'"' | b'\'' | b'\\' | b'^' => {
                diverge(&mut copy, input, i);
            }
            // Turned into one space (:48-61).
            b' ' | b',' | b';' | b'\t' | b'\r' | b'\n' => {
                if space {
                    // Collapsing consecutive delimiters drops this one (:59-60).
                    diverge(&mut copy, input, i);
                } else {
                    if byte != b' ' {
                        diverge(&mut copy, input, i);
                    }
                    push(&mut copy, b' ');
                    space = true;
                }
            }
            // A space before `/` or `(` goes (:62-70).
            b'/' | b'(' => {
                if space {
                    diverge(&mut copy, input, i).pop();
                }
                space = false;
                push(&mut copy, byte);
            }
            // Lowercased, "copied from unicode.ToLower" (:71-78).
            _ => {
                if byte.is_ascii_uppercase() {
                    diverge(&mut copy, input, i);
                }
                push(&mut copy, byte.to_ascii_lowercase());
                space = false;
            }
        }
    }
    match copy {
        Some(value) => Transformed {
            value: value.into(),
            changed: true,
        },
        None => Transformed::unchanged(input),
    }
}

/// The copy, started from `input[..at]` when it is not yet (the output so far is the input before `at`).
fn diverge<'copy>(copy: &'copy mut Option<Vec<u8>>, input: &[u8], at: usize) -> &'copy mut Vec<u8> {
    copy.get_or_insert_with(|| input.get(..at).unwrap_or_default().to_vec())
}

/// Appends `byte` to the copy, if there is one: until then the output is the input, which already holds it.
fn push(copy: &mut Option<Vec<u8>>, byte: u8) {
    if let Some(copy) = copy {
        copy.push(byte);
    }
}

/// Coraza's `needsTransform` (`cmd_line.go:84-97`): a candidate character is present, not that the value changes.
const fn needs_transform(byte: u8) -> bool {
    matches!(
        byte,
        b'A'..=b'Z'
            | b'"'
            | b'\''
            | b'\\'
            | b'^'
            | b' '
            | b','
            | b';'
            | b'\t'
            | b'\r'
            | b'\n'
            | b'/'
            | b'('
    )
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::*;

    fn run(input: &[u8]) -> (Vec<u8>, bool) {
        let out = cmd_line(input);
        (out.value.into_owned(), out.changed)
    }

    /// `cmd_line_test.go:16-46` (`TestCmdLine`), with its `wantChanged`.
    #[test]
    fn coraza_cases() {
        for (input, want, changed) in [
            (&b""[..], &b""[..], false),
            (b"test", b"test", false),
            (b"/etc/passwd", b"/etc/passwd", false),
            (
                b"/?file=../../etc/passwd",
                b"/?file=../../etc/passwd",
                false,
            ),
            (b"C^OMMAND", b"command", true),
            (b"\"command\"", b"command", true),
            (b"a , b", b"a b", true),
            (b"dir /s", b"dir/s", true),
            (b"a  b", b"a b", true),
            // `testdata/cmdLine.json` (its `ret` of 1 for `test` is not checked by Coraza's harness).
            (b"C^OMMAND /C DIR", b"command/c dir", true),
            (b"C^oMMaNd /C DiR", b"command/c dir", true),
            (b"cmd,/c DiR", b"cmd/c dir", true),
            (b"\"command\" /c DiR", b"command/c dir", true),
        ] {
            assert_eq!(run(input), (want.to_vec(), changed), "{input:?}");
        }
    }

    #[test]
    fn a_value_that_only_holds_candidates_is_not_copied() {
        for input in [&b"/etc/passwd"[..], b"a b", b"f(x)", b"/", b"a/b c"] {
            let out = cmd_line(input);
            assert!(!out.changed, "{input:?}");
            assert!(matches!(out.value, Cow::Borrowed(_)), "{input:?}");
        }
    }

    #[test]
    fn a_removed_quote_does_not_end_a_run_of_spaces() {
        // `space` survives the quote (:45-47): the second space is collapsed, and `/` removes the one before it.
        assert_eq!(run(b"a \" /b"), (b"a/b".to_vec(), true));
        assert_eq!(run(b"a \" b"), (b"a b".to_vec(), true));
    }

    #[test]
    fn a_space_before_a_slash_goes_whatever_made_it() {
        assert_eq!(run(b"a\t/b"), (b"a/b".to_vec(), true));
        assert_eq!(run(b"a;(b"), (b"a(b".to_vec(), true));
        assert_eq!(run(b"a/ /b"), (b"a//b".to_vec(), true));
        // Only the last of a run goes, the rest was collapsed already.
        assert_eq!(run(b" /"), (b"/".to_vec(), true));
    }

    #[test]
    fn high_bytes_and_nul_pass_and_only_ascii_capitals_lower() {
        assert_eq!(run(b"\xc3\x89\0Z"), (b"\xc3\x89\0z".to_vec(), true));
        assert_eq!(run(b"\xc3\x89\0z"), (b"\xc3\x89\0z".to_vec(), false));
    }
}
