// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `normalizePathWin`: `normalizePath` after backslashes become slashes, then the Windows reading of the path.
//!
//! Ported from Coraza v3.9.0 `internal/transformations/normalise_path_win.go:10-198`; see `NOTICE` (D24). Windows
//! drops an NTFS Alternate Data Stream suffix, a directory index stream suffix, and the trailing dots and spaces of
//! each component, so these go here too. A drive-relative path (`C:..\x`) keeps its drive out of `normalizePath`.
//! Coraza registers it as `normalisePathWin` and `normalizePathWin`.

use std::borrow::Cow;

use super::Transformed;
use super::normalise_path::normalise_path;

/// Coraza's `normalisePathWin` (`:10-44`): the flag is set when the output differs from the original input
/// (`:39-43`), not from the one with slashes.
pub(super) fn normalise_path_win(data: &[u8]) -> Transformed<'_> {
    if data.is_empty() {
        return Transformed::unchanged(data);
    }
    let slashed: Cow<'_, [u8]> = if data.contains(&b'\\') {
        Cow::Owned(
            data.iter()
                .map(|&byte| if byte == b'\\' { b'/' } else { byte })
                .collect(),
        )
    } else {
        Cow::Borrowed(data)
    };
    // The drive of a drive-relative path is no part of a component name (`:16-24`, GHSA-6vgf).
    let clean = after_drive(&slashed, |rest| normalise_path(rest).value);
    // Trailing dots and spaces go before and after the stream suffix: either may expose what the other removes
    // (`:33-37`).
    let trimmed = after_drive(&clean, strip_trailing_dots_and_spaces);
    let without_stream = strip_ads(&trimmed);
    let result = after_drive(&without_stream, strip_trailing_dots_and_spaces);
    // What Go's `string` holds is the bytes, so a result equal to a prefix of `data` can borrow from it.
    let output = if data.starts_with(&result) {
        Cow::Borrowed(data.get(..result.len()).unwrap_or_default())
    } else {
        Cow::Owned(result.into_owned())
    };
    Transformed::compared(data, output)
}

/// `step` applied to `data` after its drive, when `splitRelativeDrive` (`:46-53`) splits one off: a letter and a
/// colon followed by something other than a slash. `step` borrows only a prefix of what it is given, and keeps a bare
/// drive and an empty value as they are, so splitting a bare drive too, which Go's `len(data) > 2` does not, changes
/// nothing.
fn after_drive<'input>(
    data: &'input [u8],
    step: impl FnOnce(&'input [u8]) -> Cow<'input, [u8]>,
) -> Cow<'input, [u8]> {
    let drive_len = if has_drive(data) && data.get(2) != Some(&b'/') {
        2
    } else {
        0
    };
    let Some((drive, rest)) = data.split_at_checked(drive_len) else {
        return Cow::Borrowed(data);
    };
    match step(rest) {
        Cow::Borrowed(kept) => Cow::Borrowed(
            data.get(..drive_len.saturating_add(kept.len()))
                .unwrap_or_default(),
        ),
        Cow::Owned(stepped) => Cow::Owned([drive, &stepped].concat()),
    }
}

/// Whether `data` starts with an ASCII letter and a colon (`:49`, `:64`).
fn has_drive(data: &[u8]) -> bool {
    data.get(1) == Some(&b':') && data.first().is_some_and(u8::is_ascii_alphabetic)
}

/// `stripWindowsADS` (`:62-103`): the final path segment ends at its first `:`, and the other segments lose a
/// directory index stream suffix; a leading drive letter and its colon are left.
fn strip_ads(data: &[u8]) -> Cow<'_, [u8]> {
    let prefix_len = if has_drive(data) { 2 } else { 0 };
    let Some((prefix, rest)) = data.split_at_checked(prefix_len) else {
        return Cow::Borrowed(data);
    };
    // The trailing slash would push the component out of the last position (`:68-74`).
    let (rest, trailing_slash) = match rest.strip_suffix(b"/") {
        Some(without) => (without, &b"/"[..]),
        None => (rest, &b""[..]),
    };
    if !rest.contains(&b':') {
        return Cow::Borrowed(data);
    }
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(prefix);
    let last = match rest.iter().rposition(|&byte| byte == b'/') {
        Some(slash) => {
            for segment in rest
                .get(..slash)
                .unwrap_or_default()
                .split(|&byte| byte == b'/')
            {
                out.extend_from_slice(trim_directory_stream(segment));
                out.push(b'/');
            }
            rest.get(slash.saturating_add(1)..).unwrap_or_default()
        }
        None => rest,
    };
    let stream = last.iter().position(|&byte| byte == b':');
    out.extend_from_slice(stream.and_then(|colon| last.get(..colon)).unwrap_or(last));
    out.extend_from_slice(trailing_slash);
    Cow::Owned(out)
}

/// `trimDirectoryStream` (`:107-114`): a directory index stream suffix goes, its case ignored.
fn trim_directory_stream(segment: &[u8]) -> &[u8] {
    for suffix in [&b"::$INDEX_ALLOCATION"[..], b":$I30:$INDEX_ALLOCATION"] {
        if let Some(split) = segment.len().checked_sub(suffix.len())
            && let Some((kept, tail)) = segment.split_at_checked(split)
            && tail.eq_ignore_ascii_case(suffix)
        {
            return kept;
        }
    }
    segment
}

/// `stripWindowsTrailingDotsAndSpaces` (`:124-166`): every component that is not all dots loses its trailing dots
/// and spaces, and goes when nothing is left; a blank first or last component leaves its slash.
fn strip_trailing_dots_and_spaces(data: &[u8]) -> Cow<'_, [u8]> {
    if !has_trimmable_component(data) {
        return Cow::Borrowed(data);
    }
    let mut out = Vec::with_capacity(data.len());
    let mut wrote_any = false;
    let mut lead = false;
    let mut segments = data.split(|&byte| byte == b'/').peekable();
    while let Some(segment) = segments.next() {
        let last = segments.peek().is_none();
        let segment = if is_all_dots(segment) {
            segment
        } else {
            let end = segment
                .iter()
                .rposition(|&byte| byte != b'.' && byte != b' ')
                .map_or(0, |kept| kept.saturating_add(1));
            if end == 0 {
                if !last && !wrote_any {
                    lead = true;
                } else if last && (wrote_any || lead) {
                    out.push(b'/');
                }
                continue;
            }
            segment.get(..end).unwrap_or_default()
        };
        if wrote_any || lead {
            out.push(b'/');
        }
        out.extend_from_slice(segment);
        wrote_any = true;
    }
    Cow::Owned(out)
}

/// `hasTrimmableComponent` (`:170-185`).
fn has_trimmable_component(data: &[u8]) -> bool {
    data.split(|&byte| byte == b'/')
        .any(|segment| !is_all_dots(segment) && matches!(segment.last(), Some(b'.' | b' ')))
}

/// `isAllDots` (`:187-194`): true for the empty segment.
fn is_all_dots(segment: &[u8]) -> bool {
    segment.iter().all(|&byte| byte == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(input: &str) -> (Vec<u8>, bool) {
        let out = normalise_path_win(input.as_bytes());
        (out.value.into_owned(), out.changed)
    }

    #[test]
    fn backslashes_become_slashes_and_the_flag_sees_the_original() {
        assert_eq!(run(r"a\b"), (b"a/b".to_vec(), true));
        assert_eq!(run(r"..\..\boot.ini"), (b"../../boot.ini".to_vec(), true));
        assert_eq!(run("a/b"), (b"a/b".to_vec(), false));
    }

    #[test]
    fn a_stream_suffix_is_cut_from_the_last_segment() {
        assert_eq!(run("file.txt::$DATA"), (b"file.txt".to_vec(), true));
        assert_eq!(
            run("/dir:x/file.txt:hidden"),
            (b"/dir:x/file.txt".to_vec(), true)
        );
        assert_eq!(run("dir/file:s/"), (b"dir/file/".to_vec(), true));
        assert_eq!(run("ab:c"), (b"ab".to_vec(), true));
        // `a:` is a drive, and the drive is left alone.
        assert_eq!(run("a:b"), (b"a:b".to_vec(), false));
        assert_eq!(run(":"), (Vec::new(), true));
    }

    #[test]
    fn a_drive_letter_is_left_alone() {
        assert_eq!(run(r"C:\x\y.txt"), (b"C:/x/y.txt".to_vec(), true));
        assert_eq!(run("C:"), (b"C:".to_vec(), false));
        assert_eq!(run("C:/a:b"), (b"C:/a".to_vec(), true));
        // Only an ASCII letter makes a drive; only the last segment is cut, so this stays.
        assert_eq!(run("1:/a"), (b"1:/a".to_vec(), false));
        assert_eq!(run("1:a"), (b"1".to_vec(), true));
    }

    #[test]
    fn trailing_dots_and_spaces_go_from_each_component() {
        assert_eq!(run("a. /b.. /c"), (b"a/b/c".to_vec(), true));
        assert_eq!(run("file.txt."), (b"file.txt".to_vec(), true));
        assert_eq!(run("file.txt "), (b"file.txt".to_vec(), true));
        // A component of dots only is navigation: path.Clean has already resolved it where it could.
        assert_eq!(run("../a"), (b"../a".to_vec(), false));
        // A component of spaces goes.
        assert_eq!(run("a/ /b"), (b"a/b".to_vec(), true));
    }

    #[test]
    fn a_blank_first_or_last_component_leaves_its_slash() {
        assert_eq!(run(" /x"), (b"/x".to_vec(), true));
        assert_eq!(run(" / /x"), (b"/x".to_vec(), true));
        assert_eq!(run("x/ "), (b"x/".to_vec(), true));
        assert_eq!(run(" / "), (b"/".to_vec(), true));
        assert_eq!(run(" "), (Vec::new(), true));
    }

    #[test]
    fn a_drive_relative_path_keeps_its_drive_out_of_the_cleaning() {
        assert_eq!(run(r"C:..\x"), (b"C:../x".to_vec(), true));
        assert_eq!(run("C:a/../b"), (b"C:b".to_vec(), true));
        assert_eq!(run("C:x. "), (b"C:x".to_vec(), true));
        assert_eq!(run("C:x:s"), (b"C:x".to_vec(), true));
        // A drive followed by a slash is an absolute path, cleaned whole.
        assert_eq!(run("C:/../x"), (b"x".to_vec(), true));
    }

    #[test]
    fn a_directory_index_stream_goes_from_the_other_segments() {
        assert_eq!(run("dir::$INDEX_ALLOCATION/x"), (b"dir/x".to_vec(), true));
        assert_eq!(
            run("/a/dir:$i30:$index_allocation/x:s"),
            (b"/a/dir/x".to_vec(), true)
        );
        // Another colon in a middle segment stays.
        assert_eq!(run("a:b/c:d"), (b"a:b/c".to_vec(), true));
        assert_eq!(run("dir::$INDEX_ALLOCATION./x"), (b"dir/x".to_vec(), true));
    }

    #[test]
    fn empty_input_is_unflagged_and_a_clean_path_is_borrowed() {
        assert_eq!(run(""), (Vec::new(), false));
        let out = normalise_path_win(b"/a/b/");
        assert!(matches!(out.value, Cow::Borrowed(_)));
        assert!(!out.changed);
    }
}
