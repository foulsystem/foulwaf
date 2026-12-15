//! `normalizePathWin`: `normalizePath` after backslashes become slashes, then the Windows reading of the path.
//!
//! Ported from Coraza v3.8.1+50 (`4e7f9751`) `internal/transformations/normalise_path_win.go:10-137`; see `NOTICE`
//! (D24). Windows drops an NTFS Alternate Data Stream suffix and the trailing dots and spaces of each component, so
//! both go here too. Coraza registers it as `normalisePathWin` and `normalizePathWin`.

use std::borrow::Cow;

use super::Transformed;
use super::normalise_path::normalise_path;

/// Coraza's `normalisePathWin` (`:10-35`): the flag is set when the output differs from the original input (`:30-34`), not from
/// the one with slashes.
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
    let normalised = normalise_path(&slashed).value;
    let without_stream = strip_ads(&normalised);
    let stripped = without_stream.as_deref().unwrap_or(&normalised);
    let value = strip_trailing_dots_and_spaces(stripped);
    let result = value.as_deref().unwrap_or(stripped);
    // What Go's `string` holds is the bytes, so a result equal to a prefix of `data` can borrow from it.
    let output = if data.starts_with(result) {
        Cow::Borrowed(data.get(..result.len()).unwrap_or_default())
    } else {
        Cow::Owned(result.to_vec())
    };
    Transformed::compared(data, output)
}

/// `stripWindowsADS` (`:41-64`): the final path segment ends at its first `:`; a leading drive letter and its colon
/// are left. `None` when nothing is cut.
fn strip_ads(data: &[u8]) -> Option<Vec<u8>> {
    let drive_len =
        if data.get(1) == Some(&b':') && data.first().is_some_and(u8::is_ascii_alphabetic) {
            2
        } else {
            0
        };
    let (prefix, rest) = data.split_at_checked(drive_len)?;
    // The trailing slash would push the component out of the last position (`:47-53`).
    let (rest, trailing_slash) = match rest.strip_suffix(b"/") {
        Some(without) => (without, &b"/"[..]),
        None => (rest, &b""[..]),
    };
    let cut = match rest.iter().rposition(|&byte| byte == b'/') {
        Some(slash) => {
            let segment_start = slash.saturating_add(1);
            let segment = rest.get(segment_start..)?;
            segment
                .iter()
                .position(|&byte| byte == b':')
                .map(|colon| segment_start.saturating_add(colon))
        }
        None => rest.iter().position(|&byte| byte == b':'),
    }?;
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(prefix);
    out.extend_from_slice(rest.get(..cut)?);
    out.extend_from_slice(trailing_slash);
    Some(out)
}

/// `stripWindowsTrailingDotsAndSpaces` (`:74-109`): every component that is not all dots loses its trailing dots
/// and spaces, and goes when nothing is left. `None` when no component ends in a dot or a space.
fn strip_trailing_dots_and_spaces(data: &[u8]) -> Option<Vec<u8>> {
    if !has_trimmable_component(data) {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    let mut wrote_any = false;
    for segment in data.split(|&byte| byte == b'/') {
        let segment = if is_all_dots(segment) {
            segment
        } else {
            let end = segment
                .iter()
                .rposition(|&byte| byte != b'.' && byte != b' ')
                .map_or(0, |last| last.saturating_add(1));
            if end == 0 {
                continue;
            }
            segment.get(..end).unwrap_or_default()
        };
        if wrote_any {
            out.push(b'/');
        }
        out.extend_from_slice(segment);
        wrote_any = true;
    }
    Some(out)
}

/// `hasTrimmableComponent` (`:113-128`).
fn has_trimmable_component(data: &[u8]) -> bool {
    data.split(|&byte| byte == b'/')
        .any(|segment| !is_all_dots(segment) && matches!(segment.last(), Some(b'.' | b' ')))
}

/// `isAllDots` (`:130-137`): true for the empty segment.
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
    fn empty_input_is_unflagged_and_a_clean_path_is_borrowed() {
        assert_eq!(run(""), (Vec::new(), false));
        let out = normalise_path_win(b"/a/b/");
        assert!(matches!(out.value, Cow::Borrowed(_)));
        assert!(!out.changed);
    }
}
