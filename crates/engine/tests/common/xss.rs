//! The one XSS difference of Coraza's libinjection-go v0.3.7 from C libinjection v4.0.3 that D62 accepts, as a
//! predicate on the input. Shared by `libinjection.rs` (the seam against the oracle) and `score/` (the score against
//! Coraza), so that the two skip the same inputs and no others.
//!
//! The Go port departs from C in the XSS verdict of an input with an attribute name that is `xmlns`, `xlink` or an
//! event handler (`on` and a name), never in the `SQLi` verdict. `isBlackAttr` (`xss_helpers.go:95-127`) removes the
//! NULs of the name, then takes it as black only when all of it is `xmlns`, `xlink` or `on` and an event; C
//! (`libinjection_xss.c:1028-1054`) keeps the NULs (each one uses up one of the bytes compared) and takes a name
//! that starts with one of them (`cstrcasecmp_with_null` compares as many bytes as the shorter string has). So
//! `xmlns:xi` and `onerrora` are black in C and not in Go, and `onerr\0or` is black in Go and not in C.

/// Whether `input` can make C say XSS where Go does not: it has `xmlns`, `xlink`, or `on` and a letter that starts
/// a name (the byte before `on` is not a letter or a digit).
pub(crate) fn ours_only(input: &[u8]) -> bool {
    let lower = input.to_ascii_lowercase();
    let has = |needle: &[u8]| lower.windows(needle.len()).any(|window| window == needle);
    has(b"xmlns")
        || has(b"xlink")
        || lower.iter().enumerate().any(|(at, byte)| {
            let name_start = at
                .checked_sub(1)
                .and_then(|before| lower.get(before))
                .is_none_or(|before| !before.is_ascii_alphanumeric());
            name_start
                && *byte == b'o'
                && lower.get(at.saturating_add(1)) == Some(&b'n')
                && lower
                    .get(at.saturating_add(2))
                    .is_some_and(u8::is_ascii_alphabetic)
        })
}

/// Whether `input` can make Go say XSS where C does not: it has a NUL, which Go removes from a name and C compares.
pub(crate) fn theirs_only(input: &[u8]) -> bool {
    input.contains(&0)
}
