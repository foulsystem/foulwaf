// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The XSS differences of Coraza's libinjection-go v0.3.7 from C libinjection v4.0.3 that D62 accepts, as predicates
//! on the input. Shared by `libinjection.rs` (the seam against the oracle) and `score/` (the score against
//! Coraza), so that the two skip the same inputs and no others.
//!
//! The Go port departs from C in the XSS verdict of an input with an attribute name that is `xmlns`, `xlink` or an
//! event handler (`on` and a name), never in the `SQLi` verdict. `isBlackAttr` (`xss_helpers.go:95-127`) removes the
//! NULs of the name, then takes it as black only when all of it is `xmlns`, `xlink` or `on` and an event; C
//! (`libinjection_xss.c:1028-1054`) keeps the NULs (each one uses up one of the bytes compared) and takes a name
//! that starts with one of them (`cstrcasecmp_with_null` compares as many bytes as the shorter string has). So
//! `xmlns:xi` and `onerrora` are black in C and not in Go, and `onerr\0or` is black in Go and not in C.
//!
//! The tokenisers differ on NUL too: C's `h5_is_white` (`libinjection_html5.c:103-112`) is `strchr(" \t\n\v\f\r",
//! ch) != NULL`, which finds the terminator when `ch` is NUL, so a NUL ends a tag name or an attribute name as a space
//! does; Go's `isH5White` (`xss_helpers.go:12-14`) does not. So `<script\0src=...>` is the black tag `script` in C,
//! and `<a\0href="javascript:...">` a black URL, while Go reads one long tag name.
//!
//! And Go's `stateBogusComment2` (`html5.go:44-70`), which looks for the `%>` that ends a `<%` comment, reads the byte
//! after a `%` at `h.pos+index+1` where `index` counts from `pos`, as do the token length and the next position; C
//! (`libinjection_html5.c:625-655`) counts from the `%` it found. The two agree until a `%` that a `>` does not
//! follow, and then read different tokens: ``x=<%= %if True %>49< endi` >`` is XSS in Go and not in C.

/// Whether Go and C can read different tokens after a `<%`: a `%` follows it that a `>` does not.
fn bogus_comment(input: &[u8]) -> bool {
    input
        .windows(2)
        .position(|pair| pair == b"<%")
        .and_then(|at| input.get(at.saturating_add(2)..))
        .is_some_and(|rest| {
            rest.windows(2)
                .any(|pair| pair.first() == Some(&b'%') && pair.get(1) != Some(&b'>'))
        })
}

/// Whether `input` can make C say XSS where Go does not: it has a NUL, which C reads as white space, a `<%` comment
/// Go reads otherwise, or `xmlns`, `xlink`, or `on` and a letter that starts a name (the byte before `on` is not a
/// letter or a digit).
pub(crate) fn ours_only(input: &[u8]) -> bool {
    if input.contains(&0) || bogus_comment(input) {
        return true;
    }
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

/// Whether `input` can make Go say XSS where C does not: it has a NUL, which Go removes from a name and C compares,
/// or a `<%` comment Go reads otherwise.
pub(crate) fn theirs_only(input: &[u8]) -> bool {
    input.contains(&0) || bogus_comment(input)
}
