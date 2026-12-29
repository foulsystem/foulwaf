// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Go's `path.Clean`, which `normalisePath` calls.
//!
//! Ported from Go 1.26.1 `src/path/path.go:16-138` (`lazybuf` and `Clean`); see `NOTICE` (D24). The Go source is
//! BSD-3-Clause, by The Go Authors.

/// What [`clean`] returns.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Cleaned {
    /// `"."`: the path was empty, or cleaned to nothing.
    Dot,
    /// The first `n` bytes of the path.
    Prefix(usize),
    /// A path that is not a prefix of the input.
    Owned(Vec<u8>),
}

impl Cleaned {
    /// The cleaned path as bytes; `path` is what [`clean`] was given.
    pub(super) fn bytes<'path>(&'path self, path: &'path [u8]) -> &'path [u8] {
        match self {
            Self::Dot => b".",
            Self::Prefix(len) => path.get(..*len).unwrap_or_default(),
            Self::Owned(bytes) => bytes,
        }
    }
}

/// `lazybuf` (`path.go:16-51`): the output, which stays a prefix of the input, and so unallocated, as long as it can.
struct LazyBuf<'path> {
    s: &'path [u8],
    buf: Option<Vec<u8>>,
    w: usize,
}

impl LazyBuf<'_> {
    /// `index` (:26-31). Go reads below `w` only, where the byte exists.
    fn index(&self, i: usize) -> u8 {
        let byte = match &self.buf {
            Some(buf) => buf.get(i),
            None => self.s.get(i),
        };
        byte.copied().unwrap_or_default()
    }

    /// `append` (:33-44).
    fn append(&mut self, c: u8) {
        if self.buf.is_none() {
            if self.s.get(self.w) == Some(&c) {
                self.w = self.w.saturating_add(1);
                return;
            }
            // Go copies `s[:w]` into a buffer of `len(s)`; the rest is written before it is read.
            self.buf = Some(self.s.to_vec());
        }
        if let Some(slot) = self.buf.as_mut().and_then(|buf| buf.get_mut(self.w)) {
            *slot = c;
        }
        self.w = self.w.saturating_add(1);
    }

    /// [`Self::append`] of each byte of `element`, at once while the output is still the input's own bytes (D265).
    fn append_all(&mut self, element: &[u8]) {
        let end = self.w.saturating_add(element.len());
        if self.buf.is_none() && self.s.get(self.w..end) == Some(element) {
            self.w = end;
            return;
        }
        for &byte in element {
            self.append(byte);
        }
    }

    /// `string` (:46-51).
    fn into_cleaned(self) -> Cleaned {
        match self.buf {
            None => Cleaned::Prefix(self.w),
            Some(mut buf) => {
                buf.truncate(self.w);
                Cleaned::Owned(buf)
            }
        }
    }
}

/// `path.Clean` (`path.go:72-138`): the shortest equivalent path by lexical processing. Multiple slashes become
/// one, `.` elements go, `..` elements go with the element before them, and a rooted path loses a leading `..`.
///
/// Go steps `r` over the path by hand, a slash or an element at a time (:93-129). Here `split` hands over the
/// elements, so no loop can stand still: each one is consumed whatever the arm, and the backtrack for a `..` searches
/// a bounded range.
pub(super) fn clean(path: &[u8]) -> Cleaned {
    let rooted = path.first() == Some(&b'/');

    // Invariants (:80-84): `out.w` is the next byte of the output to write, `dotdot` the index in the output where
    // `..` must stop, the leading slash or a leading `../../..` prefix.
    let mut out = LazyBuf {
        s: path,
        buf: None,
        w: 0,
    };
    let mut dotdot = 0_usize;
    if rooted {
        out.append(b'/');
        dotdot = 1;
    }

    for element in path.split(|&byte| byte == b'/') {
        match element {
            // Empty path element (:94-96) and `.` element (:97-99).
            b"" | b"." => {}
            // `..` element (:100-118).
            b".." => {
                if out.w > dotdot {
                    // Can backtrack, to the last slash after `dotdot`, or to `dotdot` (:104-108).
                    out.w = (dotdot.saturating_add(1)..out.w)
                        .rev()
                        .find(|&w| out.index(w) == b'/')
                        .unwrap_or(dotdot);
                } else if !rooted {
                    // Cannot backtrack, but not rooted, so append a `..` element.
                    if out.w > 0 {
                        out.append(b'/');
                    }
                    out.append(b'.');
                    out.append(b'.');
                    dotdot = out.w;
                }
            }
            // A real path element (:119-129): a slash first if needed, then the element.
            _ => {
                if (rooted && out.w != 1) || (!rooted && out.w != 0) {
                    out.append(b'/');
                }
                out.append_all(element);
            }
        }
    }

    // Turn an empty string into "." (:132-135). An empty path comes here too, its one empty element writing nothing.
    if out.w == 0 {
        return Cleaned::Dot;
    }
    out.into_cleaned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(path: &str) -> Vec<u8> {
        clean(path.as_bytes()).bytes(path.as_bytes()).to_vec()
    }

    /// The cases of `path_test.go`'s `cleantests` (go1.26.1 `path/path_test.go:15-`), the ones that exercise each rule.
    #[test]
    fn follows_go() {
        for (path, cleaned) in [
            ("", "."),
            ("abc", "abc"),
            ("abc/def", "abc/def"),
            ("a/b/c", "a/b/c"),
            (".", "."),
            ("..", ".."),
            ("../..", "../.."),
            ("../../abc", "../../abc"),
            ("/abc", "/abc"),
            ("/", "/"),
            ("abc/", "abc"),
            ("abc/def/", "abc/def"),
            ("./", "."),
            ("../", ".."),
            ("/abc/", "/abc"),
            ("abc//def//ghi", "abc/def/ghi"),
            ("//abc", "/abc"),
            ("///abc", "/abc"),
            ("abc/./def", "abc/def"),
            ("/./abc/def", "/abc/def"),
            ("abc/.", "abc"),
            ("abc/def/ghi/../jkl", "abc/def/jkl"),
            ("abc/def/../ghi/../jkl", "abc/jkl"),
            ("abc/def/..", "abc"),
            ("abc/def/../..", "."),
            ("/abc/def/../..", "/"),
            ("abc/def/../../..", ".."),
            ("/abc/def/../../..", "/"),
            ("abc/def/../../../ghi/jkl/../../../mno", "../../mno"),
            ("/../abc", "/abc"),
            ("a/../b:/../../c", "../c"),
            // The last element is where it was in the path, but the output has left the path since.
            ("a/xy/../zw/../xy", "a/xy"),
        ] {
            assert_eq!(run(path), cleaned.as_bytes(), "{path:?}");
        }
    }

    #[test]
    fn an_output_that_is_a_prefix_allocates_nothing() {
        assert_eq!(clean(b"/a/b/"), Cleaned::Prefix(4));
        assert_eq!(clean(b"a//"), Cleaned::Prefix(1));
        assert!(matches!(clean(b"a/../b"), Cleaned::Owned(_)));
        assert_eq!(clean(b"a/.."), Cleaned::Dot);
    }
}
