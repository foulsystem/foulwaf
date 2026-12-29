// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The captures of `@rx`, `@pm` and `@detectSQLi`: the groups of a match, or the `SQLi` fingerprint.

use super::libinjection::Fingerprint;

/// How many captures a match can hand out: `TX:0` to `TX:9`, the groups 0 to 9 of an `@rx`. Coraza stops at group 10
/// (`coraza v3.9.0:internal/operators/rx.go:258-260` and `:302-304`: `if i == 10 { return true }` runs before the
/// write; `8fae0d03`).
pub(crate) const CAPACITY: usize = 10;

/// The groups of the last matching `@rx` (or the first match of an `@pm`), copied out of the value it ran on.
///
/// A link with the `capture` action passes one `Captures` to [`Bound::matches`]; after a `true`, or after a `false`
/// of a negated link whose operator matched (D140), it holds what Coraza writes to the transaction collection
/// (`rx.go:245-273`): `TX:i` is set to group `i`, or to the empty string when the group did not take part in the
/// match. A `TX:i` past the last group is left as it was. An operator that does not match leaves the `Captures` as it
/// was, which is empty because the evaluator passes a new one for each value it runs the operator on.
///
/// The value borrows the collections or the transformation cache, and the writes take `&mut` of the collections, so
/// the groups are copies (D57): one allocation per group of a matched capturing rule, and nothing on the rules that
/// do not match (D51).
///
/// [`Bound::matches`]: super::Bound::matches
#[derive(Debug, Default)]
pub(crate) struct Captures(Vec<Vec<u8>>);

impl Captures {
    /// The groups in index order: the value of `TX:0`, `TX:1`, and so on.
    pub(crate) fn into_groups(self) -> Vec<Vec<u8>> {
        self.0
    }

    /// Takes the one capture of a `@detectSQLi` match: `TX:0` is the fingerprint.
    pub(crate) fn fill_fingerprint(&mut self, fingerprint: Fingerprint) {
        self.0 = vec![fingerprint.as_bytes().to_vec()];
    }

    /// Takes the groups of a match on `value`, `groups(i)` being the span of group `i`.
    pub(crate) fn fill(
        &mut self,
        value: &[u8],
        group_count: usize,
        groups: impl Fn(usize) -> Option<(usize, usize)>,
    ) {
        self.0 = (0..group_count.min(CAPACITY))
            .map(|index| {
                groups(index)
                    .and_then(|(start, end)| value.get(start..end))
                    .unwrap_or_default()
                    .to_vec()
            })
            .collect();
    }
}

/// What the tests read of the groups.
#[cfg(test)]
impl Captures {
    /// How many groups it holds.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it holds no group.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The group `index`.
    pub(crate) fn get(&self, index: usize) -> Option<&[u8]> {
        self.0.get(index).map(Vec::as_slice)
    }

    /// The groups, in index order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &[u8]> {
        self.0.iter().map(Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_are_slices_of_the_value() {
        let mut captures = Captures::default();
        let spans = [Some((0, 6)), Some((0, 3)), None];
        captures.fill(b"abcdef", 3, |i| spans.get(i).copied().flatten());
        let got: Vec<&[u8]> = captures.iter().collect();
        assert_eq!(got, [&b"abcdef"[..], b"abc", b""]);
        assert_eq!(captures.len(), 3);
        assert_eq!(captures.get(3), None);
    }

    #[test]
    fn at_most_ten_captures() {
        let mut captures = Captures::default();
        captures.fill(b"x", 12, |_| Some((0, 1)));
        assert_eq!(captures.len(), CAPACITY);
        assert_eq!(captures.iter().count(), CAPACITY);
    }

    #[test]
    fn the_fingerprint_is_one_capture() {
        let mut captures = Captures::default();
        let fingerprint =
            super::super::libinjection::detect_sqli(b"1' or 1=1--").expect("injection");
        captures.fill_fingerprint(fingerprint);
        assert_eq!(captures.len(), 1);
        assert_eq!(captures.get(0), Some(fingerprint.as_bytes()));
        assert_eq!(captures.get(1), None);
        captures.fill(b"x", 1, |_| Some((0, 1)));
        assert_eq!(captures.get(0), Some(&b"x"[..]));
    }
}
