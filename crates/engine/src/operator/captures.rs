//! The captures of `@rx`, `@pm` and `@detectSQLi`: ranges into the value they matched, or the `SQLi` fingerprint.

use super::libinjection::Fingerprint;

/// How many captures a match can hand out: `TX:0` to `TX:9`, the most `@pm` writes (`pm.rs`).
pub(crate) const CAPACITY: usize = 10;

/// How many groups an `@rx` hands out: 0 to 8.
///
/// Coraza stops before group 9 (`coraza 4e7f9751:internal/operators/rx.go:161-163` and `:203-205`: `if i == 9 {
/// return true }` runs before the write), so `TX:9` is never set by an `@rx`. `ModSecurity` sets it; CRS reads none
/// above `TX:2`. Ours is Coraza's.
pub(crate) const MAX_GROUPS: usize = 9;

/// The groups of the last matching `@rx` (or the matches of an `@pm`), borrowed from the value it ran on.
///
/// # The seam with the evaluator (M0.8)
///
/// A link with the `capture` action passes one `Captures` to [`Bound::matches`]; after a `true` it holds what Coraza
/// writes to the transaction collection (`rx.go:149-172`): for each index `i` in `0..len()`, `TX:i` is set to group
/// `i`, or to the empty string when the group did not take part in the match. `TX:i` for `i >= len()` is left as it
/// was. [`Captures::iter`] yields exactly those values in index order.
///
/// Matching is zero-copy, writing is not (D57): the groups are views into the value, and the value is a view into
/// the collections (a [`Selected`](crate::state::select::Selected)) or into the transformation cache, and the
/// writes take `&mut` of the collections. So on a match the evaluator copies each group ([`Captures::owned`]), lets
/// the selection go, and then calls `Collections::set_capture` with the copies. That costs one allocation per
/// group of a matched capturing rule, and nothing on the rules that do not match (D51).
///
/// Coraza writes them whenever the regex matches, before `!` is applied, and so does [`Bound::matches`]. After a
/// `false` the value is empty. The same `Captures` is reused from one evaluation to the next.
///
/// # Lifetimes
///
/// `Captures<'v>` is invariant in `'v`, since [`Bound::matches`] takes `&mut Captures<'v>`: one `Captures` serves
/// values of one lifetime. The value usually lives in the transformation cache, whose `ensure` takes `&mut` to fill
/// the next value; so the groups of one value must be consumed (copied, or dropped) before the next value is
/// requested, and a `Captures` must not be kept across it.
///
/// [`Bound::matches`]: super::Bound::matches
#[derive(Clone, Copy, Debug)]
pub(crate) struct Captures<'v> {
    groups: Groups<'v>,
    len: usize,
}

/// Where the captures are: in the value, or in the one thing an operator makes up.
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a `Captures` lives on the stack and is `Copy`; boxing the spans would allocate per match (D7)"
)]
enum Groups<'v> {
    /// `(start, end)` of each group in `value`; `None` for a group that did not take part.
    Spans {
        value: &'v [u8],
        spans: [Option<(usize, usize)>; CAPACITY],
    },
    /// What `@detectSQLi` writes to `TX:0`: not a part of the value, so the capture holds it.
    Fingerprint(Fingerprint),
}

impl Default for Captures<'_> {
    fn default() -> Self {
        Self {
            groups: Groups::Spans {
                value: &[],
                spans: [None; CAPACITY],
            },
            len: 0,
        }
    }
}

impl Captures<'_> {
    /// The number of captures to write: the groups of an `@rx` including group 0, the matches of an `@pm`, or 1 for
    /// the fingerprint of `@detectSQLi`.
    #[cfg(test)]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// Whether there is nothing to write.
    #[cfg(test)]
    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Group `index`: empty when it did not take part, `None` at or past [`Captures::len`].
    pub(crate) fn get(&self, index: usize) -> Option<&[u8]> {
        if index >= self.len {
            return None;
        }
        match &self.groups {
            Groups::Spans { value, spans } => {
                let span = spans.get(index).copied().flatten();
                Some(
                    span.and_then(|(start, end)| value.get(start..end))
                        .unwrap_or_default(),
                )
            }
            Groups::Fingerprint(fingerprint) => Some(fingerprint.as_bytes()),
        }
    }

    /// The groups in index order: the value of `TX:0`, `TX:1`, and so on.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &[u8]> {
        (0..self.len).map(|index| self.get(index).unwrap_or_default())
    }

    /// The groups copied out of the value, in index order: what the evaluator keeps when the selection that lent the
    /// value is dropped.
    pub(crate) fn owned(&self) -> Vec<Vec<u8>> {
        self.iter().map(<[u8]>::to_vec).collect()
    }

    /// Forgets the last match.
    pub(crate) fn clear(&mut self) {
        self.len = 0;
    }

    /// Takes the one capture of a `@detectSQLi` match: `TX:0` is the fingerprint.
    pub(crate) fn fill_fingerprint(&mut self, fingerprint: Fingerprint) {
        self.groups = Groups::Fingerprint(fingerprint);
        self.len = 1;
    }
}

impl<'v> Captures<'v> {
    /// Takes the groups of a match on `value`, `groups(i)` being the span of group `i`.
    pub(crate) fn fill(
        &mut self,
        value: &'v [u8],
        group_count: usize,
        groups: impl Fn(usize) -> Option<(usize, usize)>,
    ) {
        let mut spans = [None; CAPACITY];
        for (index, slot) in spans.iter_mut().enumerate() {
            *slot = groups(index);
        }
        self.groups = Groups::Spans { value, spans };
        self.len = group_count.min(CAPACITY);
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

    #[test]
    fn clear_forgets() {
        let mut captures = Captures::default();
        captures.fill(b"x", 1, |_| Some((0, 1)));
        captures.clear();
        assert!(captures.is_empty());
        assert_eq!(captures.iter().count(), 0);
    }
}
