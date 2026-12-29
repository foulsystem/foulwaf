// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The bytes every match of an `@rx` holds: the prefilter of D10, as D265 made it.
//!
//! A match of `(?i)\bsleep\s*\(` holds a `(`, and an `s` or an `S`, and so on. [`needs`] reads these sets from the syntax
//! tree of the byte regex; a value that holds no byte of one of them (`operator/present.rs`) has no match, whichever way
//! the `@rx` reads it: the folded copy of a value (D203) and its characters (D148) have the ASCII bytes of the value, and
//! a non-ASCII one when it has. Compile-time code: it allocates freely, it is not the request path (D51).

use regex_syntax::hir::{Class, Hir, HirKind, Literal};

use crate::operator::ByteSet;

/// Sets of bytes of which every match of `hir` holds at least one each, those that ordinary text lacks most first.
/// None when a match may be empty, or when nothing is known.
pub(super) fn needs(hir: &Hir) -> Vec<ByteSet> {
    let mut sets = required(hir);
    sets.sort_by_key(|&set| commonness(set));
    let mut kept: Vec<ByteSet> = Vec::new();
    for set in sets {
        // A set that holds all of another is met whenever that one is.
        if !kept.iter().any(|&other| set.intersection(other) == other) {
            kept.push(set);
        }
    }
    kept
}

fn required(hir: &Hir) -> Vec<ByteSet> {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => Vec::new(),
        HirKind::Literal(Literal(bytes)) => {
            bytes.iter().map(|&byte| ByteSet::of(&[byte])).collect()
        }
        HirKind::Class(class) => vec![bytes(class)],
        HirKind::Repetition(repetition) if repetition.min == 0 => Vec::new(),
        HirKind::Repetition(repetition) => required(&repetition.sub),
        HirKind::Capture(capture) => required(&capture.sub),
        HirKind::Concat(subs) => subs.iter().flat_map(required).collect(),
        // A match is one of the branches, so it holds a byte of the union of one set of each.
        HirKind::Alternation(subs) => subs
            .iter()
            .map(|sub| required(sub).into_iter().min_by_key(|&set| commonness(set)))
            .try_fold(ByteSet::default(), |union, set| Some(union.union(set?)))
            .into_iter()
            .collect(),
    }
}

/// The bytes `class` takes.
fn bytes(class: &Class) -> ByteSet {
    let ranges: Vec<ByteSet> = match class {
        Class::Bytes(class) => class
            .iter()
            .map(|range| ByteSet::range(range.start().into(), range.end().into()))
            .collect(),
        Class::Unicode(class) => class
            .iter()
            .map(|range| ByteSet::range(range.start().into(), range.end().into()))
            .collect(),
    };
    ranges.into_iter().fold(ByteSet::default(), ByteSet::union)
}

/// How likely ordinary text is to meet `set`: by its letters, digits and space, then by its size.
fn commonness(set: ByteSet) -> (u32, u32) {
    let text = ByteSet::of(b" 0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
    (set.intersection(text).len(), set.len())
}
