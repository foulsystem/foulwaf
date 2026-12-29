// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The values of a data section (`MaxMind-DB-spec.md` § Output Data Section); the metadata is one too.
//!
//! A position is the rest of the section from there, so that no read computes an offset.

use crate::FormatError;

/// How many values one lookup, or the metadata, may read or step over. The largest Country record of the
/// test databases needs 99, and MaxMind's largest of any kind a few hundred (§ Maximum Decoded Value Count).
pub(crate) const BUDGET: u32 = 1024;

/// A value, its payload read; the entries of a map or an array follow it.
enum Value<'file> {
    Pointer(usize),
    String(&'file [u8]),
    Unsigned(u64),
    Map(usize),
    Array(usize),
    /// A type no field has: its payload is stepped over, not checked.
    Other,
}

/// Reads the values of one section within one budget.
pub(crate) struct Decoder<'file> {
    section: &'file [u8],
    budget: u32,
}

impl<'file> Decoder<'file> {
    pub(crate) fn new(section: &'file [u8]) -> Self {
        Self {
            section,
            budget: BUDGET,
        }
    }

    /// Gives each key of the map at `rest`, or behind the pointer there, to `field`, which reads or steps over its
    /// value. The keys are bytes: checking each as UTF-8 would let a few pointers to one long key cost much.
    pub(crate) fn map<E: From<FormatError>>(
        &mut self,
        rest: &mut &'file [u8],
        mut field: impl FnMut(&mut Self, &'file [u8], &mut &'file [u8]) -> Result<(), E>,
    ) -> Result<(), E> {
        let (value, mut followed) = self.wanted(rest)?;
        let Value::Map(count) = value else {
            return Err(FormatError::UnexpectedType.into());
        };
        let entries = followed.as_mut().unwrap_or(rest);
        for _ in 0..count {
            let key = self.string(entries)?;
            field(self, key, entries)?;
        }
        Ok(())
    }

    /// The bytes of the string at `rest`, which the caller checks as UTF-8 if it keeps them.
    pub(crate) fn string(&mut self, rest: &mut &'file [u8]) -> Result<&'file [u8], FormatError> {
        match self.wanted(rest)? {
            (Value::String(bytes), _) => Ok(bytes),
            _ => Err(FormatError::UnexpectedType),
        }
    }

    /// The unsigned integer of 16, 32 or 64 bits at `rest`.
    pub(crate) fn unsigned(&mut self, rest: &mut &'file [u8]) -> Result<u64, FormatError> {
        match self.wanted(rest)? {
            (Value::Unsigned(number), _) => Ok(number),
            _ => Err(FormatError::UnexpectedType),
        }
    }

    /// Steps over the value at `rest` with all it holds, and follows no pointer: a loop over the count of values left,
    /// so that nesting costs no stack.
    pub(crate) fn step_over(&mut self, rest: &mut &'file [u8]) -> Result<(), FormatError> {
        let mut left: usize = 1;
        while let Some(others) = left.checked_sub(1) {
            let entries = match self.next(rest)? {
                Value::Map(count) => count.saturating_mul(2),
                Value::Array(count) => count,
                _ => 0,
            };
            left = others.saturating_add(entries);
        }
        Ok(())
    }

    /// The value at `rest`; behind a pointer, the value it points to and the position after that one. A pointer to a
    /// pointer is illegal (§ pointer), so one hop is enough and no cycle can form.
    fn wanted(
        &mut self,
        rest: &mut &'file [u8],
    ) -> Result<(Value<'file>, Option<&'file [u8]>), FormatError> {
        let value = self.next(rest)?;
        let Value::Pointer(offset) = value else {
            return Ok((value, None));
        };
        let mut target = self.section.get(offset..).ok_or(FormatError::Truncated)?;
        match self.next(&mut target)? {
            Value::Pointer(_) => Err(FormatError::PointerToPointer),
            value => Ok((value, Some(target))),
        }
    }

    /// Reads one value at `rest` (§ Data Field Format). A value of an unknown type is stepped over as if its size
    /// were in bytes, then refused.
    fn next(&mut self, rest: &mut &'file [u8]) -> Result<Value<'file>, FormatError> {
        self.budget = self.budget.checked_sub(1).ok_or(FormatError::Budget)?;
        let control = byte(rest)?;
        let low = usize::from(control & 0b1_1111);
        let kind = match control >> 5 {
            0 => match byte(rest)? {
                // Seven more would make it a map.
                0 => 0,
                extended => extended.saturating_add(7),
            },
            1 => return pointer(low, rest),
            kind => kind,
        };
        let size = match low {
            29 => number(rest, 1)?.saturating_add(29),
            30 => number(rest, 2)?.saturating_add(285),
            31 => number(rest, 3)?.saturating_add(65_821),
            size => size,
        };
        match kind {
            2 => Ok(Value::String(take(rest, size)?)),
            5 => unsigned(rest, size, 2),
            6 => unsigned(rest, size, 4),
            9 => unsigned(rest, size, 8),
            7 => Ok(Value::Map(size)),
            11 => Ok(Value::Array(size)),
            // The size of a boolean is its value.
            14 => Ok(Value::Other),
            // A double, bytes, a signed or a 128-bit integer, a float.
            3 | 4 | 8 | 10 | 15 => take(rest, size).map(|_| Value::Other),
            _ => take(rest, size).and(Err(FormatError::UnknownType)),
        }
    }
}

/// The pointer whose control byte ends in `low`: two bits of size, then three of value (§ Pointers).
fn pointer<'file>(low: usize, rest: &mut &'file [u8]) -> Result<Value<'file>, FormatError> {
    let (unit, count, base) = match low >> 3 {
        0 => (1 << 8, 1, 0),
        1 => (1 << 16, 2, 2048),
        2 => (1 << 24, 3, 526_336),
        _ => (0, 4, 0),
    };
    let high = (low & 0b111).saturating_mul(unit);
    let offset = number(rest, count)?.saturating_add(high);
    Ok(Value::Pointer(offset.saturating_add(base)))
}

/// An unsigned integer of `size` bytes, of a type of `width` bytes.
fn unsigned<'file>(
    rest: &mut &'file [u8],
    size: usize,
    width: usize,
) -> Result<Value<'file>, FormatError> {
    if size > width {
        return Err(FormatError::Integer);
    }
    take(rest, size).map(|bytes| Value::Unsigned(big_endian(bytes)))
}

/// The next `count` bytes as a size or an offset.
fn number(rest: &mut &[u8], count: usize) -> Result<usize, FormatError> {
    usize::try_from(big_endian(take(rest, count)?)).map_err(|_| FormatError::Truncated)
}

/// The number that at most eight bytes hold.
fn big_endian(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |number: u64, byte| {
        (number << 8).wrapping_add(u64::from(*byte))
    })
}

fn byte(rest: &mut &[u8]) -> Result<u8, FormatError> {
    let (first, after) = rest.split_first().ok_or(FormatError::Truncated)?;
    *rest = after;
    Ok(*first)
}

fn take<'file>(rest: &mut &'file [u8], count: usize) -> Result<&'file [u8], FormatError> {
    let (taken, after) = rest.split_at_checked(count).ok_or(FormatError::Truncated)?;
    *rest = after;
    Ok(taken)
}
