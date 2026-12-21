//! `setvar` on `TX`, as `coraza 4e7f9751:internal/actions/setvar.go:114-203` does it.
//!
//! The text decides: after macro expansion, a value that starts with `+` or `-` is arithmetic, and any other value is
//! stored as it is (`:164-201`). The compiler split `=+` and `=-` from `=` (`SetVar::Add`, `SetVar::Subtract`), so the
//! sign is put back in front of the expansion and the one rule below reads all three spellings, as Coraza does.
//!
//! A key or a value without a macro is the program's text, which outlives the transaction: `TX` borrows it (D58).

use std::borrow::Cow;

use super::Buffers;
use crate::compile::Compiled;
use crate::compile::ir::{SetVar, TemplateId};
use crate::operator::{atoi, expand, literal};
use crate::state::Collections;
use crate::transaction::Error;

/// The key a `setvar` writes.
#[derive(Clone, Copy)]
enum Key<'k, 'a> {
    /// The program's text.
    Lasting(&'a [u8]),
    /// A macro's expansion, in a buffer the next `setvar` reuses.
    Expanded(&'k [u8]),
}

impl<'k, 'a: 'k> Key<'k, 'a> {
    #[expect(
        clippy::match_same_arms,
        reason = "the bindings differ in lifetime, which an or-pattern cannot join"
    )]
    const fn bytes(self) -> &'k [u8] {
        match self {
            Self::Lasting(key) => key,
            Self::Expanded(key) => key,
        }
    }

    fn set(self, collections: &mut Collections<'a>, value: Cow<'a, [u8]>) {
        match self {
            Self::Lasting(key) => collections.tx_set_lasting(key, value),
            Self::Expanded(key) => collections.tx_set(key, value),
        }
    }
}

pub(super) fn run<'a>(
    compiled: &'a Compiled,
    key: TemplateId,
    operation: SetVar,
    collections: &mut Collections<'a>,
    buffers: &mut Buffers,
) -> Result<(), Error> {
    let template = |id: TemplateId| {
        compiled
            .tables
            .templates
            .get(id.0)
            .ok_or(Error::Inconsistent(
                "a setvar names a template the program lacks",
            ))
    };
    let key_template = template(key)?;
    let key = match literal(key_template) {
        Some(key) => Key::Lasting(key),
        None => Key::Expanded(expand(key_template, &*collections, &mut buffers.key)),
    };
    // `:115-120`: a key that expands to nothing (a macro on an unset variable) does nothing.
    if key.bytes().is_empty() {
        return Ok(());
    }
    let (sign, value) = match operation {
        SetVar::Delete => {
            collections.tx_remove(key.bytes());
            return Ok(());
        }
        SetVar::Set(value) => (None, value),
        SetVar::Add(value) => (Some(b'+'), value),
        SetVar::Subtract(value) => (Some(b'-'), value),
    };
    let value_template = template(value)?;
    if let (None, Some(text)) = (sign, literal(value_template)) {
        assign(collections, key, text, Cow::Borrowed);
        return Ok(());
    }
    let value = expand(value_template, &*collections, &mut buffers.value);
    let text = match sign {
        Some(sign) => {
            buffers.text.clear();
            buffers.text.push(sign);
            buffers.text.extend_from_slice(value);
            &buffers.text[..]
        }
        None => value,
    };
    assign(collections, key, text, |text| Cow::Owned(text.to_vec()));
    Ok(())
}

/// `evaluateTxCollection` for a set (`setvar.go:154-202`). A value stored as text is what `keep` makes of it.
fn assign<'t, 'a>(
    collections: &mut Collections<'a>,
    key: Key<'_, 'a>,
    text: &'t [u8],
    keep: impl FnOnce(&'t [u8]) -> Cow<'a, [u8]>,
) {
    let Some((&first, rest)) = text.split_first() else {
        // `:160-162`: an empty value is the empty string.
        key.set(collections, Cow::Borrowed(b""));
        return;
    };
    if first != b'+' && first != b'-' {
        key.set(collections, keep(text));
        return;
    }
    // `:165-182`: a lone sign adds 0; text that is not a number is stored as written, unless it names another `tx.`
    // variable (an unset macro left it): then nothing happens.
    let operand = if rest.is_empty() { Ok(0) } else { atoi(rest) };
    match operand {
        // `:183-199`: a current value that is not a number leaves the variable alone ([`NotANumber`]).
        Ok(operand) => {
            let _ = if first == b'+' {
                collections.tx_add(key.bytes(), operand)
            } else {
                collections.tx_subtract(key.bytes(), operand)
            };
        }
        Err(_) if rest.starts_with(b"tx.") => {}
        Err(_) => key.set(collections, keep(text)),
    }
}
