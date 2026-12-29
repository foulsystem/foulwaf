// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `setvar` on `TX`, as `coraza v3.9.0:internal/actions/setvar.go:156-283` does it.
//!
//! The rule text decides whether a `setvar` is arithmetic (`isRelativeChange`, `:132-143`): the parser made `=+` and
//! `=-` [`SetVar::Add`] and [`SetVar::Subtract`] only then, and every other value is stored as it expands, a sign
//! included.
//!
//! A key or a value without a macro is the program's text, which outlives the transaction: `TX` borrows it (D58).

use std::borrow::Cow;

use super::Buffers;
use crate::compile::Compiled;
use crate::compile::ir::{SetVar, TemplateId};
use crate::operator::{expand, literal};
use crate::state::Collections;
use crate::state::tx::stored;
use crate::transaction::Error;

/// The key a `setvar` writes.
#[derive(Clone, Copy)]
enum Key<'key, 'request> {
    /// The program's text.
    Lasting(&'request [u8]),
    /// A macro's expansion, in a buffer the next `setvar` reuses.
    Expanded(&'key [u8]),
}

impl<'key, 'request: 'key> Key<'key, 'request> {
    #[expect(
        clippy::match_same_arms,
        reason = "the bindings differ in lifetime, which an or-pattern cannot join"
    )]
    const fn bytes(self) -> &'key [u8] {
        match self {
            Self::Lasting(key) => key,
            Self::Expanded(key) => key,
        }
    }

    fn set(self, collections: &mut Collections<'request>, value: Cow<'request, [u8]>) {
        match self {
            Self::Lasting(key) => collections.tx_set_lasting(key, value),
            Self::Expanded(key) => collections.tx_set(key, value),
        }
    }
}

pub(super) fn run<'request>(
    compiled: &'request Compiled,
    key: TemplateId,
    operation: SetVar,
    collections: &mut Collections<'request>,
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
    // `:157-162`: a key that expands to nothing (a macro on an unset variable) does nothing.
    if key.bytes().is_empty() {
        return Ok(());
    }
    let (value, subtracts) = match operation {
        SetVar::Delete => {
            collections.tx_remove(key.bytes());
            return Ok(());
        }
        SetVar::Set(value) => {
            let value_template = template(value)?;
            let value = match literal(value_template) {
                Some(text) => Cow::Borrowed(text),
                None => stored(expand(value_template, &*collections, &mut buffers.value)),
            };
            key.set(collections, value);
            return Ok(());
        }
        SetVar::Add(value) => (value, false),
        SetVar::Subtract(value) => (value, true),
    };
    let operand = expand(template(value)?, &*collections, &mut buffers.value);
    collections.tx_change(key.bytes(), operand, subtracts);
    Ok(())
}
