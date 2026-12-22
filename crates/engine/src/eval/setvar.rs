//! `setvar` on `TX`, as `coraza v3.9.0:internal/actions/setvar.go:156-283` does it.
//!
//! The rule text decides whether a `setvar` is arithmetic (`isRelativeChange`, `:132-143`): the parser made `=+` and
//! `=-` [`SetVar::Add`] and [`SetVar::Subtract`] only then, and every other value is stored as it expands, a sign
//! included.

use std::borrow::Cow;

use super::Buffers;
use crate::compile::Compiled;
use crate::compile::ir::{SetVar, TemplateId};
use crate::operator::expand;
use crate::state::Collections;
use crate::transaction::Error;

pub(super) fn run(
    compiled: &Compiled,
    key: TemplateId,
    operation: SetVar,
    collections: &mut Collections<'_>,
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
    let key = expand(template(key)?, &*collections, &mut buffers.key);
    // `:157-162`: a key that expands to nothing (a macro on an unset variable) does nothing.
    if key.is_empty() {
        return Ok(());
    }
    let (value, subtracts) = match operation {
        SetVar::Delete => {
            collections.tx_remove(key);
            return Ok(());
        }
        SetVar::Set(value) => {
            let value = expand(template(value)?, &*collections, &mut buffers.value);
            collections.tx_set(key, Cow::Owned(value.to_vec()));
            return Ok(());
        }
        SetVar::Add(value) => (value, false),
        SetVar::Subtract(value) => (value, true),
    };
    let operand = expand(template(value)?, &*collections, &mut buffers.value);
    collections.tx_change(key, operand, subtracts);
    Ok(())
}
