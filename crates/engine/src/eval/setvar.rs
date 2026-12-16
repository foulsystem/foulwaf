//! `setvar` on `TX`, as `coraza 4e7f9751:internal/actions/setvar.go:114-203` does it.
//!
//! The text decides: after macro expansion, a value that starts with `+` or `-` is arithmetic, and any other value is
//! stored as it is (`:164-201`). The compiler split `=+` and `=-` from `=` (`SetVar::Add`, `SetVar::Subtract`), so the
//! sign is put back in front of the expansion and the one rule below reads all three spellings, as Coraza does.

use std::borrow::Cow;

use super::Buffers;
use crate::compile::Compiled;
use crate::compile::ir::{SetVar, TemplateId};
use crate::operator::{atoi, expand};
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
    // `:115-120`: a key that expands to nothing (a macro on an unset variable) does nothing.
    if key.is_empty() {
        return Ok(());
    }
    let (sign, value) = match operation {
        SetVar::Delete => {
            collections.tx_remove(key);
            return Ok(());
        }
        SetVar::Set(value) => (None, value),
        SetVar::Add(value) => (Some(b'+'), value),
        SetVar::Subtract(value) => (Some(b'-'), value),
    };
    let value = expand(template(value)?, &*collections, &mut buffers.value);
    let text = match sign {
        Some(sign) => {
            buffers.text.clear();
            buffers.text.push(sign);
            buffers.text.extend_from_slice(value);
            &buffers.text[..]
        }
        None => value,
    };
    assign(collections, key, text);
    Ok(())
}

/// `evaluateTxCollection` for a set (`setvar.go:154-202`).
fn assign(collections: &mut Collections<'_>, key: &[u8], text: &[u8]) {
    let Some((&first, rest)) = text.split_first() else {
        // `:160-162`: an empty value is the empty string.
        collections.tx_set(key, Cow::Owned(Vec::new()));
        return;
    };
    if first != b'+' && first != b'-' {
        collections.tx_set(key, Cow::Owned(text.to_vec()));
        return;
    }
    // `:165-182`: a lone sign adds 0; text that is not a number is stored as written, unless it names another `tx.`
    // variable (an unset macro left it): then nothing happens.
    let operand = if rest.is_empty() { Ok(0) } else { atoi(rest) };
    match operand {
        // `:183-199`: a current value that is not a number leaves the variable alone ([`NotANumber`]).
        Ok(operand) => {
            let _ = if first == b'+' {
                collections.tx_add(key, operand)
            } else {
                collections.tx_subtract(key, operand)
            };
        }
        Err(_) if rest.starts_with(b"tx.") => {}
        Err(_) => collections.tx_set(key, Cow::Owned(text.to_vec())),
    }
}
