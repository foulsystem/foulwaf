// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! `%{...}` macros, split into segments at load (D46) and expanded at run time.
//!
//! Syntax and error cases follow `coraza v3.9.0:experimental/plugins/macro/macro.go:150-222` (`compile`; behaviour
//! only, D24): the characters a macro may hold are those of `:224-226`; an empty name (`:182`), an unknown variable
//! (`:188`), a bad character (`:200`) and a missing `}` (`:206`) are errors. Case is kept as written, as Coraza
//! keeps it (`:184`); the compiler lowercases the key, which is the same, as every collection folds it on lookup
//! (`internal/collections/map.go:94-96`; D7).

use super::Fault;
use super::variable::Variable;

/// Text with macros: `Score: %{tx.anomaly_score}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Template {
    pub(crate) segments: Vec<Segment>,
}

/// A piece of a [`Template`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Segment {
    Literal(String),
    Macro(Macro),
}

/// `%{variable}` or `%{variable.key}`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Macro {
    pub(crate) variable: Variable,
    pub(crate) key: Option<String>,
}

impl Template {
    /// Whether the template holds a macro: without one, its text is the same for every request.
    pub(crate) fn has_macro(&self) -> bool {
        self.segments
            .iter()
            .any(|segment| matches!(segment, Segment::Macro(_)))
    }

    pub(super) fn parse(text: &str) -> Result<Self, Fault> {
        let mut segments = Vec::new();
        let mut literal = String::new();
        let mut rest = text;
        while let Some((before, after)) = rest.split_once("%{") {
            literal.push_str(before);
            let Some((inner, tail)) = after.split_once('}') else {
                return Err(Fault::syntax(format!(
                    "macro without closing brace in `{text}`"
                )));
            };
            if !literal.is_empty() {
                segments.push(Segment::Literal(std::mem::take(&mut literal)));
            }
            segments.push(Segment::Macro(Macro::parse(inner)?));
            rest = tail;
        }
        literal.push_str(rest);
        if !literal.is_empty() {
            segments.push(Segment::Literal(literal));
        }
        Ok(Self { segments })
    }
}

impl Macro {
    fn parse(inner: &str) -> Result<Self, Fault> {
        if let Some(bad) = inner
            .chars()
            .find(|c| !(c.is_ascii_alphanumeric() || "[]._-".contains(*c)))
        {
            return Err(Fault::syntax(format!(
                "invalid character `{bad}` in macro `%{{{inner}}}`"
            )));
        }
        let (name, key) = match inner.split_once('.') {
            Some((name, key)) => (name, Some(key)),
            None => (inner, None),
        };
        if name.is_empty() || key == Some("") {
            return Err(Fault::syntax(format!("empty name in macro `%{{{inner}}}`")));
        }
        let variable = Variable::parse(name)?;
        Ok(Self {
            variable,
            key: key.map(str::to_owned),
        })
    }
}
