// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The SecLang front end: source bytes to an AST (D50).
//!
//! The parser is total and does one thing: it reads the CRS profile of SecLang (D2) into the types below and
//! refuses everything else with an error that names the feature, the source and the line. It compiles no regular
//! expression, resolves no `skipAfter`, folds no `chain` and merges no `SecDefaultAction`: those are the compiler's
//! (D9). The AST owns its text, because an `Include`d file's bytes live only while the resolver's answer does; D51's
//! borrowing is a rule for the request path, and this is the load path.
//!
//! Behaviour follows Coraza's parser (`coraza v3.9.0:internal/seclang/parser.go:136-296` for lines and directives,
//! `rule_parser.go` for rules, `directives.go` for arguments), cited where each module takes a rule from it (D24).
//!
//! Where it deliberately differs from Coraza, D53 lists it. A source must be UTF-8 (Coraza reads any bytes, as Go
//! strings hold them); the other differences are cited in the module of the rule.

#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)] // D39: parser modules; tests index freely

mod action;
mod ctl;
mod directive;
mod lines;
mod operator;
mod template;
mod value;
mod variable;

use std::sync::Arc;

use crate::program::{CompileError, Resolver, Source};

pub use action::Severity;
pub(crate) use action::{Action, RulePhase, SetVarOperation, Transformation};
pub(crate) use ctl::Ctl;
pub(crate) use directive::{Directive, Exclusion, Setting};
pub(crate) use operator::{Operator, OperatorCall};
pub(crate) use template::{Macro, Segment, Template};
pub use value::RuleEngine;
pub(crate) use value::{IdRange, LimitAction, RuleId};
pub(crate) use variable::{Mode, Selector, Variable, VariableRef};

/// `Include` directives allowed in one load, counted across all sources and nesting levels, as in Coraza
/// (`coraza v3.9.0:internal/seclang/parser.go:23,264-267`): it also stops cycles.
const MAX_INCLUDES: u32 = 100;

/// A directive and where it was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Node {
    pub(crate) source: Arc<str>,
    /// The 1-based line the directive starts on.
    pub(crate) line: u32,
    pub(crate) directive: Directive,
}

/// What went wrong in a piece of text, before the loader knows where the text was.
#[derive(Debug)]
enum Fault {
    /// A feature outside the CRS profile.
    Unsupported(String),
    /// Text the profile's syntax does not allow.
    Syntax(String),
}

impl Fault {
    fn syntax(reason: impl Into<String>) -> Self {
        Self::Syntax(reason.into())
    }

    /// `kind` is "directive", "operator", "action", "variable"...: the feature reads "operator @rbl".
    fn unsupported(kind: &str, name: &str) -> Self {
        Self::Unsupported(format!("{kind} {name}"))
    }

    fn at(self, file: &str, line: u32) -> CompileError {
        let file = file.to_owned();
        match self {
            Self::Unsupported(feature) => CompileError::Unsupported {
                feature,
                file,
                line,
            },
            Self::Syntax(reason) => CompileError::Syntax { reason, file, line },
        }
    }
}

/// Parses `sources` in order, `Include`s expanded in place, into one list of directives.
///
/// # Errors
///
/// The first [`CompileError`]: a feature outside the profile, malformed text, text that is not UTF-8, or an
/// `Include` the resolver cannot satisfy.
pub(crate) fn parse(
    sources: &[Source<'_>],
    resolver: &dyn Resolver,
) -> Result<Vec<Node>, CompileError> {
    let mut loader = Loader {
        resolver,
        nodes: Vec::new(),
        includes: 0,
    };
    for source in sources {
        loader.load(source.name, source.text)?;
    }
    Ok(loader.nodes)
}

struct Loader<'resolver> {
    resolver: &'resolver dyn Resolver,
    nodes: Vec<Node>,
    includes: u32,
}

impl Loader<'_> {
    fn load(&mut self, name: &str, bytes: &[u8]) -> Result<(), CompileError> {
        let text = std::str::from_utf8(bytes).map_err(|error| CompileError::Syntax {
            reason: "not valid UTF-8".to_owned(),
            file: name.to_owned(),
            line: line_of(bytes, error.valid_up_to()),
        })?;
        let source: Arc<str> = Arc::from(name);
        for logical in lines::logical(text) {
            let (keyword, args) = directive::split(&logical.text);
            if keyword.eq_ignore_ascii_case("include") {
                self.include(name, args, logical.line)?;
                continue;
            }
            let directive =
                directive::parse(keyword, args).map_err(|fault| fault.at(name, logical.line))?;
            self.nodes.push(Node {
                source: Arc::clone(&source),
                line: logical.line,
                directive,
            });
        }
        Ok(())
    }

    /// Expands `Include pattern` through the resolver, which owns globbing and relative paths.
    ///
    /// A pattern with a `*` that matches nothing loads nothing, as in Coraza, which only logs "empty glob result"
    /// (`coraza v3.9.0:internal/seclang/parser.go:47-70`). CRS loads its plugins with `Include plugins/*-before.conf`,
    /// and a deployment with none has none. A path without `*` that the resolver cannot supply is an error.
    fn include(&mut self, from: &str, args: &str, line: u32) -> Result<(), CompileError> {
        let pattern = value::unquote(args);
        if pattern.is_empty() {
            return Err(Fault::syntax("Include needs a path").at(from, line));
        }
        self.includes = self.includes.saturating_add(1);
        if self.includes > MAX_INCLUDES {
            return Err(Fault::syntax(format!("more than {MAX_INCLUDES} includes")).at(from, line));
        }
        let names = self.resolver.expand(from, pattern);
        if names.is_empty() {
            return if pattern.contains('*') {
                Ok(())
            } else {
                Err(unresolved(pattern, from, line))
            };
        }
        for name in names {
            let Some(bytes) = self.resolver.resolve(&name) else {
                return Err(unresolved(&name, from, line));
            };
            self.load(&name, &bytes)?;
        }
        Ok(())
    }
}

fn unresolved(path: &str, file: &str, line: u32) -> CompileError {
    CompileError::Unresolved {
        path: path.to_owned(),
        file: file.to_owned(),
        line,
    }
}

/// The 1-based line holding byte `offset`.
fn line_of(bytes: &[u8], offset: usize) -> u32 {
    let head = bytes.get(..offset).unwrap_or_default();
    u32::try_from(head.split(|byte| *byte == b'\n').count()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests;
