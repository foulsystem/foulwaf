// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The program: a compiled rule set, immutable and shared by all transactions.

use std::time::Instant;

use crate::compile::{self, Compiled};
use crate::profile::RuleProfile;
use crate::seclang;
use crate::transaction::{Connection, Transaction, UniqueId};

/// One SecLang source file, as the runtime reads it.
#[derive(Clone, Copy, Debug)]
pub struct Source<'text> {
    /// The name errors cite: the path, or a label for generated sources.
    pub name: &'text str,
    /// The file's bytes.
    pub text: &'text [u8],
}

/// Finds the files a SecLang source refers to (`Include`, `@pmFromFile`). The engine never touches the file system
/// (D10): the runtime supplies the names and the bytes, and owns globbing and relative paths.
///
/// The bytes come back owned: loading a rule set is not the request path, so D51 does not apply, and an owned answer
/// leaves the resolver free to read, generate or cache.
pub trait Resolver {
    /// Returns the names an `Include` argument stands for, in the order to load them.
    ///
    /// `from` is the [`Source::name`] (or a name this method returned) that holds the `Include`; `pattern` is its
    /// argument, which may contain `*` globs and is relative to `from`. Each returned name is one
    /// [`resolve`](Self::resolve) accepts. The default returns `pattern` as it is, for a resolver that has no globs
    /// and no relative paths. The order is the load order: a glob answers in lexical order, as Go's `fs.Glob` does for
    /// Coraza, so that CRS's `plugins/*-before.conf` loads its plugins in a fixed order. An empty answer to a pattern
    /// with a `*` loads nothing (no plugin installed); an empty answer to any other pattern is an error.
    fn expand(&self, from: &str, pattern: &str) -> Vec<String> {
        let _ = from;
        vec![pattern.to_owned()]
    }

    /// Returns the bytes of the file `name` names, or `None` if there is none.
    fn resolve(&self, name: &str) -> Option<Vec<u8>>;
}

/// A rule set that failed to compile.
///
/// A feature outside the CRS profile is an error that names it and its place (D2). `Display` reads `file:line: ...`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CompileError {
    /// The source uses a directive, operator, action, variable or other feature outside the CRS profile.
    #[error("{file}:{line}: unsupported feature {feature}")]
    Unsupported {
        /// The kind and the name of the feature, as written: `operator @rbl`.
        feature: String,
        /// The [`Source::name`] that uses it.
        file: String,
        /// The 1-based line of its first use.
        line: u32,
    },
    /// The source is not SecLang the profile accepts: unbalanced quotes, a bad number, bytes that are not UTF-8.
    #[error("{file}:{line}: {reason}")]
    Syntax {
        /// What is wrong, in a few words.
        reason: String,
        /// The [`Source::name`] that holds it.
        file: String,
        /// The 1-based line it starts on.
        line: u32,
    },
    /// An `Include` names no file, or a file the resolver cannot read.
    #[error("{file}:{line}: cannot include {path}")]
    Unresolved {
        /// The path as the source wrote it, or the name the resolver returned.
        path: String,
        /// The [`Source::name`] that holds the `Include`.
        file: String,
        /// The 1-based line of the `Include`.
        line: u32,
    },
    /// The source parses, and means something the compiler cannot build: a rule without an id, a repeated id, an
    /// exclusion naming a rule that does not exist, a `skipAfter` to a marker that does not follow it, a regex the
    /// engine rejects.
    #[error("{file}:{line}: {reason}")]
    Invalid {
        /// What is wrong, in a few words.
        reason: String,
        /// The [`Source::name`] that holds the offending directive.
        file: String,
        /// The 1-based line it starts on.
        line: u32,
    },
}

/// What a program that compiled will not do for the operator, reported once at load (D4, D58, D227).
///
/// Not `non_exhaustive`: a caller that tells the kinds apart stops building until it handles a new one, so that no
/// warning is dropped unread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    /// A rule of phase 3 or 4 (D4, D53).
    NotEvaluated(UnevaluatedRule),
    /// The body guard cannot work (D227); at most one per program.
    BodyGuard(BodyGuardFault),
}

impl std::fmt::Display for Warning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotEvaluated(rule) => rule.fmt(f),
            Self::BodyGuard(fault) => fault.fmt(f),
        }
    }
}

/// A rule the program compiled and no transaction will run (D4, D53).
///
/// Phases 3 and 4 (response headers and body) are outside the request path: the rules compile, so a typo in them is
/// still an error, and the program lists them so the operator sees what the engine does not enforce.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct UnevaluatedRule {
    /// The rule's `id`.
    pub rule_id: u32,
    /// The rule's phase: 3 or 4.
    pub phase: u8,
    /// The [`Source::name`] that holds the rule.
    pub file: String,
    /// The 1-based line the rule starts on.
    pub line: u32,
}

impl std::fmt::Display for UnevaluatedRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}: rule {} is in phase {}, which is not evaluated",
            self.file, self.line, self.rule_id, self.phase
        )
    }
}

/// Why no rule of the program acts on a truncated body (D224, D227).
///
/// The body guard is a rule of phase 2 that reads `INBOUND_DATA_ERROR`, which a truncated body sets only under
/// `SecRequestBodyAccess On`: the rule and the directive work together or not at all. Both are read as the program
/// was loaded: what a `ctl` does to the rule for one request is not known here.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum BodyGuardFault {
    /// `SecRequestBodyAccess` is on and no rule of phase 2 reads `INBOUND_DATA_ERROR`.
    Missing,
    /// A rule of phase 2 reads `INBOUND_DATA_ERROR` and `SecRequestBodyAccess` is off: the variable is never set.
    NeverFires {
        /// The `id` of the first such rule, in source order.
        rule_id: u32,
        /// The [`Source::name`] that holds the rule.
        file: String,
        /// The 1-based line the rule starts on.
        line: u32,
    },
}

impl std::fmt::Display for BodyGuardFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => f.write_str(
                "SecRequestBodyAccess is On and no rule of phase 2 reads INBOUND_DATA_ERROR: a truncated body \
                 passes with what follows its cut not inspected; add the body guard (D224)",
            ),
            Self::NeverFires {
                rule_id,
                file,
                line,
            } => write!(
                f,
                "{file}:{line}: rule {rule_id} reads INBOUND_DATA_ERROR, which is never set while \
                 SecRequestBodyAccess is Off: the rule never matches and no body is inspected; set \
                 SecRequestBodyAccess On (D224)"
            ),
        }
    }
}

/// A compiled rule set: one flat list of operations per phase.
///
/// Immutable and `Sync`: share it across threads (behind an `Arc`) and open one [`Transaction`] per request.
#[derive(Debug)]
pub struct Program {
    compiled: Compiled,
}

impl Program {
    /// Compiles `sources`, in order, into a program. `resolver` supplies the files they refer to.
    ///
    /// # Errors
    ///
    /// Returns a [`CompileError`] naming the feature, source and line when a source is outside the CRS profile or
    /// malformed, or when an `Include` cannot be satisfied.
    pub fn compile(sources: &[Source<'_>], resolver: &dyn Resolver) -> Result<Self, CompileError> {
        let nodes = seclang::parse(sources, resolver)?;
        Ok(Self {
            compiled: compile::compile(nodes, resolver)?,
        })
    }

    /// The rules this program compiled and never runs: those of phases 3 and 4, phase 3 first, then phase 4, each in
    /// source order; then the body guard that cannot work, when there is one (D227).
    #[must_use]
    pub fn warnings(&self) -> Vec<Warning> {
        self.compiled.warnings.clone()
    }

    /// The number of operations in phases 1 and 2, the phases that inspect a request. With none, the program passes
    /// every request (D82).
    #[must_use]
    pub fn request_ops(&self) -> usize {
        self.compiled
            .phases
            .iter()
            .take(2)
            .map(|ops| ops.len())
            .sum()
    }

    /// The compiled rules, for the evaluator.
    pub(crate) fn compiled(&self) -> &Compiled {
        &self.compiled
    }

    /// Opens the transaction of one request on this program.
    ///
    /// `id` is what `UNIQUE_ID` holds (D228): the request's id, or [`UniqueId::Absent`] said in so many words.
    /// `deadline` is the instant the evaluation must stop at (D85), fixed for the life of the transaction; `None` is
    /// no deadline. Past it, a phase returns [`Outcome::DeadlineExceeded`](crate::Outcome::DeadlineExceeded) and no
    /// later phase runs a rule. How often the clock is read is D85's.
    #[must_use]
    pub fn transaction<'program: 'request, 'request>(
        &'program self,
        conn: Connection,
        id: UniqueId<'request>,
        deadline: Option<Instant>,
    ) -> Transaction<'program, 'request> {
        Transaction::new(self, conn, id, deadline, None)
    }

    /// Like [`transaction`](Self::transaction), and the transaction adds the time and the evaluations of each op it
    /// runs to `profile` (D190). A profile built for another program is rebuilt for this one first, which allocates
    /// and drops what it held: keep one profile per program.
    #[must_use]
    pub fn profiled_transaction<'program: 'request, 'request>(
        &'program self,
        conn: Connection,
        id: UniqueId<'request>,
        deadline: Option<Instant>,
        profile: &'request mut RuleProfile,
    ) -> Transaction<'program, 'request> {
        if !profile.fits(&self.compiled) {
            *profile = self.rule_profile();
        }
        Transaction::new(self, conn, id, deadline, Some(profile))
    }

    /// An empty [`RuleProfile`] for this program, to lend to its [`profiled_transaction`](Self::profiled_transaction)s
    /// (D190).
    #[must_use]
    pub fn rule_profile(&self) -> RuleProfile {
        RuleProfile::of(&self.compiled)
    }
}
