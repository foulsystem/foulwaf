//! The program: a compiled rule set, immutable and shared by all transactions.

use crate::seclang;
use crate::transaction::{Connection, Transaction};

/// One SecLang source file, as the runtime reads it.
#[derive(Clone, Copy, Debug)]
pub struct Source<'a> {
    /// The name errors cite: the path, or a label for generated sources.
    pub name: &'a str,
    /// The file's bytes.
    pub text: &'a [u8],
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
    /// and no relative paths. An empty answer is an error: an `Include` that matches nothing is a typo.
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
}

/// A compiled rule set: one flat list of operations per phase.
///
/// Immutable and `Sync`: share it across threads (behind an `Arc`) and open one [`Transaction`] per request.
#[derive(Debug)]
pub struct Program {}

impl Program {
    /// Compiles `sources`, in order, into a program. `resolver` supplies the files they refer to.
    ///
    /// # Errors
    ///
    /// Returns a [`CompileError`] naming the feature, source and line when a source is outside the CRS profile or
    /// malformed, or when an `Include` cannot be satisfied.
    pub fn compile(sources: &[Source<'_>], resolver: &dyn Resolver) -> Result<Self, CompileError> {
        // M0.4 stops at the AST: the compiler of M0.5 turns it into operations.
        seclang::parse(sources, resolver)?;
        Ok(Self {})
    }

    /// Opens the transaction of one request on this program.
    #[must_use]
    pub fn transaction(&self, conn: Connection) -> Transaction<'_> {
        Transaction::new(self, conn)
    }
}
