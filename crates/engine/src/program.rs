//! The program: a compiled rule set, immutable and shared by all transactions.

use std::error::Error;
use std::fmt;

use crate::transaction::{Connection, Transaction};

/// One SecLang source file, as the runtime reads it.
#[derive(Clone, Copy, Debug)]
pub struct Source<'a> {
    /// The name errors cite: the path, or a label for generated sources.
    pub name: &'a str,
    /// The file's bytes.
    pub text: &'a [u8],
}

/// Reads the files a SecLang source refers to (`Include`, `@pmFromFile`). The engine never touches the file system
/// (D10): the runtime supplies the bytes.
pub trait Resolver {
    /// Returns the bytes of the file `path` names, relative to the including source, or `None` if there is none.
    fn resolve(&self, path: &str) -> Option<Vec<u8>>;
}

/// A rule set that failed to compile.
///
/// A feature outside the CRS profile is an error that names it and its place (D2).
#[derive(Debug)]
pub enum CompileError {
    /// The source uses a directive, operator, action or variable outside the CRS profile.
    Unsupported {
        /// The feature's name as written in the source.
        feature: String,
        /// The [`Source::name`] that uses it.
        source: String,
        /// The 1-based line of its first use.
        line: u32,
    },
}

// Hand-rolled like `BodyError`: the engine has no dependency to derive it with yet (D12, D39).
impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported {
                feature,
                source,
                line,
            } => write!(f, "{source}:{line}: unsupported feature {feature}"),
        }
    }
}

impl Error for CompileError {}

/// A compiled rule set: one flat list of operations per phase.
///
/// Immutable and `Sync`: share it across threads (behind an `Arc`) and open one [`Transaction`] per request.
#[derive(Debug)]
pub struct Program {}

#[expect(
    unused_variables,
    reason = "M0.3 stub: the program compiles nothing until M0.4"
)]
impl Program {
    /// Compiles `sources`, in order, into a program. `resolver` supplies the files they refer to.
    ///
    /// # Errors
    ///
    /// Returns a [`CompileError`] naming the feature, source and line when a source is outside the CRS profile.
    pub fn compile(sources: &[Source<'_>], resolver: &dyn Resolver) -> Result<Self, CompileError> {
        Ok(Self {})
    }

    /// Opens the transaction of one request on this program.
    #[must_use]
    pub fn transaction(&self, conn: Connection) -> Transaction<'_> {
        Transaction::new(self, conn)
    }
}
