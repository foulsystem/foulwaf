//! The `json` body processor: a request body flattened into `ARGS_POST` entries (D43).
//!
//! It is a port of `readJSON` and `readItems` of Coraza (`coraza 4e7f9751:internal/bodyprocessors/json.go:132-327`)
//! over the reading of `gjson` in [`lexer`]. The flattening keeps what Coraza's does:
//!
//! - an entry is named by the path to it: `json`, then `.name` for a member of an object and `.0`, `.1`, ... for
//!   an element of an array, so `{"a":[1,{"b":null}]}` is `json.a.0` = `1` and `json.a.1.b` = nothing;
//! - the value is a string unescaped, `null` as nothing, and any other token as written (`1.50e3`, `true`);
//! - an array also adds an entry under its own path, with its length as the value (`json.a` = `2`), after its
//!   elements;
//! - two members that flatten to one name, or a name used twice, each add an entry: no value is dropped;
//! - the name is the path as it is, so a member whose name holds a `.` is no different from nesting.
//!
//! Over a body that is not JSON the walk still adds what it read: the entries come first and the failure after,
//! as the processor reports it (D43).
//!
//! # Limits
//!
//! Each of the three bounds what a hostile body costs.
//!
//! - **Arguments.** The walk stops when `SecArgumentsLimit` entries are added, and reports it as truncated. The
//!   length entries of arrays count apart, up to the same limit.
//! - **Bytes.** The names and values added may not total more than eight times the body, or 4096 if that is more
//!   (`json.go:101-119`); past it the walk fails with [`Error::Budget`].
//! - **Depth.** A container nested more than `SecRequestBodyJsonDepthLimit` deep fails the walk with
//!   [`Error::Recursion`], and a body that nests deeper anywhere, even where the walk did not go, fails the same
//!   way after it.
//!
//! The walk is a loop over an explicit stack, not a recursion, so no body makes it overflow (D10).

mod lexer;
#[cfg(test)]
mod tests;
mod valid;

use std::borrow::Cow;
use std::num::NonZeroUsize;

use self::lexer::{Items, Key, Value};
use crate::deadline::Deadline;

/// The flattened names start with this (`json.go:136`).
const ROOT: &[u8] = b"json";

/// How much of the body's size the flattened form may take (`json.go:113`).
const BUDGET_FACTOR: usize = 8;

/// The budget of a body too small for the factor (`json.go:117`).
const BUDGET_FLOOR: usize = 4096;

/// Why the processor fails. The messages are Coraza's (`json.go:157-175`), and rule 200002 logs them.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum Error {
    #[error("max recursion reached while reading json object")]
    Recursion,
    #[error("flattened form exceeds the {budget} byte budget for a {body} byte body")]
    Budget { budget: usize, body: usize },
    #[error("invalid JSON")]
    Invalid,
}

/// What [`flatten`] found besides the entries it added.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Outcome {
    /// The argument limit stopped the walk: `ARGUMENTS_LIMIT_REACHED`.
    pub(crate) truncated: bool,
    pub(crate) error: Option<Error>,
}

/// The limits of one body.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    /// `SecRequestBodyJsonDepthLimit`.
    pub(crate) depth: NonZeroUsize,
    /// `SecArgumentsLimit`.
    pub(crate) arguments: NonZeroUsize,
}

/// `readJSON`: calls `emit` with the name and the value of each entry the body flattens to, in the order the walk
/// reaches them, then checks the body (`json.go:132-177`).
///
/// An entry is emitted before the failure is known: a body that fails still gives what its valid part holds, and
/// a rule can act on it. Once `deadline` passed (D85) the walk and the check end, and the outcome is the default:
/// no rule runs on what the walk gave.
pub(crate) fn flatten<'a>(
    body: &'a [u8],
    limits: Limits,
    deadline: &mut Deadline,
    mut emit: impl FnMut(&[u8], Cow<'a, [u8]>),
) -> Outcome {
    let walked = Walk::new(body.len(), limits, &mut emit).run(body, deadline);
    if walked.error.is_some() || deadline.passed() {
        return walked;
    }
    let error = if valid::nesting_exceeds(body, limits.depth.get()) {
        Some(Error::Recursion)
    } else if !valid::is_valid(body) {
        Some(Error::Invalid)
    } else {
        None
    };
    Outcome {
        truncated: walked.truncated,
        error,
    }
}

/// One container being walked: a `readItems` call (`json.go:235-327`).
struct Frame<'a> {
    items: Items<'a>,
    /// The length of the name of the container itself, which the name of each item extends.
    base: usize,
    /// `maxRecursion` of the call.
    remaining: usize,
    /// How many elements an array gave, for its length entry.
    array_len: usize,
    /// `iterationTruncated`.
    truncated: bool,
}

/// What one step of the walk did to the stack.
enum Step<'a> {
    Next,
    /// The item is a container: walk it.
    Descend(Frame<'a>),
    /// The container the item is ended at once, with this outcome.
    ChildDone(Outcome),
    /// The frame ended, with this outcome.
    FrameDone(Outcome),
}

struct Walk<'e, 'a, F> {
    emit: &'e mut F,
    limits: Limits,
    body_len: usize,
    budget: usize,
    /// The name being built: one buffer for the whole walk.
    name: Vec<u8>,
    /// The bytes of names and values emitted.
    used: usize,
    /// The entries emitted, the length entries not counted.
    arguments: usize,
    lengths: usize,
    _body: std::marker::PhantomData<&'a [u8]>,
}

impl<'e, 'a, F: FnMut(&[u8], Cow<'a, [u8]>)> Walk<'e, 'a, F> {
    fn new(body_len: usize, limits: Limits, emit: &'e mut F) -> Self {
        Self {
            emit,
            limits,
            body_len,
            budget: body_len.saturating_mul(BUDGET_FACTOR).max(BUDGET_FLOOR),
            name: ROOT.to_vec(),
            used: 0,
            arguments: 0,
            lengths: 0,
            _body: std::marker::PhantomData,
        }
    }

    fn over_budget(&self, value_len: usize) -> bool {
        self.used
            .saturating_add(self.name.len())
            .saturating_add(value_len)
            > self.budget
    }

    fn budget_error(&self) -> Error {
        Error::Budget {
            budget: self.budget,
            body: self.body_len,
        }
    }

    /// Stops, with no outcome, once `deadline` passed (D85): no rule reads what the walk gave. A step weighs the
    /// bytes `squash` scanned for it, so that a deep nesting, which scans the rest of the body once per level, reads
    /// the clock as often as it costs.
    fn run(mut self, body: &'a [u8], deadline: &mut Deadline) -> Outcome {
        let Some(root) = Items::root(body) else {
            return Outcome::default();
        };
        let mut stack: Vec<Frame<'a>> = Vec::new();
        match self.enter(root, self.limits.depth.get()) {
            Ok(frame) => stack.push(frame),
            Err(outcome) => return outcome,
        }
        while let Some(frame) = stack.last_mut() {
            let step = match frame.items.next_item() {
                Some((key, value)) => {
                    let scanned = match &value {
                        Value::Container(json) => json.len(),
                        Value::Scalar(_) => 1,
                    };
                    if deadline.step(scanned) {
                        return Outcome::default();
                    }
                    self.item(frame, key, value)
                }
                None => Step::FrameDone(self.close(frame)),
            };
            let settled = match step {
                Step::Next => None,
                Step::Descend(child) => {
                    stack.push(child);
                    None
                }
                Step::ChildDone(outcome) => self.settle(&mut stack, outcome),
                Step::FrameDone(outcome) => {
                    stack.pop();
                    self.settle(&mut stack, outcome)
                }
            };
            if let Some(outcome) = settled {
                return outcome;
            }
        }
        Outcome::default()
    }

    /// The start of a `readItems` call: it ends at once at the argument limit or the depth limit
    /// (`json.go:236-251`), with the outcome as the `Err`.
    fn enter(&self, items: Items<'a>, remaining: usize) -> Result<Frame<'a>, Outcome> {
        if self.arguments >= self.limits.arguments.get() {
            return Err(Outcome {
                truncated: true,
                error: None,
            });
        }
        if remaining == 0 {
            return Err(Outcome {
                truncated: false,
                error: Some(Error::Recursion),
            });
        }
        Ok(Frame {
            items,
            base: self.name.len(),
            remaining,
            array_len: 0,
            truncated: false,
        })
    }

    /// The `ForEach` callback (`json.go:252-306`).
    fn item(&mut self, frame: &mut Frame<'a>, key: Key<'a>, value: Value<'a>) -> Step<'a> {
        if self.arguments >= self.limits.arguments.get() {
            return Step::FrameDone(Outcome {
                truncated: true,
                error: None,
            });
        }
        self.name.truncate(frame.base);
        self.name.push(b'.');
        match key {
            Key::Name(name) => self.name.extend_from_slice(&name),
            Key::Index(index) => {
                push_decimal(&mut self.name, index);
                frame.array_len = frame.array_len.saturating_add(1);
            }
        }
        match value {
            Value::Container(json) => {
                let child = Items::container(json);
                match self.enter(child, frame.remaining.saturating_sub(1)) {
                    Ok(child) => Step::Descend(child),
                    Err(outcome) => Step::ChildDone(outcome),
                }
            }
            Value::Scalar(text) => {
                if self.over_budget(text.len()) {
                    return Step::FrameDone(Outcome {
                        truncated: frame.truncated,
                        error: Some(self.budget_error()),
                    });
                }
                self.used = self
                    .used
                    .saturating_add(self.name.len())
                    .saturating_add(text.len());
                self.arguments = self.arguments.saturating_add(1);
                (self.emit)(&self.name, text);
                self.name.truncate(frame.base);
                Step::Next
            }
        }
    }

    /// What follows the `ForEach` of a call: the length entry of an array (`json.go:308-326`), unless the walk of
    /// it was cut short, because the length would then be short of the real one.
    fn close(&mut self, frame: &mut Frame<'a>) -> Outcome {
        let mut error = None;
        if frame.array_len > 0 && !frame.truncated {
            if self.lengths >= self.limits.arguments.get() {
                frame.truncated = true;
            } else {
                self.name.truncate(frame.base);
                let mut length = Vec::new();
                push_decimal(&mut length, frame.array_len);
                if self.over_budget(length.len()) {
                    error = Some(self.budget_error());
                } else {
                    self.used = self
                        .used
                        .saturating_add(self.name.len())
                        .saturating_add(length.len());
                    self.lengths = self.lengths.saturating_add(1);
                    (self.emit)(&self.name, Cow::Owned(length));
                }
            }
        }
        Outcome {
            truncated: frame.truncated,
            error,
        }
    }

    /// Hands the outcome of a container to the one that holds it: its truncation adds to the parent's, and its
    /// error ends the parent too, and the grandparent, up to the root. `Some` is the outcome of the root.
    fn settle(&mut self, stack: &mut Vec<Frame<'a>>, mut outcome: Outcome) -> Option<Outcome> {
        loop {
            let Some(parent) = stack.last_mut() else {
                return Some(outcome);
            };
            parent.truncated |= outcome.truncated;
            if outcome.error.is_none() {
                self.name.truncate(parent.base);
                return None;
            }
            outcome.truncated = parent.truncated;
            stack.pop();
        }
    }
}

/// `strconv.AppendInt`.
fn push_decimal(out: &mut Vec<u8>, mut n: usize) {
    let mut digits = [0_u8; 20];
    let mut at = digits.len();
    loop {
        at = at.saturating_sub(1);
        if let Some(slot) = digits.get_mut(at) {
            *slot = b'0'.saturating_add(u8::try_from(n % 10).unwrap_or(0));
        }
        n /= 10;
        if n == 0 || at == 0 {
            break;
        }
    }
    out.extend_from_slice(digits.get(at..).unwrap_or_default());
}
