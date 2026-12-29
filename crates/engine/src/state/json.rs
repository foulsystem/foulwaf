// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The `json` body processor: a request body flattened into `ARGS_POST` entries (D43, D127).
//!
//! It is a port of `readJSON` and `readItems` of Coraza (`coraza v3.9.0:internal/bodyprocessors/json.go:140-485`)
//! over the reading of `gjson` in [`lexer`]. The flattening keeps what Coraza's does:
//!
//! - an entry is named by the path to it: `json`, then `.name` for a member of an object and `.0`, `.1`, ... for
//!   an element of an array, so `{"a":[1,{"b":null}]}` is `json.a.0` = `1` and `json.a.1.b` = nothing;
//! - the value is a string unescaped, `null` as nothing, and any other token as written (`1.50e3`, `true`);
//! - an array also adds an entry under its own path, with its length as the value (`json.a` = `2`), after its
//!   elements;
//! - a member whose value is `{}` or `[]` adds an entry under its own path with nothing as the value, so that its
//!   name reaches `ARGS_NAMES` (`json.go:378-385`);
//! - a name that holds `ſ` (U+017F) or `K` (U+212A) adds each entry a second time, under the name with these
//!   written `s` and `k`: Go's JSON decoder matches them to the ASCII letters (`json.go:487-503`);
//! - two members that flatten to one name, or a name used twice, each add an entry: no value is dropped;
//! - the name is the path as it is, so a member whose name holds a `.` is no different from nesting.
//!
//! The walk reads the body once, front to back, whatever its nesting (`json.go:341-342`). Over a body that is not
//! JSON it steps over the bytes that start no value and stops at a token cut short, and the entries it added come
//! first and the failure after, as the processor reports it (D43).
//!
//! # Limits
//!
//! Each of the three bounds what a hostile body costs.
//!
//! - **Arguments.** The walk stops when `SecArgumentsLimit` entries are added, and reports it as truncated. The
//!   length entries of arrays count apart, up to the same limit.
//! - **Bytes.** The names and values added may not total more than eight times the body or 64 KiB, whichever is
//!   more, nor more than the body plus 1 KiB per argument the limit allows (`json.go:144-149`); past it the walk
//!   fails with [`Error::Budget`].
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

use self::lexer::Root;
use crate::deadline::Deadline;

/// The flattened names start with this (`coraza v3.9.0:internal/bodyprocessors/json.go:142`).
const ROOT: &[u8] = b"json";

/// How much of the body's size the flattened form may take (`json.go:113`).
const BUDGET_FACTOR: usize = 8;

/// The budget of a body too small for the factor (`json.go:121`).
const BUDGET_FLOOR: usize = 64 << 10;

/// The bytes each argument the limit allows may add over the body, twice (`json.go:125`, `:148`).
const BUDGET_PER_ARGUMENT: usize = 512;

/// The two letters Go's JSON decoder matches to ASCII ones, and these (`json.go:487`).
const FOLDS: [(&str, u8); 2] = [("\u{17f}", b's'), ("\u{212a}", b'k')];

/// Why the processor fails. The messages are Coraza's (`json.go:169`, `:184`, `:187`), and rule 200002 logs them.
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
/// reaches them, then checks the body (`json.go:140-190`).
///
/// An entry is emitted before the failure is known: a body that fails still gives what its valid part holds, and
/// a rule can act on it. Once `deadline` passed (D85) the walk and the check end, and the outcome is the default:
/// no rule runs on what the walk gave.
pub(crate) fn flatten<'body>(
    body: &'body [u8],
    limits: Limits,
    deadline: &mut Deadline,
    emit: impl FnMut(&[u8], Cow<'body, [u8]>),
) -> Outcome {
    let walked = Walk::new(body.len(), limits, emit).run(body, deadline);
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

/// One open container: a `frame` of `readItems` (`json.go:343-350`).
#[derive(Default)]
struct Frame {
    /// The length of the name of the container itself, which the name of each item extends.
    base: usize,
    object: bool,
    /// How many elements an array gave, for its length entry.
    array_len: usize,
    /// A limit cut the walk of the container short.
    truncated: bool,
    /// The container holds an item.
    has_member: bool,
}

struct Walk<F> {
    emit: F,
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
}

impl<'body, F: FnMut(&[u8], Cow<'body, [u8]>)> Walk<F> {
    fn new(body_len: usize, limits: Limits, emit: F) -> Self {
        let cap = limits
            .arguments
            .get()
            .saturating_mul(2)
            .saturating_mul(BUDGET_PER_ARGUMENT)
            .saturating_add(body_len);
        Self {
            emit,
            limits,
            body_len,
            budget: body_len
                .saturating_mul(BUDGET_FACTOR)
                .max(BUDGET_FLOOR)
                .min(cap),
            name: ROOT.to_vec(),
            used: 0,
            arguments: 0,
            lengths: 0,
        }
    }

    /// The walk, and the outcome of a failure: truncated if a limit cut any container still open short.
    fn run(mut self, body: &'body [u8], deadline: &mut Deadline) -> Outcome {
        let mut stack = Vec::new();
        let walked = match lexer::parse(body) {
            None => Ok(Outcome::default()),
            Some(Root::Scalar(value)) => self.scalar(value),
            Some(Root::Container(json)) => {
                stack.push(Frame {
                    base: ROOT.len(),
                    object: json.first() == Some(&b'{'),
                    ..Frame::default()
                });
                self.walk(json, &mut stack, deadline)
            }
        };
        walked.unwrap_or_else(|error| Outcome {
            truncated: stack.iter().any(|frame| frame.truncated),
            error: Some(error),
        })
    }

    /// A body that is one value and no container is an array of it (`json.go:331-339`).
    fn scalar(&mut self, value: Cow<'body, [u8]>) -> Result<Outcome, Error> {
        self.name.extend_from_slice(b".0");
        self.leaf(value)?;
        self.name.truncate(ROOT.len());
        Ok(Outcome {
            truncated: self.length(1)?,
            error: None,
        })
    }

    /// The loop of `readItems` (`json.go:395-484`), over `json` from its opening `{` or `[`, which `stack` holds.
    ///
    /// Stops, with no outcome, once `deadline` passed (D85): no rule reads what the walk gave. A step weighs the bytes
    /// the walk went over, so that the clock is read as often as a long token or a run of stray bytes costs.
    fn walk(
        &mut self,
        json: &'body [u8],
        stack: &mut Vec<Frame>,
        deadline: &mut Deadline,
    ) -> Result<Outcome, Error> {
        let mut at: usize = 1;
        let mut stepped = 0;
        let mut truncated = false;
        loop {
            let nested = stack.len() > 1;
            let Some(frame) = stack.last_mut() else {
                return Ok(Outcome {
                    truncated,
                    error: None,
                });
            };
            if deadline.step(at.saturating_sub(stepped).max(1)) {
                return Ok(Outcome::default());
            }
            stepped = at;
            let key = match seek(json, at, frame.object, nested) {
                Next::Item(start, key) => {
                    at = start;
                    key
                }
                Next::Close(close) => {
                    at = close.saturating_add(1);
                    if let Some(frame) = stack.pop() {
                        truncated = self.pop(frame, stack.last_mut())?;
                    }
                    continue;
                }
                Next::End => {
                    while let Some(frame) = stack.pop() {
                        truncated = self.pop(frame, stack.last_mut())?;
                    }
                    continue;
                }
            };
            let first = json.get(at).copied();
            let token = if matches!(first, Some(b'{' | b'[')) {
                None
            } else if let Some(token) = lexer::token(lexer::rest(json, at))
                && !token.cut()
            {
                Some(token)
            } else {
                // A token cut short ends the walk, as the reader of a cut body would.
                at = json.len();
                continue;
            };
            if self.arguments >= self.limits.arguments.get() {
                return Ok(Outcome {
                    truncated: true,
                    error: None,
                });
            }
            frame.has_member = true;
            self.name.push(b'.');
            if frame.object {
                self.name.extend_from_slice(&key);
            } else {
                push_decimal(&mut self.name, frame.array_len);
                frame.array_len = frame.array_len.saturating_add(1);
            }
            if let Some(token) = token {
                // A token takes its first byte at least: the bound keeps the walk moving whatever `raw` says.
                at = at.saturating_add(token.raw.len().max(1));
                self.leaf(token.value)?;
                self.name.truncate(frame.base);
            } else {
                if stack.len() >= self.limits.depth.get() {
                    return Err(Error::Recursion);
                }
                stack.push(Frame {
                    base: self.name.len(),
                    object: first == Some(b'{'),
                    ..Frame::default()
                });
                at = at.saturating_add(1);
            }
        }
    }

    /// `pop` (`json.go:366-394`): closes `frame`, the innermost container, taken off the stack, and gives whether a
    /// limit cut it short.
    fn pop(&mut self, mut frame: Frame, parent: Option<&mut Frame>) -> Result<bool, Error> {
        self.name.truncate(frame.base);
        if frame.array_len > 0 && !frame.truncated {
            frame.truncated = self.length(frame.array_len)?;
        }
        if let Some(parent) = parent {
            if !frame.has_member && parent.object {
                self.leaf(Cow::Borrowed(&[]))?;
            }
            parent.truncated = parent.truncated || frame.truncated;
            self.name.truncate(parent.base);
        }
        Ok(frame.truncated)
    }

    /// `leaf` (`json.go:273-293`): one value under the name.
    fn leaf(&mut self, value: Cow<'body, [u8]>) -> Result<(), Error> {
        let added = self.add(value)?;
        self.arguments = self.arguments.saturating_add(added);
        Ok(())
    }

    /// `writeLen` (`json.go:297-320`): the length of an array under the name, unless the length entries reached the
    /// argument limit, which gives `true`.
    fn length(&mut self, n: usize) -> Result<bool, Error> {
        if self.lengths >= self.limits.arguments.get() {
            return Ok(true);
        }
        let mut text = Vec::new();
        push_decimal(&mut text, n);
        let added = self.add(Cow::Owned(text))?;
        self.lengths = self.lengths.saturating_add(added);
        Ok(false)
    }

    /// Emits `value` under the name, then under its folded form when that differs, and gives how many entries that
    /// is; or none, if they do not fit in the budget.
    fn add(&mut self, value: Cow<'body, [u8]>) -> Result<usize, Error> {
        let folded = folded(&self.name);
        let cost = self.name.len().saturating_add(value.len()).saturating_add(
            folded
                .as_ref()
                .map_or(0, |folded| folded.len().saturating_add(value.len())),
        );
        if self.used.saturating_add(cost) > self.budget {
            return Err(Error::Budget {
                budget: self.budget,
                body: self.body_len,
            });
        }
        self.used = self.used.saturating_add(cost);
        if let Some(folded) = folded {
            (self.emit)(&self.name, value.clone());
            (self.emit)(&folded, value);
            Ok(2)
        } else {
            (self.emit)(&self.name, value);
            Ok(1)
        }
    }
}

/// What the walk finds next in an open container (`json.go:400-434`).
enum Next<'body> {
    /// An item whose value starts at the index, with its name if the container is an object.
    Item(usize, Cow<'body, [u8]>),
    /// The `}` or `]` at the index closes the container.
    Close(usize),
    /// The body ends first, or a name is cut short.
    End,
}

/// Looks for the next item from `at`, over the bytes that start no value. Only a `nested` container is closed by a
/// `}` or a `]`: the root is not, and what follows it is read as more of its items.
fn seek(json: &[u8], mut at: usize, object: bool, nested: bool) -> Next<'_> {
    let closes = |c: u8| nested && matches!(c, b'}' | b']');
    let mut key = Cow::Borrowed(&b""[..]);
    if object {
        while let Some(&c) = json.get(at)
            && c != b'"'
        {
            if closes(c) {
                return Next::Close(at);
            }
            at = at.saturating_add(1);
        }
        if let Some(token) = lexer::token(lexer::rest(json, at)) {
            if token.cut() {
                return Next::End;
            }
            at = at.saturating_add(token.raw.len());
            key = token.value;
        }
    }
    while let Some(&c) = json.get(at) {
        if matches!(
            c,
            b'{' | b'[' | b'"' | b'-' | b'+' | b'0'
                ..=b'9' | b't' | b'f' | b'n' | b'i' | b'I' | b'N'
        ) {
            return Next::Item(at, key);
        }
        if closes(c) {
            return Next::Close(at);
        }
        at = at.saturating_add(1);
    }
    Next::End
}

/// `foldedKey` (`json.go:491-503`): `name` with each of [`FOLDS`] written as its ASCII letter, or `None` when it holds
/// none of them. The bytes are read as they are, valid UTF-8 or not, as `strings.Replacer` reads them.
fn folded(name: &[u8]) -> Option<Vec<u8>> {
    let mut out: Option<Vec<u8>> = None;
    let mut at = 0;
    while let Some(rest) = name.get(at..)
        && let [first, ..] = rest
    {
        if let Some(&(letter, ascii)) = FOLDS
            .iter()
            .find(|(letter, _)| rest.starts_with(letter.as_bytes()))
        {
            out.get_or_insert_with(|| name.get(..at).unwrap_or_default().to_vec())
                .push(ascii);
            at = at.saturating_add(letter.len());
        } else {
            if let Some(out) = &mut out {
                out.push(*first);
            }
            at = at.saturating_add(1);
        }
    }
    out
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
