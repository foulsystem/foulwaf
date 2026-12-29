// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The operations a [`Program`](crate::Program) holds: what the compiler produces and the evaluator reads (D9).
//!
//! Everything here is plain owned data: a program is immutable and shared (D10), so nothing is lazy and nothing is
//! behind interior mutability. Names that repeat across rules are indexes into the program's tables
//! ([`TransformationChainId`], [`TemplateId`], [`RegexId`]), never copies.

use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::Arc;

use crate::operator::{ByteRange, IpList, PhraseSet};
use crate::seclang::{IdRange, RuleEngine, RuleId, RulePhase, Severity, Variable};

/// Where a rule or one of its chain links was written, for errors and logs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Site {
    /// The [`Source::name`](crate::Source::name) of the file.
    pub(crate) file: Arc<str>,
    /// The 1-based line the directive starts on.
    pub(crate) line: u32,
}

/// An interned transformation chain: the `t:` list of a link, `t:none` already applied.
///
/// Equal lists share one id, so M0.10's per-transaction cache keys on `(TransformationChainId, value)`: two rules
/// that transform the same value the same way transform it once (D10). The empty list is a chain like any other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TransformationChainId(pub(crate) u32);

/// An interned macro template (`%{tx.score}` segments, or plain text): an index into the program's templates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct TemplateId(pub(crate) usize);

/// A compiled regular expression: an index into the program's regexes. Equal patterns share one id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct RegexId(pub(crate) usize);

/// One rule, chain folded: its links run in order and all must match.
///
/// The first link is the chain starter. Whatever the rule does when its links all match (disposition, jump, log
/// flags, metadata) lives here; what each link does per matched value lives in the [`Link`].
#[derive(Debug)]
pub(crate) struct Op {
    pub(crate) id: RuleId,
    pub(crate) site: Site,
    /// At least one: the starter.
    pub(crate) links: Box<[Link]>,
    /// What `block` or the rule's own disruptive action comes to, after the `SecDefaultAction` merge.
    pub(crate) disposition: Disposition,
    pub(crate) status: Option<NonZeroU16>,
    /// `skipAfter`: how many ops to advance from this one in the same phase's list. Never zero, so a jump goes
    /// forward only; landing on the list's length ends the phase.
    pub(crate) skip: Option<NonZeroUsize>,
    pub(crate) log: bool,
    pub(crate) severity: Option<Severity>,
    pub(crate) msg: Option<TemplateId>,
    pub(crate) log_data: Option<TemplateId>,
    pub(crate) tags: Arc<[Box<str>]>,
}

/// What a matching rule does to the request: `pass` continues, `deny` interrupts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Disposition {
    Pass,
    Deny,
}

/// One `SecRule` of a chain.
#[derive(Debug)]
pub(crate) struct Link {
    pub(crate) targets: Box<[Target]>,
    /// The operator is negated (`!@rx`).
    pub(crate) negated: bool,
    pub(crate) matcher: Matcher,
    pub(crate) transformations: TransformationChainId,
    pub(crate) multi_match: bool,
    /// The link writes the operator's capture groups to `TX` ([`Captures`](crate::operator::Captures)).
    pub(crate) capture: bool,
    /// The link's non-disruptive actions, in source order; each runs once per matched value (D10).
    pub(crate) effects: Box<[Effect]>,
}

/// One variable a link inspects.
#[derive(Debug)]
pub(crate) struct Target {
    pub(crate) variable: Variable,
    /// `&VARIABLE`: the count of values, not the values.
    pub(crate) count: bool,
    pub(crate) selector: Option<Selector>,
    /// `!VARIABLE:key` entries folded into this target (and `SecRuleUpdateTarget*` exclusions).
    pub(crate) exceptions: Box<[Selector]>,
}

impl Target {
    /// The key of the selector when it has one and it is not empty: what names a count (`&ARGS:id` is `ARGS:id`'s
    /// count, kept under `id`, `coraza v3.9.0:internal/corazawaf/transaction.go:633-636`).
    pub(crate) fn selector_key(&self) -> Option<&[u8]> {
        match &self.selector {
            Some(Selector::Key(key)) if !key.is_empty() => Some(key.as_bytes()),
            _ => None,
        }
    }
}

/// The part of a collection a target selects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Selector {
    /// One key, lowercased unless its collection is case-sensitive (D7).
    Key(Box<str>),
    /// Every key the pattern matches.
    Regex(RegexId),
}

/// An `@rx` operand: the regex that reads bytes and how a value that is not ASCII is read (D148).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rx {
    /// The pattern compiled in byte mode (D8).
    pub(crate) bytes: RegexId,
    pub(crate) reading: Reading,
}

/// How an `@rx` reads a value that is not ASCII (D148, D203); an ASCII value is always read by the byte regex, which
/// reads it as Go does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reading {
    /// By the byte regex: the pattern has no class that takes a non-ASCII byte, so bytes and characters read the
    /// same, or it names a byte of 0x80 or above and Coraza reads it as bytes too.
    Bytes,
    /// By characters; after the byte regex when the value is not valid UTF-8.
    Characters(Characters),
    /// As [`Reading::Characters`], then by the byte regex when the characters do not match: the pattern counts
    /// characters, and Coraza retries it on the bytes.
    CharactersThenBytes(Characters),
}

/// What reads the characters of a value (D203).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Characters {
    /// The byte regex, on the folded copy of the value (`operator/fold.rs`): the pattern names no non-ASCII character.
    /// [`FoldWhen`] says when the copy is made (D210).
    Folded(FoldWhen),
    /// This regex, built from the byte regex's syntax tree (D148): the pattern names a non-ASCII character, which the
    /// folded copy has lost.
    Twin(RegexId),
}

/// When an `@rx` that reads the folded copy makes the copy (D210).
///
/// The copy has one 0xFF for each character or invalid byte of the value, and the pattern names no non-ASCII
/// character, so each class of it takes every non-ASCII byte or none. When each class that takes them stands directly
/// under a `*` or a `+` (`compile/runes.rs`, `walk`), expanding each 0xFF of a match on the copy back into the bytes
/// it stands for gives a match on the value: the loop takes more turns. Nothing else reads a byte that the fold
/// changed: ASCII literals and classes see ASCII only, and so do the anchors and an ASCII `\b` (the byte-mode parser's
/// own), whose neighbours are as non-word in the value as in the copy. A Unicode `\b` (`(?u:\b)`, which Go rejects)
/// tells a word character by the character, so the pattern has a [`Characters::Twin`] instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FoldWhen {
    /// Fold each value that is not ASCII: a class that takes 0xFF stands outside such a loop (`.{3}`, `^.$`), so it
    /// counts characters, and a value that the byte regex rejects may still match its copy. This is the pattern for
    /// which [`Rx::negated`] turns [`Reading::CharactersThenBytes`] into [`Reading::Characters`]; the answer stays.
    Always,
    /// Run the byte regex on the value first, and fold only a value it matches: every class that takes 0xFF stands
    /// directly under a `*` or a `+`, so a value the byte regex rejects has a copy it rejects too. The copy still
    /// gives the verdict and the groups.
    BytesMatch,
}

impl Rx {
    /// The reading of a negated `@rx`: the characters alone, without the retry on the bytes, as Coraza's
    /// `CharMatchOnly` does (`coraza v3.9.0:internal/corazawaf/rule.go:873-875`).
    pub(crate) fn negated(self) -> Self {
        let reading = match self.reading {
            Reading::CharactersThenBytes(characters) => Reading::Characters(characters),
            reading @ (Reading::Bytes | Reading::Characters(_)) => reading,
        };
        Self { reading, ..self }
    }
}

/// The operator of a link, with everything it needs at run time already resolved.
#[derive(Debug)]
pub(crate) enum Matcher {
    /// `@rx`: the compiled pattern and the prefilter seam (D10).
    Rx {
        rx: Rx,
        /// A literal every match must contain, for a prefilter to test before the regex runs (D46). Always `None`
        /// until the prefilter lands; the seam exists so an op already knows its requirement.
        #[expect(
            dead_code,
            reason = "D10's prefilter would read it; no profile has asked for one (D33)"
        )]
        required_literal: Option<Box<[u8]>>,
    },
    /// `@eq`, `@ge`, `@gt`, `@lt`: the value is compared with the expanded operand.
    Numeric {
        operator: NumericOperator,
        operand: TemplateId,
    },
    /// `@streq`, `@within`, `@beginsWith`, `@endsWith`, `@contains`: byte-wise, the operand macro-expanded.
    Text {
        operator: TextOperator,
        operand: TemplateId,
    },
    /// `@validateByteRange`: matches a value that holds a byte outside the table (D56).
    ByteRange(ByteRange),
    /// `@unconditionalMatch`, `@validateByteRange` with no operand, and what `SecAction` is.
    Always,
    /// `@pm` and `@pmFromFile`: the automaton of the phrases, built at load (D61). The engine does no I/O at run
    /// time (D10); the rules that name the same file share one.
    Pm(Arc<PhraseSet>),
    /// `@detectSQLi`: libinjection on the value; the fingerprint is `TX:0` when the rule captures (D11).
    DetectSqli,
    /// `@detectXSS`: libinjection on the value, a verdict only (D11).
    DetectXss,
    /// `@validateUrlEncoding`: matches a value with a `%` not followed by two hex digits (D146).
    ValidateUrlEncoding,
    /// `@validateUtf8Encoding`: matches a value that is not valid UTF-8 (D146).
    ValidateUtf8Encoding,
    /// `@ipMatch`: the value is an address in the list, built at load (D226).
    IpMatch(IpList),
}

/// The numeric operators of the CRS profile. The value is the left side: `@gt 5` matches values above 5.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NumericOperator {
    Eq,
    Ge,
    Gt,
    Lt,
}

/// The string operators of the CRS profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TextOperator {
    Streq,
    Within,
    BeginsWith,
    EndsWith,
    Contains,
}

/// A non-disruptive action of a link.
#[derive(Debug)]
pub(crate) enum Effect {
    SetVar {
        key: TemplateId,
        operation: SetVar,
    },
    /// `ctl:ruleEngine`: the mode for the rest of the transaction.
    RuleEngine(RuleEngine),
    /// `ctl:requestBodyProcessor`: the processor, by name (D59).
    RequestBodyProcessor(Box<str>),
    /// `ctl:forceRequestBodyVariable` (D59).
    ForceRequestBodyVariable(bool),
    /// `ctl:ruleRemoveById`, `ctl:ruleRemoveByTag`: the rules the transaction stops running (D64).
    RemoveRules(RuleSelector),
    /// `ctl:ruleRemoveTargetById`, `ctl:ruleRemoveTargetByTag`: the transaction stops reading `variable` (only the
    /// `selector` part of it, when there is one) in those rules (D64).
    RemoveTarget {
        rules: RuleSelector,
        variable: Variable,
        selector: Option<Selector>,
    },
    /// `initcol` is outside the profile's run-time (D2): a transaction that reaches it fails with an error.
    InitCol,
}

/// The rules a `ctl:ruleRemove*` form names: a range of ids (one id is a range of one) or a tag, compared whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RuleSelector {
    Ids(IdRange),
    Tag(Box<str>),
}

impl RuleSelector {
    /// Whether `op` is one of the rules.
    pub(crate) fn selects(&self, op: &Op) -> bool {
        match self {
            Self::Ids(range) => range.start <= op.id && op.id <= range.end,
            Self::Tag(tag) => op.tags.contains(tag),
        }
    }
}

/// What `setvar` does to its `TX` variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SetVar {
    Set(TemplateId),
    Add(TemplateId),
    Subtract(TemplateId),
    Delete,
}

/// The number of `ModSecurity` phases; programs keep one op list per phase.
pub(crate) const PHASES: usize = 5;

/// The index of `phase` in a per-phase array: phase 1 is 0.
pub(crate) const fn phase_index(phase: RulePhase) -> usize {
    match phase {
        RulePhase::RequestHeaders => 0,
        RulePhase::RequestBody => 1,
        RulePhase::ResponseHeaders => 2,
        RulePhase::ResponseBody => 3,
        RulePhase::Logging => 4,
    }
}
