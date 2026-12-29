// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The compiler: parsed directives in, one flat list of operations per phase out (D9, D53, D54).
//!
//! Passes, in order, each in its own module:
//!
//! 1. [`draft`]: fold chains, hand each rule its phase's `SecDefaultAction`, and apply each [`exclusions`] directive to
//!    the rules loaded before it, as Coraza does.
//! 2. [`lower`]: turn each draft into an [`Op`], interning chains, macro templates and regexes in [`tables`].
//! 3. [`setup`]: run the `TX`-configuring prefix of phase 1 once, leaving the snapshot transactions start from.
//! 4. Here: split the rules into phases and resolve every `skipAfter` into an op index. `SecMarker` ends here.

#![cfg_attr(
    not(test),
    deny(clippy::indexing_slicing, clippy::arithmetic_side_effects)
)]

mod draft;
mod exclusions;
pub(crate) mod ir;
mod lower;
mod needs;
pub(crate) mod regexes;
mod runes;
mod setup;
mod tables;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::num::NonZeroUsize;

pub(crate) use ir::{Op, PHASES};
pub(crate) use setup::Snapshot;
pub(crate) use tables::TableParts;

use self::lower::{Lowering, Placed};
use self::tables::Tables;
use crate::program::{BodyGuardFault, CompileError, Resolver, UnevaluatedRule, Warning};
use crate::seclang::{LimitAction, Node, RuleEngine, RulePhase, Setting, Variable};

/// What compiling a rule set produced: immutable, and shared by every transaction.
#[derive(Debug)]
pub(crate) struct Compiled {
    /// One op list per phase, in source order; `phases[0]` is phase 1. Those of phases 3 and 4 are empty: no
    /// transaction runs them (D53).
    pub(crate) phases: [Box<[Op]>; PHASES],
    /// The rules of phases 3 and 4, which were compiled, so that a mistake in one is an error, then dropped; then
    /// the body guard that cannot work (D227).
    pub(crate) warnings: Vec<Warning>,
    pub(crate) tables: TableParts,
    /// The `TX` collection after the setup rules ran, keys lowercase (D9).
    pub(crate) initial_tx: Snapshot,
    pub(crate) settings: Settings,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "only the tests' golden counts read it")
    )]
    pub(crate) stats: Stats,
}

/// The directives the engine reads at run time; the last of each kind wins (`SecRuleEngine`, `SecArgumentsLimit`,
/// the `SecRequestBody*` ones).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    /// The mode a transaction starts in; `ctl:ruleEngine` changes it per transaction. `On` when no directive says
    /// (`coraza v3.9.0:internal/corazawaf/waf.go:363`).
    pub(crate) rule_engine: RuleEngine,
    /// `SecArgumentsLimit`; 1000 when no directive says (`waf.go:386`).
    pub(crate) argument_limit: NonZeroUsize,
    pub(crate) body: BodyConfig,
}

/// What body intake reads from the configuration (D59).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BodyConfig {
    /// `SecRequestBodyAccess`: off when no directive says (`waf.go:364`), and then the body is neither kept nor
    /// parsed.
    pub(crate) access: bool,
    /// `SecRequestBodyLimit`: 134217728 bytes when no directive says (`waf.go:365`); at most 1 GiB
    /// (`waf.go:468-473`).
    pub(crate) limit: NonZeroUsize,
    /// `SecRequestBodyLimitAction`: `Reject` when no directive says (`waf.go:366`).
    pub(crate) action: LimitAction,
    /// `SecRequestBodyJsonDepthLimit`: 1024 when no directive says (`waf.go:33-34`, `:367`); a limit below 1 is
    /// refused (`internal/seclang/directives.go:339-355`).
    pub(crate) json_depth_limit: NonZeroUsize,
    /// `SecUploadFileLimit`: 100 when no directive says (`coraza v3.9.0:internal/corazawaf/waf.go:387`), `None`
    /// when it is 0 (`internal/bodyprocessors/multipart.go:227`).
    pub(crate) upload_file_limit: Option<NonZeroUsize>,
}

/// `SecUploadFileLimit` when no directive says (`coraza v3.9.0:internal/corazawaf/waf.go:387`).
const DEFAULT_UPLOAD_FILE_LIMIT: NonZeroUsize = match NonZeroUsize::new(100) {
    Some(limit) => limit,
    None => NonZeroUsize::MIN,
};

/// `SecRequestBodyJsonDepthLimit` when no directive says (`waf.go:33-34`).
const DEFAULT_JSON_DEPTH_LIMIT: NonZeroUsize = match NonZeroUsize::new(1024) {
    Some(limit) => limit,
    None => NonZeroUsize::MIN,
};

/// `SecArgumentsLimit` when no directive says (`waf.go:386`).
const DEFAULT_ARGUMENT_LIMIT: NonZeroUsize = match NonZeroUsize::new(1000) {
    Some(limit) => limit,
    None => NonZeroUsize::MIN,
};

/// `SecRequestBodyLimit` when no directive says (`waf.go:365`).
pub(crate) const DEFAULT_BODY_LIMIT: NonZeroUsize = match NonZeroUsize::new(134_217_728) {
    Some(limit) => limit,
    None => NonZeroUsize::MIN,
};

impl Default for Settings {
    fn default() -> Self {
        Self {
            rule_engine: RuleEngine::On,
            argument_limit: DEFAULT_ARGUMENT_LIMIT,
            body: BodyConfig::default(),
        }
    }
}

impl Default for BodyConfig {
    fn default() -> Self {
        Self {
            access: false,
            limit: DEFAULT_BODY_LIMIT,
            action: LimitAction::Reject,
            json_depth_limit: DEFAULT_JSON_DEPTH_LIMIT,
            upload_file_limit: Some(DEFAULT_UPLOAD_FILE_LIMIT),
        }
    }
}

impl Settings {
    /// Takes the value of a directive this struct holds; [`Setting::Ignored`] is not the evaluator's.
    ///
    /// # Errors
    ///
    /// The reason, when a limit is one Coraza refuses to load: a body limit of 0 or above 1 GiB (`waf.go:467-473`), an
    /// arguments limit of 0 (`directives.go:2164-2166`).
    fn apply(&mut self, setting: &Setting) -> Result<(), &'static str> {
        match *setting {
            Setting::RuleEngine(mode) => self.rule_engine = mode,
            Setting::ArgumentsLimit(limit) => {
                self.argument_limit = usize::try_from(limit)
                    .ok()
                    .and_then(NonZeroUsize::new)
                    .ok_or("argument limit should be bigger than 0")?;
            }
            Setting::RequestBodyAccess(on) => self.body.access = on,
            Setting::RequestBodyLimit(limit) => {
                self.body.limit = usize::try_from(limit)
                    .ok()
                    .filter(|&limit| limit <= MAX_BODY_LIMIT)
                    .and_then(NonZeroUsize::new)
                    .ok_or("SecRequestBodyLimit must be between 1 and 1 GiB")?;
            }
            Setting::RequestBodyLimitAction(action) => self.body.action = action,
            Setting::RequestBodyJsonDepthLimit(limit) => {
                self.body.json_depth_limit = usize::try_from(limit)
                    .ok()
                    .and_then(NonZeroUsize::new)
                    .ok_or("limit must be a positive integer")?;
            }
            Setting::UploadFileLimit(limit) => {
                self.body.upload_file_limit =
                    usize::try_from(limit).ok().and_then(NonZeroUsize::new);
            }
            Setting::Ignored => {}
        }
        Ok(())
    }
}

/// 1 GiB, the largest `SecRequestBodyLimit` (`waf.go:472`).
const MAX_BODY_LIMIT: usize = 1_073_741_824;

/// What a compile counted, for the tests' golden counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Stats {
    /// Ops per phase, after the setup rules left the program and before the rules of phases 3 and 4 are dropped.
    pub(crate) ops: [usize; PHASES],
    /// The phase 1 rules run at compile time and removed from the program.
    pub(crate) pre_evaluated: usize,
    /// `@rx` operators of the rules of phases 1, 2 and 5, before deduplication and before the setup rules leave the program.
    pub(crate) rx_operators: usize,
    /// Distinct `@rx` patterns compiled.
    pub(crate) rx_patterns: usize,
    /// Of those, the patterns that also read characters (D148).
    pub(crate) rx_characters: usize,
    /// Of those, the patterns that count characters, retried on the bytes (D148).
    pub(crate) rx_retried: usize,
    /// Distinct selector patterns (`ARGS:/^id_/`) compiled.
    pub(crate) selector_patterns: usize,
    /// Distinct transformation chains.
    pub(crate) chains: usize,
    /// Distinct macro templates.
    pub(crate) templates: usize,
}

/// Compiles the parsed `nodes`.
///
/// # Errors
///
/// Any [`CompileError`] of the passes: a rule without an id, an exclusion naming a rule that does not exist, a regex
/// the `regex` crate rejects, a `skipAfter` whose marker does not follow it, an unresolvable `@pmFromFile`.
pub(crate) fn compile(nodes: Vec<Node>, resolver: &dyn Resolver) -> Result<Compiled, CompileError> {
    let (items, settings) = draft::group(nodes)?;

    let mut tables = Tables::default();
    let mut placed = Vec::with_capacity(items.len());
    {
        let mut lowering = Lowering {
            tables: &mut tables,
            resolver,
            files: HashMap::new(),
        };
        for item in items {
            placed.push(match item {
                draft::Item::Rule(rule)
                    if matches!(
                        rule.phase,
                        RulePhase::ResponseHeaders | RulePhase::ResponseBody
                    ) =>
                {
                    // Into tables of its own, dropped at once with its links: no transaction runs it.
                    let mut lowered = Lowering {
                        tables: &mut Tables::default(),
                        resolver,
                        files: HashMap::new(),
                    }
                    .rule(rule)?;
                    lowered.op.links = Box::default();
                    Placed::Rule(lowered)
                }
                draft::Item::Rule(rule) => Placed::Rule(lowering.rule(rule)?),
                draft::Item::Marker { name } => Placed::Marker(name.into()),
            });
        }
    }

    let rx_operators = placed
        .iter()
        .filter_map(|entry| match entry {
            Placed::Rule(lowered) => Some(lowered.op.links.iter()),
            Placed::Marker(_) => None,
        })
        .flatten()
        .filter(|link| matches!(link.matcher, ir::Matcher::Rx { .. }))
        .count();
    let (initial_tx, pre_evaluated) = setup::pre_evaluate(&mut placed, &tables);
    let mut phases = split(placed)?;
    let (rx_patterns, selector_patterns) = tables.regexes.counts();
    let (rx_characters, rx_retried) = tables.regexes.characters();
    let parts = tables.into_parts();
    let stats = Stats {
        ops: phases.each_ref().map(|ops| ops.len()),
        pre_evaluated,
        rx_operators,
        rx_patterns,
        rx_characters,
        rx_retried,
        selector_patterns,
        chains: parts.chains.len(),
        templates: parts.templates.len(),
    };
    let mut warnings = Vec::new();
    for (ops, phase) in phases.iter_mut().zip(1_u8..) {
        if matches!(phase, 3 | 4) {
            warnings.extend(std::mem::take(ops).iter().map(|op| {
                Warning::NotEvaluated(UnevaluatedRule {
                    rule_id: op.id.0,
                    phase,
                    file: op.site.file.to_string(),
                    line: op.site.line,
                })
            }));
        }
    }
    warnings.extend(
        body_guard(
            phases.get(1).map_or(&[], |ops| &**ops),
            settings.body.access,
        )
        .map(Warning::BodyGuard),
    );
    Ok(Compiled {
        phases,
        warnings,
        tables: parts,
        initial_tx,
        settings,
        stats,
    })
}

/// Why the body guard of a program cannot work, when it cannot (D227).
///
/// The guard is a rule of phase 2, the only phase that follows the body and can still deny, with a link that reads
/// the value of `INBOUND_DATA_ERROR`; its count is 1 with or without a truncated body. The variable is set only
/// when `access` is on (`state/body.rs`, `mark_body_truncated`), so a guard and `access` work together or not at
/// all. What the rule does on a match is not read: one that passes may log, or score for a later rule to deny, and
/// under `DetectionOnly` the guard that denies does no more.
fn body_guard(phase_2: &[Op], access: bool) -> Option<BodyGuardFault> {
    let guard = phase_2.iter().find(|op| {
        op.links
            .iter()
            .flat_map(|link| &link.targets)
            .any(|target| target.variable == Variable::InboundDataError && !target.count)
    });
    match (guard, access) {
        (None, true) => Some(BodyGuardFault::Missing),
        (Some(op), false) => Some(BodyGuardFault::NeverFires {
            rule_id: op.id.0,
            file: op.site.file.to_string(),
            line: op.site.line,
        }),
        (Some(_), true) | (None, false) => None,
    }
}

/// A `skipAfter` waiting for its marker.
struct Skip {
    op: usize,
    marker: Box<str>,
}

/// Buckets the rules by phase and resolves each `skipAfter` into the number of ops from the rule to the first op
/// after the first `SecMarker` of that name that follows it, in the rule's own phase (`SecMarker` is a no-op rule of
/// every phase in Coraza: `coraza v3.9.0:internal/corazawaf/rulegroup.go:224-240`, the `SkipAfter` handling of
/// `Eval`, which also stops at a rule whose id is the name; CRS names only markers).
/// The marker disappears: the jump is a count, and a marker that does not follow the rule gives no count.
fn split(placed: Vec<Placed>) -> Result<[Box<[Op]>; PHASES], CompileError> {
    let mut ops: [Vec<Op>; PHASES] = Default::default();
    let mut skips: [Vec<Skip>; PHASES] = Default::default();
    // Per phase, each marker with the index of the op that follows it.
    let mut markers: [Vec<(Box<str>, usize)>; PHASES] = Default::default();
    for entry in placed {
        match entry {
            Placed::Rule(lowered) => {
                let phase = ir::phase_index(lowered.phase);
                if let (Some(list), Some(wanted)) = (ops.get_mut(phase), lowered.skip_after)
                    && let Some(waiting) = skips.get_mut(phase)
                {
                    waiting.push(Skip {
                        op: list.len(),
                        marker: wanted,
                    });
                }
                if let Some(list) = ops.get_mut(phase) {
                    list.push(lowered.op);
                }
            }
            Placed::Marker(name) => {
                for (list, at) in ops.iter().zip(markers.iter_mut()) {
                    at.push((name.clone(), list.len()));
                }
            }
        }
    }
    for ((list, waiting), at) in ops.iter_mut().zip(&skips).zip(&markers) {
        for skip in waiting {
            let target = at.iter().find_map(|(name, after)| {
                if *name == skip.marker {
                    after.checked_sub(skip.op).and_then(NonZeroUsize::new)
                } else {
                    None
                }
            });
            let Some(op) = list.get_mut(skip.op) else {
                continue;
            };
            let Some(target) = target else {
                return Err(CompileError::Invalid {
                    reason: format!(
                        "rule {} skips to marker {} that no SecMarker defines after it",
                        op.id.0, skip.marker
                    ),
                    file: op.site.file.to_string(),
                    line: op.site.line,
                });
            };
            op.skip = Some(target);
        }
    }
    Ok(ops.map(Vec::into_boxed_slice))
}
