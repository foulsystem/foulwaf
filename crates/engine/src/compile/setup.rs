// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The setup pre-evaluation: the rules that only configure the `TX` collection run once, at compile time, and leave a
//! snapshot every transaction starts from (D9).
//!
//! `crs-setup.conf` and `REQUEST-901-INITIALIZATION.conf` open phase 1 with rules that read `TX` and write `TX`:
//! `SecAction`s that set the paranoia and anomaly thresholds, `SecRule &TX:detection_paranoia_level "@eq 0"` that
//! default what a site did not set. They depend on no request, so evaluating them per request is the same work every
//! time. This pass walks the phase 1 rules in source order and consumes the longest prefix it can evaluate with
//! certainty; the first rule it cannot ends the prefix and stays in the program, with everything after it.
//!
//! A rule is consumed only if the compiler can tell that running it per request would give the same result:
//!
//! - every link reads `TX` only, with no transformation, and uses `@eq`, `@ge`, `@gt`, `@lt`, `@rx` or
//!   `@unconditionalMatch`;
//! - every macro it expands is a `TX` macro;
//! - what it does when it matches is `setvar`: no `capture`, `ctl`, `initcol`, `skipAfter`, `deny` or `log` (a
//!   rule that logs is an observation, not a setting);
//! - every number it parses is one (an operand or `TX` value that is not a number ends the prefix, as do the cases
//!   where Coraza reads a number from text that is not one: blanks before it, a tail after it).
//!
//! The idea is that of zentinel-modsec's per-site initial transaction
//! (`zentinel-modsec v0.19.0:src/engine/transaction/initial.rs`), lifted without its code (D1); the criteria above
//! are ours.
//!
//! A rule that fails half way (an unevaluable link after a matching one) is not consumed, and the snapshot does not
//! keep what its earlier links did.

use std::collections::BTreeMap;

use super::ir::{
    Disposition, Effect, Link, Matcher, NumericOperator, Op, Selector, SetVar, TemplateId,
};
use super::lower::Placed;
use super::tables::Tables;
use crate::operator::{Folds, atoi, relative_change};
use crate::seclang::{Macro, RulePhase, Segment, Template, Variable};
use crate::transform::to_lower;

/// The `TX` collection as the setup rules leave it: lowercase key to value.
pub(crate) type Snapshot = BTreeMap<String, String>;

/// Consumes the evaluable prefix of the phase 1 rules of `placed` and returns the `TX` it leaves, with how many
/// rules it consumed. A marker, or a rule of another phase, between two consumed rules stays where it is.
pub(super) fn pre_evaluate(placed: &mut Vec<Placed>, tables: &Tables) -> (Snapshot, usize) {
    let mut tx = Snapshot::new();
    let mut consumed = Vec::new();
    for (index, entry) in placed.iter().enumerate() {
        let Placed::Rule(lowered) = entry else {
            continue;
        };
        if lowered.phase != RulePhase::RequestHeaders {
            continue;
        }
        let mut trial = tx.clone();
        match run(
            &lowered.op,
            lowered.skip_after.is_some(),
            &mut trial,
            tables,
        ) {
            Some(()) => {
                tx = trial;
                consumed.push(index);
            }
            None if harmless(&lowered.op, lowered.skip_after.is_some(), tables) => {}
            None => break,
        }
    }
    let count = consumed.len();
    let mut at = 0_usize;
    placed.retain(|_| {
        let keep = !consumed.contains(&at);
        at = at.saturating_add(1);
        keep
    });
    (tx, count)
}

/// Whether a rule the pre-evaluation cannot run may stay where it is while the rules after it are evaluated first:
/// it neither reads nor writes `TX` (its `msg` and `logdata` included: they expand when it matches), does not jump,
/// and has no `ctl` that changes which rules run. Moving a setup rule before it then changes nothing the rule can
/// observe. It may deny: a request it interrupts goes on to phase 5
/// with the setup values in `TX` instead of without them, which changes no verdict (D54).
fn harmless(op: &Op, jumps: bool, tables: &Tables) -> bool {
    // `op.skip` is not set yet: `split` resolves it after this pass, so the rule's `skipAfter` is the guard.
    !jumps
        && [op.msg, op.log_data]
            .into_iter()
            .flatten()
            .all(|template| !reads_tx(template, tables))
        && op.links.iter().all(|link| {
            !link.capture
                && link
                    .targets
                    .iter()
                    .all(|target| target.variable != Variable::Tx)
                && link.effects.iter().all(|effect| {
                    matches!(
                        effect,
                        Effect::ForceRequestBodyVariable(_) | Effect::RequestBodyProcessor(_)
                    )
                })
                && match &link.matcher {
                    Matcher::Numeric { operand, .. } | Matcher::Text { operand, .. } => {
                        tables.template_of(*operand).is_some_and(|t| {
                            t.segments.iter().all(|s| matches!(s, Segment::Literal(_)))
                        })
                    }
                    _ => true,
                }
        })
}

/// Whether the template expands a `TX` macro.
fn reads_tx(template: TemplateId, tables: &Tables) -> bool {
    tables.template_of(template).is_none_or(|t| {
        t.segments.iter().any(|s| {
            matches!(
                s,
                Segment::Macro(Macro {
                    variable: Variable::Tx,
                    ..
                })
            )
        })
    })
}

/// Runs `op` against `tx`. `None` when it cannot be evaluated here; `tx` is then in no useful state.
fn run(op: &Op, skips: bool, tx: &mut Snapshot, tables: &Tables) -> Option<()> {
    for link in &op.links {
        let values = values(link, tx, tables)?;
        let mut matched = Vec::new();
        for value in values {
            if matches(link, &value, tx, tables)? {
                matched.push(value);
            }
        }
        if matched.is_empty() {
            // The chain fails: no more links, and what the earlier ones did stays (`coraza
            // v3.9.0:internal/corazawaf/rule.go:615`: their non-disruptive actions ran when they matched).
            return Some(());
        }
        if link.capture {
            return None;
        }
        // Once per matched value (D10).
        for _ in &matched {
            for effect in &link.effects {
                match effect {
                    Effect::SetVar { key, operation } => set_var(*key, *operation, tx, tables)?,
                    Effect::RuleEngine(_)
                    | Effect::RequestBodyProcessor(_)
                    | Effect::ForceRequestBodyVariable(_)
                    | Effect::RemoveRules(_)
                    | Effect::RemoveTarget { .. }
                    | Effect::InitCol => return None,
                }
            }
        }
    }
    // The whole chain matched.
    (op.disposition == Disposition::Pass && !op.log && !skips).then_some(())
}

/// The values a link inspects: its targets', or the one empty value of a `SecAction`.
fn values(link: &Link, tx: &Snapshot, tables: &Tables) -> Option<Vec<String>> {
    if link.targets.is_empty() {
        return matches!(link.matcher, Matcher::Always).then(|| vec![String::new()]);
    }
    let mut values = Vec::new();
    for target in &link.targets {
        if target.variable != Variable::Tx {
            return None;
        }
        let mut selected = Vec::new();
        for (key, value) in tx {
            let chosen = match &target.selector {
                None => true,
                Some(selector) => key_matches(selector, key, tables)?,
            };
            if !chosen {
                continue;
            }
            let mut excluded = false;
            for exception in &target.exceptions {
                excluded |= key_matches(exception, key, tables)?;
            }
            if !excluded {
                selected.push(value.clone());
            }
        }
        if target.count {
            values.push(selected.len().to_string());
        } else {
            values.append(&mut selected);
        }
    }
    // A target with no value gives the operator nothing to match, negated or not: the link does not match
    // (`coraza v3.9.0:internal/corazawaf/rule.go:295-344` runs the operator once per value).
    Some(values)
}

fn key_matches(selector: &Selector, key: &str, tables: &Tables) -> Option<bool> {
    match selector {
        Selector::Key(wanted) => Some(**wanted == *key),
        Selector::Regex(id) => Some(tables.regexes.get(*id)?.is_match(key.as_bytes())),
    }
}

/// Whether `link`'s operator matches `value`.
fn matches(link: &Link, value: &str, tx: &Snapshot, tables: &Tables) -> Option<bool> {
    if link.multi_match || !tables.chain_of(link.transformations)?.is_empty() {
        return None;
    }
    let found = match &link.matcher {
        Matcher::Always => true,
        Matcher::Rx { rx, .. } => rx.matches(
            tables.regexes.all(),
            value.as_bytes(),
            &mut Folds::default(),
            None,
            None,
        ),
        Matcher::Numeric { operator, operand } => {
            let operand = number(&expand(tables.template_of(*operand)?, tx)?)?;
            let value = number(value)?;
            match operator {
                // `coraza v3.9.0:internal/operators/{eq,ge,gt,lt}.go`: the value is the left side.
                NumericOperator::Eq => value == operand,
                NumericOperator::Ge => value >= operand,
                NumericOperator::Gt => value > operand,
                NumericOperator::Lt => value < operand,
            }
        }
        Matcher::Text { .. }
        | Matcher::ByteRange(_)
        | Matcher::Pm(_)
        | Matcher::DetectSqli
        | Matcher::DetectXss
        | Matcher::ValidateUrlEncoding
        | Matcher::ValidateUtf8Encoding
        | Matcher::IpMatch(_) => {
            return None;
        }
    };
    Some(found != link.negated)
}

/// A side of a numeric operator: an empty text is 0; text that is not a number (`strconv.Atoi` fails, or is out of
/// range) is not evaluated here. Where `Atoi` takes the text, the numeric operators read the same number from it.
fn number(text: &str) -> Option<i64> {
    if text.is_empty() {
        Some(0)
    } else {
        atoi(text.as_bytes()).ok()
    }
}

/// A `TX` key as the collections store it: folded as [`crate::transform::fold_key`] folds a valid UTF-8 key.
fn fold(key: &str) -> String {
    to_lower(key).into_owned()
}

/// Expands a template that holds literals and `TX` macros only.
fn expand(template: &Template, tx: &Snapshot) -> Option<String> {
    let mut out = String::new();
    for segment in &template.segments {
        match segment {
            Segment::Literal(text) => out.push_str(text),
            Segment::Macro(Macro {
                variable: Variable::Tx,
                key: Some(key),
            }) => out.push_str(tx.get(&fold(key)).map_or("", String::as_str)),
            Segment::Macro(_) => return None,
        }
    }
    Some(out)
}

/// `setvar` on the snapshot, as `coraza v3.9.0:internal/actions/setvar.go:156-283` does: the key is expanded and
/// folded, an empty key does nothing, a plain value is stored as it expands, and `=+` and `=-` are
/// [`relative_change`]'s, as the runtime's (`state/tx.rs`).
fn set_var(key: TemplateId, operation: SetVar, tx: &mut Snapshot, tables: &Tables) -> Option<()> {
    let key = fold(&expand(tables.template_of(key)?, tx)?);
    if key.is_empty() {
        return Some(());
    }
    match operation {
        SetVar::Set(value) => {
            let value = expand(tables.template_of(value)?, tx)?;
            tx.insert(key, value);
        }
        SetVar::Add(value) | SetVar::Subtract(value) => {
            let operand = expand(tables.template_of(value)?, tx)?;
            let current = tx.get(&key).map_or("", String::as_str);
            let subtracts = matches!(operation, SetVar::Subtract(_));
            if let Some(result) = relative_change(current.as_bytes(), operand.as_bytes(), subtracts)
            {
                tx.insert(key, result.to_string());
            }
        }
        SetVar::Delete => {
            tx.remove(&key);
        }
    }
    Some(())
}
