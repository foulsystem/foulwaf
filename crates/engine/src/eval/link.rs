// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! One link of a chain: select, transform, match, then replay what the matches call for (D57's contract).

use std::borrow::Cow;

use super::overlay::View;
use super::{Flow, PhaseSlot, Picked, Stop, pick_message, setvar};
use crate::compile::Compiled;
use crate::compile::ir::{Effect, Link, Matcher, Op, Target};
use crate::operator::{Captures, Env, FoldKey};
use crate::seclang::Variable;
use crate::state::matched::Key;
use crate::state::select::{Selected, Text};
use crate::state::{Collections, State};
use crate::transaction::Error;
use crate::transform::{Chain, TransformCache, apply_chain};

/// What the operator's answer on a value calls for, kept out of the selection so that the writes can borrow the
/// collections mutably (D57, D120).
#[derive(Debug)]
pub(super) enum Hit<'request> {
    /// The link matched the value.
    Matched(Matched<'request>),
    /// The link did not match the value, but its negated operator did, and wrote these groups first (D140).
    Captured(Vec<Vec<u8>>),
}

/// A value the link matched.
#[derive(Debug)]
pub(super) struct Matched<'request> {
    /// The variable that matched and the key it matched at, which `MATCHED_VAR_NAME` joins: a borrow of the request or
    /// the program when the collections did not own the key, a pointer when many entries share it ([`Text::key`]).
    variable: Variable,
    /// `None` for a value that has no key (a scalar, a count), which `MATCHED_VAR_NAME` shows without a colon.
    key: Option<Key<'request>>,
    /// The value the operator matched: transformed, if a `t:` changed it; a borrow of the request or the program when
    /// nothing changed it and the collections did not own it ([`Text::kept`]).
    value: Cow<'request, [u8]>,
    /// The groups of `@rx`, when the link captures.
    captures: Vec<Vec<u8>>,
}

/// Evaluates `link`; true when it matched at least one value.
///
/// A link that is the whole of a `SecAction` has no target and matches once, without a value
/// (`coraza v3.9.0:internal/corazawaf/rule.go:247-264`: the forced match has empty match data; it leaves
/// `MATCHED_VAR` as it was, where Coraza sets it to an unknown variable's empty value, which no CRS rule reads).
/// Any other link with no value to inspect does not match, negated or not
/// (`coraza v3.9.0:internal/corazawaf/rule.go:273-395`: the operator runs once per value).
///
/// Each selected value and each hit is a step of the deadline (D85): one operation over a collection of millions of
/// values stops at the deadline, not at its end. A link that matched before the deadline ends as matched: each hit
/// is replayed, then counted as a step, and a deadline found after a hit ends the link there instead of failing it,
/// so a deny rule that matched still interrupts. The deadline stays passed, and the next link or operation stops.
pub(super) fn eval<'request>(
    compiled: &'request Compiled,
    op: &Op,
    link: &'request Link,
    single: bool,
    state: &mut State<'request>,
    flow: &mut Flow,
    picked: &mut Picked,
) -> Result<bool, Stop> {
    if link.targets.is_empty() && matches!(link.matcher, Matcher::Always) {
        run_effects(compiled, op, link, state, flow)?;
        if single && op.log {
            pick_message(compiled, op, state, flow, picked)?;
        }
        return Ok(true);
    }
    let mut matched = false;
    // Taken out of the flow while the hits are replayed, because replaying borrows the flow; put back, emptied, for the
    // next link (D51).
    let mut hits: Vec<Hit<'request>> = std::mem::take(&mut flow.buffers.hits);
    for target in &link.targets {
        let collected = collect(compiled, op, link, target, state, flow, &mut hits);
        if matches!(collected, Err(Stop::DeadlineExceeded)) && matched {
            break;
        }
        collected?;
        for hit in hits.drain(..) {
            match hit {
                Hit::Matched(found) => {
                    matched = true;
                    replay(compiled, op, link, single, found, state, flow, picked)?;
                }
                Hit::Captured(groups) => set_captures(state, groups),
            }
            if flow.deadline.step(1) {
                break;
            }
        }
        if flow.deadline.passed() {
            break;
        }
    }
    flow.buffers.hits = recycle(hits);
    Ok(matched)
}

/// The values of `target` the link's operator matches, in order, in `hits` (which it empties first). Nothing is
/// written while it runs. It stops with [`Stop::DeadlineExceeded`] once the deadline passed.
fn collect<'request>(
    compiled: &Compiled,
    op: &Op,
    link: &Link,
    target: &'request Target,
    state: &mut State<'request>,
    flow: &mut Flow,
    hits: &mut Vec<Hit<'request>>,
) -> Result<(), Stop> {
    hits.clear();
    let State {
        collections, cache, ..
    } = state;
    let tables = &compiled.tables;
    let chain = tables
        .chains
        .get(usize::try_from(link.transformations.0).unwrap_or(usize::MAX))
        .ok_or(Error::Inconsistent(
            "a link names a transformation chain the program lacks",
        ))?;

    // What `ctl:ruleRemoveTarget*` left of the target: `rule.go:272-286`, applied at each link as it is evaluated.
    let narrowed;
    // The selection borrows the collections, so the flow keeps its allocation, empty, between links (D51).
    let mut selected: Vec<Selected<'_, 'request>> = std::mem::take(&mut flow.buffers.selected);
    match flow.overlay.view(op, target) {
        View::Unchanged(read) => collections.select(read, &tables.regexes, &mut selected),
        View::Narrowed(read) => {
            narrowed = read;
            collections.select(&narrowed, &tables.regexes, &mut selected);
        }
        View::Removed => select_nothing(target, &mut selected),
    }
    let inspected = inspect(
        compiled,
        link,
        target,
        chain,
        &selected,
        cache,
        collections,
        flow,
        hits,
    );
    flow.buffers.selected = recycle(selected);
    inspected
}

/// Hands back `buffer`'s allocation, emptied, as a buffer of `U`, which is `T` with other lifetimes: a type is the
/// same size whatever it borrows, so the standard library collects in place, and the next link selects or matches
/// without allocating.
fn recycle<T, U>(mut buffer: Vec<T>) -> Vec<U> {
    // Dropped in place: the iterator would move each element out first.
    buffer.clear();
    buffer.into_iter().filter_map(|_| None).collect()
}

/// Runs the link's operator on each `selected` value, transformed, and pushes those it matches to `hits`, and the
/// captures of those a negated operator matched (D140).
#[expect(
    clippy::too_many_arguments,
    reason = "the pieces `collect` split out of the state and the flow around the borrowed selection"
)]
fn inspect<'request>(
    compiled: &Compiled,
    link: &Link,
    target: &'request Target,
    chain: &Chain,
    selected: &[Selected<'_, 'request>],
    cache: &mut TransformCache,
    collections: &Collections<'_>,
    flow: &mut Flow,
    hits: &mut Vec<Hit<'request>>,
) -> Result<(), Stop> {
    if selected.is_empty() {
        return Ok(());
    }
    let tables = &compiled.tables;

    let env = Env {
        tables,
        macros: collections,
    };
    let mut bound = link.bind(&env, &mut flow.buffers.scratch);
    for value in selected {
        // One step for the transformations, one for the operator.
        if flow.deadline.step(2) {
            return Err(Stop::DeadlineExceeded);
        }
        if link.multi_match {
            // The value as it is, then each value a step of the chain changed (`rule.go:898-915`), each tried on its
            // own: a rule that matches several of them runs its actions for each (`rule.go:323-341`).
            let mut steps = chain.steps.iter();
            let mut candidate = value.value.reborrow();
            loop {
                let mut captures = Captures::default();
                let found = bound.matches(candidate.bytes(), None, &mut captures);
                let groups = captures.into_groups();
                queue(hits, found, groups, || Matched {
                    variable: target.variable,
                    key: matched_key(target, &value.key),
                    value: candidate.reborrow().kept(),
                    captures: Vec::new(),
                });
                let next = steps.by_ref().find_map(|step| {
                    let out = step.apply(candidate.bytes());
                    out.changed.then(|| out.value.into_owned())
                });
                let Some(next) = next else {
                    break;
                };
                candidate = Text::Transient(Cow::Owned(next));
            }
            continue;
        }
        let (transformed, fold) = if let Some(id) = value.id {
            let bytes = value.value.bytes();
            let mut fold = FoldKey {
                chain: None,
                value: id,
            };
            let present = bound.present(fold, bytes);
            // A chain that cannot change the value is not run, nor kept by the cache (D268).
            let changed = if chain.leaves_alone(present) {
                if bound.rules_out(present) {
                    continue;
                }
                None
            } else {
                cache.changed(link.transformations, id, bytes, |bytes| {
                    apply_chain(&chain.steps, bytes)
                })
            };
            // The pair the cache keys on (D55) names the bytes the chain made of the value, so an `@rx` that folds them
            // reads the copy another link made; a chain that left the value alone names the value itself (D203).
            fold.chain = changed.map(|_| link.transformations);
            let transformed = changed.map_or_else(
                || value.value.reborrow(),
                |bytes| Text::Transient(Cow::Borrowed(bytes)),
            );
            (transformed, Some(fold))
        } else {
            // A value with no identity (a count, a size) has nothing to key on and is transformed where it stands.
            (value.value.through(&chain.steps), None)
        };
        let mut captures = Captures::default();
        let found = bound.matches(transformed.bytes(), fold, &mut captures);
        let groups = captures.into_groups();
        queue(hits, found, groups, || Matched {
            variable: target.variable,
            key: matched_key(target, &value.key),
            value: transformed.kept(),
            captures: Vec::new(),
        });
    }
    Ok(())
}

/// Queues what the operator's answer on one value calls for; `groups` are what it wrote, which is nothing unless the
/// link captures. A value the link matched is a hit, with the groups. A value it did not match may still have its
/// groups written: Coraza's operator captures before `!` turns its answer (`coraza
/// v3.9.0:internal/corazawaf/transaction.go:538-547`, `rule.go:886-896`), so a negated `@rx` that matched the value, and
/// so did not match the link, leaves `TX:n` all the same (D140). That is a hit with nothing but the groups, replayed in
/// value order with the real ones.
fn queue<'request>(
    hits: &mut Vec<Hit<'request>>,
    found: bool,
    groups: Vec<Vec<u8>>,
    matched: impl FnOnce() -> Matched<'request>,
) {
    if found {
        hits.push(Hit::Matched(Matched {
            captures: groups,
            ..matched()
        }));
    } else if !groups.is_empty() {
        hits.push(Hit::Captured(groups));
    }
}

/// The selection of a target a `ctl` removed whole: no value, except that `&VARIABLE` still counts, and counts zero
/// (`coraza v3.9.0:internal/corazawaf/transaction.go:813-821`).
fn select_nothing<'target>(target: &'target Target, out: &mut Vec<Selected<'target, '_>>) {
    out.clear();
    if target.count {
        let key = target.selector_key().unwrap_or_default();
        out.push(Selected {
            key: Text::Transient(Cow::Borrowed(key)),
            value: Text::Lasting(b"0"),
            id: None,
        });
    }
}

/// What one matched value makes the transaction do, in Coraza's order (`rule.go:332-356`, `:591-621`): the captures
/// the operator wrote, `MATCHED_VAR*`, the non-disruptive actions in source order, then the message.
#[expect(
    clippy::too_many_arguments,
    reason = "the pieces one replay reads and writes; a struct would only rename them"
)]
fn replay<'request>(
    compiled: &'request Compiled,
    op: &Op,
    link: &Link,
    single: bool,
    hit: Matched<'request>,
    state: &mut State<'request>,
    flow: &mut Flow,
    picked: &mut Picked,
) -> Result<(), Error> {
    set_captures(state, hit.captures);
    state
        .collections
        .record_match(hit.variable, hit.key, hit.value);
    run_effects(compiled, op, link, state, flow)?;
    if single && op.log {
        pick_message(compiled, op, state, flow, picked)?;
    }
    Ok(())
}

/// `TX:0`, `TX:1` and on, as the operator wrote them.
fn set_captures(state: &mut State<'_>, groups: Vec<Vec<u8>>) {
    for (index, group) in groups.into_iter().enumerate() {
        match u8::try_from(index) {
            Ok(index) => state.collections.set_capture(index, group),
            Err(_) => break,
        }
    }
}

/// The key of a matched value as `MATCHED_VAR_NAME` shows it: a value of a collection has one, even empty; a count or
/// a scalar has none unless it carries one (`coraza v3.9.0:internal/corazawaf/transaction.go:633-636`). The key of a count
/// is its selector's, which the program holds.
fn matched_key<'request>(
    target: &'request Target,
    key: &Text<'_, 'request>,
) -> Option<Key<'request>> {
    if target.count {
        return target
            .selector_key()
            .map(|key| Key::Bytes(Cow::Borrowed(key)));
    }
    (!key.bytes().is_empty() || target.variable.is_collection()).then(|| key.key())
}

/// The link's non-disruptive actions, in source order.
fn run_effects<'request>(
    compiled: &'request Compiled,
    op: &Op,
    link: &Link,
    state: &mut State<'request>,
    flow: &mut Flow,
) -> Result<(), Error> {
    for effect in &link.effects {
        match effect {
            Effect::SetVar { key, operation } => setvar::run(
                compiled,
                *key,
                *operation,
                &mut state.collections,
                &mut flow.buffers,
            )?,
            // `ctl:ruleEngine` changes the mode for the rest of the transaction (`coraza
            // v3.9.0:internal/actions/ctl.go`, `ctlRuleEngine`). The body forms act on the body (D59); the forms
            // that remove rules act on the overlay (D64).
            Effect::RuleEngine(mode) => flow.rule_engine = *mode,
            Effect::RemoveRules(rules) => flow.overlay.remove_rules(rules),
            Effect::RemoveTarget {
                rules,
                variable,
                selector,
            } => flow
                .overlay
                .remove_target(rules, *variable, selector.as_ref()),
            // `ctl.go:262-269`: only while the request headers are the last phase that ran.
            Effect::RequestBodyProcessor(name) => {
                if flow.phase == PhaseSlot::RequestHeaders {
                    state.collections.set_body_processor(name);
                }
            }
            // `ctl.go:212-224`: no phase guard.
            Effect::ForceRequestBodyVariable(on) => {
                state.collections.force_body_variable(*on);
            }
            Effect::InitCol => return Err(Error::InitCol { rule_id: op.id.0 }),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recycle_empties_the_buffer_and_keeps_its_allocation() {
        let owned = vec![1_u8, 2];
        let mut buffer = Vec::with_capacity(8);
        buffer.push(Selected {
            key: Text::Lasting(&owned),
            value: Text::Lasting(&owned),
            id: None,
        });
        let recycled: Vec<Selected<'static, 'static>> = recycle(buffer);
        assert_eq!(recycled, []);
        assert!(recycled.capacity() >= 8);
    }
}
