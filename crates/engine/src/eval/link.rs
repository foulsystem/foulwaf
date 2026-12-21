//! One link of a chain: select, transform, match, then replay what the matches call for (D57's contract).

use std::borrow::Cow;

use super::overlay::View;
use super::{Buffers, Flow, PhaseSlot, Picked, Stop, pick_message, setvar};
use crate::compile::Compiled;
use crate::compile::ir::{Effect, Link, Matcher, Op, Selector, Target};
use crate::operator::{Captures, Env};
use crate::seclang::Ctl;
use crate::state::select::Selected;
use crate::state::{Collections, State};
use crate::transaction::Error;
use crate::transform::{TransformCache, Transformation, apply_chain, changed_steps};

/// A value the operator matched, copied out of the selection so that the writes it calls for can borrow the
/// collections mutably (D57).
#[derive(Debug)]
pub(super) struct Hit {
    /// What `MATCHED_VAR_NAME` becomes: [`Collections::matched_name`].
    name: Vec<u8>,
    /// The value the operator matched: transformed, if a `t:` changed it.
    value: Vec<u8>,
    /// The groups of `@rx`, when the link captures.
    captures: Vec<Vec<u8>>,
}

/// Evaluates `link`; true when it matched at least one value.
///
/// A link that is the whole of a `SecAction` has no target and matches once, without a value
/// (`coraza 4e7f9751:internal/corazawaf/rule.go:213-229`: the forced match has empty match data; it leaves
/// `MATCHED_VAR` as it was, where Coraza sets it to an unknown variable's empty value, which no CRS rule reads).
/// Any other link with no value to inspect does not match, negated or not (`rule.go:238-354`: the operator runs
/// once per value).
///
/// Each selected value and each hit is a step of the deadline (D85): one operation over a collection of millions of
/// values stops at the deadline, not at its end. A link that matched before the deadline ends as matched: each hit
/// is replayed, then counted as a step, and a deadline found after a hit ends the link there instead of failing it,
/// so a deny rule that matched still interrupts. The deadline stays passed, and the next link or operation stops.
pub(super) fn eval<'a>(
    compiled: &'a Compiled,
    op: &Op,
    link: &Link,
    single: bool,
    state: &mut State<'a>,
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
    for target in &link.targets {
        // Taken out of the flow while the hits are replayed, because replaying borrows the flow; put back, emptied,
        // for the next target (D51).
        let mut hits = std::mem::take(&mut flow.buffers.hits);
        let collected = collect(compiled, op, link, target, state, flow, &mut hits);
        if matches!(collected, Err(Stop::DeadlineExceeded)) && matched {
            flow.buffers.hits = hits;
            break;
        }
        collected?;
        for hit in hits.drain(..) {
            matched = true;
            replay(compiled, op, link, single, hit, state, flow, picked)?;
            if flow.deadline.step(1) {
                break;
            }
        }
        flow.buffers.hits = hits;
        if flow.deadline.passed() {
            break;
        }
    }
    Ok(matched)
}

/// The values of `target` the link's operator matches, in order, in `hits` (which it empties first). Nothing is
/// written while it runs. It stops with [`Stop::DeadlineExceeded`] once the deadline passed.
fn collect(
    compiled: &Compiled,
    op: &Op,
    link: &Link,
    target: &Target,
    state: &mut State<'_>,
    flow: &mut Flow,
    hits: &mut Vec<Hit>,
) -> Result<(), Stop> {
    hits.clear();
    let State {
        collections, cache, ..
    } = state;
    let tables = &compiled.tables;
    let chain = tables
        .chains
        .get(link.transformations.0)
        .ok_or(Error::Inconsistent(
            "a link names a transformation chain the program lacks",
        ))?;

    // What `ctl:ruleRemoveTarget*` left of the target: `rule.go:237-248`, applied at each link as it is evaluated.
    let narrowed;
    // The selection borrows the collections, so the flow keeps its allocation, empty, between links (D51).
    let mut selected = recycle(std::mem::take(&mut flow.buffers.selected));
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

/// Hands back `buffer`'s allocation, emptied, as a buffer of another lifetime: a `Selected` is the same size whatever
/// it borrows, so the standard library collects in place, and the next link selects without allocating.
#[expect(
    clippy::unnecessary_filter_map,
    reason = "the `filter` clippy offers keeps the lifetime; this changes it"
)]
fn recycle<'b>(buffer: Vec<Selected<'_>>) -> Vec<Selected<'b>> {
    buffer.into_iter().filter_map(|_| None).collect()
}

/// Runs the link's operator on each `selected` value, transformed, and pushes those it matches to `hits`.
#[expect(
    clippy::too_many_arguments,
    reason = "the pieces `collect` split out of the state and the flow around the borrowed selection"
)]
fn inspect(
    compiled: &Compiled,
    link: &Link,
    target: &Target,
    chain: &[Transformation],
    selected: &[Selected<'_>],
    cache: &mut TransformCache,
    collections: &Collections<'_>,
    flow: &mut Flow,
    hits: &mut Vec<Hit>,
) -> Result<(), Stop> {
    if selected.is_empty() {
        return Ok(());
    }
    let tables = &compiled.tables;

    // The cache needs `&mut`, so every value goes through it before any is read (D55). A value with no identity (a
    // count, a size) has nothing to key on and is transformed where it stands.
    let Buffers {
        operand, cached, ..
    } = &mut flow.buffers;
    cached.clear();
    for value in selected {
        if flow.deadline.step(1) {
            return Err(Stop::DeadlineExceeded);
        }
        cached.push(match value.id {
            // `multiMatch` does not use the cache (`rule.go:427-431`).
            Some(id) if !chain.is_empty() && !link.multi_match => Some(cache.ensure(
                link.transformations,
                id,
                &value.value,
                |bytes| apply_chain(chain, bytes),
            )),
            _ => None,
        });
    }

    let env = Env {
        tables,
        macros: collections,
    };
    let bound = link.bind(&env, operand);
    for (value, idx) in selected.iter().zip(cached.iter().copied()) {
        if flow.deadline.step(1) {
            return Err(Stop::DeadlineExceeded);
        }
        let input: &[u8] = &value.value;
        if link.multi_match {
            // The value as it is, then each value a step of the chain changed (`rule.go:748-765`), each tried on its
            // own: a rule that matches several of them runs its actions for each (`rule.go:287-303`).
            let steps = changed_steps(chain, input);
            for candidate in std::iter::once(input).chain(steps.iter().map(Vec::as_slice)) {
                let mut captures = Captures::default();
                if bound.matches(candidate, &mut captures) {
                    hits.push(Hit {
                        name: Collections::matched_name(target.variable, value.key),
                        value: candidate.to_vec(),
                        captures: if link.capture {
                            captures.owned()
                        } else {
                            Vec::new()
                        },
                    });
                }
            }
            continue;
        }
        let transformed: Cow<'_, [u8]> = match idx {
            Some(idx) => Cow::Borrowed(cache.get(idx, input)),
            None => apply_chain(chain, input),
        };
        let mut captures = Captures::default();
        if bound.matches(&transformed, &mut captures) {
            hits.push(Hit {
                name: Collections::matched_name(target.variable, value.key),
                value: transformed.to_vec(),
                captures: if link.capture {
                    captures.owned()
                } else {
                    Vec::new()
                },
            });
        }
    }
    Ok(())
}

/// The selection of a target a `ctl` removed whole: no value, except that `&VARIABLE` still counts, and counts zero
/// (`coraza 4e7f9751:internal/corazawaf/transaction.go:702-710`).
fn select_nothing<'t>(target: &'t Target, out: &mut Vec<Selected<'t>>) {
    out.clear();
    if target.count {
        let key = match &target.selector {
            Some(Selector::Key(key)) => key.as_bytes(),
            Some(Selector::Regex(_)) | None => b"",
        };
        out.push(Selected {
            key,
            value: Cow::Borrowed(b"0"),
            id: None,
        });
    }
}

/// What one matched value makes the transaction do, in Coraza's order (`rule.go:296-318`, `:512-538`): the captures
/// the operator wrote, `MATCHED_VAR*`, the non-disruptive actions in source order, then the message.
#[expect(
    clippy::too_many_arguments,
    reason = "the pieces one replay reads and writes; a struct would only rename them"
)]
fn replay<'a>(
    compiled: &'a Compiled,
    op: &Op,
    link: &Link,
    single: bool,
    hit: Hit,
    state: &mut State<'a>,
    flow: &mut Flow,
    picked: &mut Picked,
) -> Result<(), Error> {
    for (index, group) in hit.captures.into_iter().enumerate() {
        match u8::try_from(index) {
            Ok(index) => state.collections.set_capture(index, group),
            Err(_) => break,
        }
    }
    state.collections.record_match(hit.name, hit.value);
    run_effects(compiled, op, link, state, flow)?;
    if single && op.log {
        pick_message(compiled, op, state, flow, picked)?;
    }
    Ok(())
}

/// The link's non-disruptive actions, in source order.
fn run_effects<'a>(
    compiled: &'a Compiled,
    op: &Op,
    link: &Link,
    state: &mut State<'a>,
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
            // 4e7f9751:internal/actions/ctl.go`, `ctlRuleEngine`). The body forms act on the body (D59); the forms
            // that remove rules act on the overlay (D64). The rest, `auditEngine`, has no effect here (D58).
            Effect::Ctl(Ctl::RuleEngine(mode)) => flow.rule_engine = *mode,
            Effect::RemoveRules(rules) => flow.overlay.remove_rules(rules),
            Effect::RemoveTarget {
                rules,
                variable,
                selector,
            } => flow
                .overlay
                .remove_target(rules, *variable, selector.as_ref()),
            // `ctl.go:260-267`: only while the request headers are the last phase that ran.
            Effect::Ctl(Ctl::RequestBodyProcessor(name)) => {
                if flow.phase == PhaseSlot::RequestHeaders {
                    state.collections.set_body_processor(name);
                }
            }
            // `ctl.go:210-222`: no phase guard.
            Effect::Ctl(Ctl::ForceRequestBodyVariable(on)) => {
                state.collections.force_body_variable(*on);
            }
            Effect::Ctl(_) => {}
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
            key: &owned,
            value: Cow::Borrowed(&owned),
            id: None,
        });
        let recycled: Vec<Selected<'static>> = recycle(buffer);
        assert_eq!(recycled, []);
        assert!(recycled.capacity() >= 8);
    }
}
