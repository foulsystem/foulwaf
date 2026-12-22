//! One link of a chain: select, transform, match, then replay what the matches call for (D57's contract).

use std::borrow::Cow;

use super::overlay::View;
use super::{Buffers, Flow, PhaseSlot, Picked, Stop, pick_message, setvar};
use crate::compile::Compiled;
use crate::compile::ir::{Effect, Link, Matcher, Op, Selector, Target};
use crate::operator::{Captures, Env};
use crate::seclang::{Ctl, Variable};
use crate::state::State;
use crate::state::select::Selected;
use crate::transaction::Error;
use crate::transform::{apply_chain, changed_steps};

/// A value the operator matched, copied out of the selection so that the writes it calls for can borrow the
/// collections mutably (D57).
#[derive(Debug)]
pub(super) struct Hit {
    variable: Variable,
    /// The key `MATCHED_VAR_NAME` shows after a colon; `None` for a value that has none.
    key: Option<Vec<u8>>,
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
/// Any other link with no value to inspect does not match, negated or not
/// (`coraza v3.9.0:internal/corazawaf/rule.go:273-395`: the operator runs once per value).
///
/// Each selected value and each hit is a step of the deadline (D85): one operation over a collection of millions of
/// values stops at the deadline, not at its end. A link that matched before the deadline ends as matched: each hit
/// is replayed, then counted as a step, and a deadline found after a hit ends the link there instead of failing it,
/// so a deny rule that matched still interrupts. The deadline stays passed, and the next link or operation stops.
pub(super) fn eval(
    compiled: &Compiled,
    op: &Op,
    link: &Link,
    single: bool,
    state: &mut State<'_>,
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

    // The one buffer that is not kept in the flow: the selection borrows the collections for as long as it lives, and
    // a `Vec<Selected<'_>>` cannot outlive that borrow to be reused by the next link without `unsafe` or a panicking
    // re-collect. It allocates once per target that selects a value.
    let mut selected = Vec::new();
    // What `ctl:ruleRemoveTarget*` left of the target: `rule.go:272-286`, applied at each link as it is evaluated.
    let narrowed;
    match flow.overlay.view(op, target) {
        View::Unchanged(read) => collections.select(read, &tables.regexes, &mut selected),
        View::Narrowed(read) => {
            narrowed = read;
            collections.select(&narrowed, &tables.regexes, &mut selected);
        }
        View::Removed => select_nothing(target, &mut selected),
    }
    if selected.is_empty() {
        return Ok(());
    }

    // The cache needs `&mut`, so every value goes through it before any is read (D55). A value with no identity (a
    // count, a size) has nothing to key on and is transformed where it stands.
    let Buffers {
        operand, cached, ..
    } = &mut flow.buffers;
    cached.clear();
    for value in &selected {
        if flow.deadline.step(1) {
            return Err(Stop::DeadlineExceeded);
        }
        cached.push(match value.id {
            // `multiMatch` does not use the cache (`rule.go:471-475`).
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
        macros: &*collections,
    };
    let bound = link.bind(&env, operand);
    for (value, idx) in selected.iter().zip(cached.iter().copied()) {
        if flow.deadline.step(1) {
            return Err(Stop::DeadlineExceeded);
        }
        let input: &[u8] = &value.value;
        if link.multi_match {
            // The value as it is, then each value a step of the chain changed (`rule.go:898-915`), each tried on its
            // own: a rule that matches several of them runs its actions for each (`rule.go:323-341`).
            let steps = changed_steps(chain, input);
            for candidate in std::iter::once(input).chain(steps.iter().map(Vec::as_slice)) {
                let mut captures = Captures::default();
                if bound.matches(candidate, &mut captures) {
                    hits.push(Hit {
                        variable: target.variable,
                        key: matched_key(target, value.key),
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
                variable: target.variable,
                key: matched_key(target, value.key),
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
/// (`coraza v3.9.0:internal/corazawaf/transaction.go:813-821`).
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

/// What one matched value makes the transaction do, in Coraza's order (`rule.go:332-356`, `:591-621`): the captures
/// the operator wrote, `MATCHED_VAR*`, the non-disruptive actions in source order, then the message.
#[expect(
    clippy::too_many_arguments,
    reason = "the pieces one replay reads and writes; a struct would only rename them"
)]
fn replay(
    compiled: &Compiled,
    op: &Op,
    link: &Link,
    single: bool,
    hit: Hit,
    state: &mut State<'_>,
    flow: &mut Flow,
    picked: &mut Picked,
) -> Result<(), Error> {
    for (index, group) in hit.captures.into_iter().enumerate() {
        match u8::try_from(index) {
            Ok(index) => state.collections.set_capture(index, group),
            Err(_) => break,
        }
    }
    state
        .collections
        .record_match(hit.variable, hit.key.as_deref(), &hit.value);
    run_effects(compiled, op, link, state, flow)?;
    if single && op.log {
        pick_message(compiled, op, state, flow, picked)?;
    }
    Ok(())
}

/// The key of a matched value as `MATCHED_VAR_NAME` shows it: a value of a collection has one, even empty; a count or
/// a scalar has none unless it carries one (`coraza v3.9.0:internal/corazawaf/transaction.go:633-636`).
fn matched_key(target: &Target, key: &[u8]) -> Option<Vec<u8>> {
    (!key.is_empty() || (target.variable.is_collection() && !target.count)).then(|| key.to_vec())
}

/// The link's non-disruptive actions, in source order.
fn run_effects(
    compiled: &Compiled,
    op: &Op,
    link: &Link,
    state: &mut State<'_>,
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
            // `ctl.go:262-269`: only while the request headers are the last phase that ran.
            Effect::Ctl(Ctl::RequestBodyProcessor(name)) => {
                if flow.phase == PhaseSlot::RequestHeaders {
                    state.collections.set_body_processor(name);
                }
            }
            // `ctl.go:212-224`: no phase guard.
            Effect::Ctl(Ctl::ForceRequestBodyVariable(on)) => {
                state.collections.force_body_variable(*on);
            }
            Effect::Ctl(_) => {}
            Effect::InitCol => return Err(Error::InitCol { rule_id: op.id.0 }),
        }
    }
    Ok(())
}
