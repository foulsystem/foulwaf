//! The second pass: a [`Draft`] becomes an [`Op`]. It resolves what a rule inherits from its `SecDefaultAction`,
//! compiles its regexes and phrase sets, interns its transformation chains and templates, and reads `@pmFromFile`
//! through the resolver (D9).
//!
//! Compile-time code: it allocates freely, it is not the request path (D51).

use std::collections::HashMap;
use std::sync::Arc;

use super::draft::{Draft, LinkDraft, invalid};
use super::ir::{
    Disposition, Effect, Link, Matcher, NumericOperator, Op, RuleSelector,
    Selector as TargetSelector, SetVar as SetVarOp, Site, Target, TextOperator,
};
use super::regexes::Flavor;
use super::tables::Tables;
use crate::operator::{ByteRange, PhraseSet};
use crate::program::{CompileError, Resolver};
use crate::seclang::{
    Action, Ctl, Mode, Operator, RulePhase, Selector, SetVarOperation, Transformation, Variable,
    VariableRef,
};

/// A rule in source order, or the marker a `skipAfter` may name.
#[derive(Debug)]
pub(super) enum Placed {
    Rule(Lowered),
    Marker(Box<str>),
}

/// An op, and the marker its `skipAfter` names, which the caller resolves once the list is complete.
#[derive(Debug)]
pub(super) struct Lowered {
    pub(super) phase: RulePhase,
    pub(super) op: Op,
    pub(super) skip_after: Option<Box<str>>,
}

/// What lowering reads from outside the rule: the tables it interns into, the resolver and the phrase sets of the
/// files it already read, by resolved name (`@pmFromFile` names repeat across rules, D61).
pub(super) struct Lowering<'a> {
    pub(super) tables: &'a mut Tables,
    pub(super) resolver: &'a dyn Resolver,
    pub(super) files: HashMap<String, Arc<PhraseSet>>,
}

impl Lowering<'_> {
    /// Lowers `draft`.
    ///
    /// # Errors
    ///
    /// [`CompileError::Invalid`] for a regex the `regex` crate rejects or a phrase set too large, [`CompileError::Unresolved`] for an
    /// `@pmFromFile` file the resolver does not have.
    pub(super) fn rule(&mut self, draft: Draft) -> Result<Lowered, CompileError> {
        let Draft {
            id,
            site,
            phase,
            defaults,
            links,
        } = draft;
        let mut disposition = defaults.map_or(Disposition::Pass, |d| d.disposition);
        let mut status = defaults.and_then(|d| d.status);
        let mut log = defaults.is_some_and(|d| d.log);
        let mut audit_log = defaults.is_some_and(|d| d.audit_log);
        let mut severity = None;
        let mut msg = None;
        let mut log_data = None;
        let mut tags = Vec::new();
        let mut ver = None;
        let mut skip_after = None;
        if let Some(starter) = links.first() {
            // A rule's own actions come after the defaults it inherits, so they win; `block` is the rule asking for
            // the default disruptive action, which `disposition` already holds
            // (`coraza 4e7f9751:internal/seclang/rule_parser.go:723-760`).
            for action in &starter.actions {
                match action {
                    Action::Pass => disposition = Disposition::Pass,
                    Action::Deny => disposition = Disposition::Deny,
                    Action::Status(code) => status = Some(*code),
                    Action::Log => log = true,
                    Action::NoLog => log = false,
                    Action::AuditLog => audit_log = true,
                    Action::NoAuditLog => audit_log = false,
                    Action::Severity(value) => severity = Some(*value),
                    Action::Msg(template) => msg = Some(self.tables.template(template)),
                    Action::LogData(template) => log_data = Some(self.tables.template(template)),
                    Action::Tag(tag) => tags.push(tag.as_str().into()),
                    Action::Ver(text) => ver = Some(text.as_str().into()),
                    Action::SkipAfter(name) => skip_after = Some(name.as_str().into()),
                    Action::Block
                    | Action::Id(_)
                    | Action::Phase(_)
                    | Action::Transform(_)
                    | Action::SetVar(_)
                    | Action::InitCol(_)
                    | Action::Ctl(_)
                    | Action::Chain
                    | Action::Capture
                    | Action::MultiMatch => {}
                }
            }
        }
        let links = links
            .into_iter()
            .map(|link| self.link(link))
            .collect::<Result<Box<[Link]>, CompileError>>()?;
        Ok(Lowered {
            phase,
            op: Op {
                id,
                site,
                links,
                disposition,
                status,
                skip_to: None,
                log,
                audit_log,
                severity,
                msg,
                log_data,
                tags: tags.into_boxed_slice(),
                ver,
            },
            skip_after,
        })
    }

    /// The effect of a `ctl`: the forms that remove rules or targets are resolved here, so the evaluator only has
    /// to apply them (D64).
    fn ctl(&mut self, ctl: &Ctl, site: &Site) -> Result<Effect, CompileError> {
        Ok(match ctl {
            Ctl::RuleRemoveById(ids) => Effect::RemoveRules(RuleSelector::Ids(*ids)),
            Ctl::RuleRemoveByTag(tag) => {
                Effect::RemoveRules(RuleSelector::Tag(tag.as_str().into()))
            }
            Ctl::RuleRemoveTargetById { ids, target } => {
                self.removed_target(RuleSelector::Ids(*ids), target, site)?
            }
            Ctl::RuleRemoveTargetByTag { tag, target } => {
                self.removed_target(RuleSelector::Tag(tag.as_str().into()), target, site)?
            }
            Ctl::AuditEngine(_)
            | Ctl::ForceRequestBodyVariable(_)
            | Ctl::RequestBodyProcessor(_)
            | Ctl::RuleEngine(_) => Effect::Ctl(ctl.clone()),
        })
    }

    fn removed_target(
        &mut self,
        rules: RuleSelector,
        target: &VariableRef,
        site: &Site,
    ) -> Result<Effect, CompileError> {
        let selector = target
            .selector
            .as_ref()
            .map(|selector| selector_of(target.variable, selector, Origin::Ctl, site, self.tables))
            .transpose()?;
        Ok(Effect::RemoveTarget {
            rules,
            variable: target.variable,
            selector,
        })
    }

    fn link(&mut self, link: LinkDraft) -> Result<Link, CompileError> {
        let LinkDraft {
            site,
            variables,
            operator,
            actions,
        } = link;
        let targets = targets(&variables, &site, self.tables)?;
        let matcher = self.matcher(&operator.operator, &site)?;
        let mut chain = Vec::new();
        let mut multi_match = false;
        let mut capture = false;
        let mut effects = Vec::new();
        for action in &actions {
            match action {
                // `t:none` clears what came before, `coraza 4e7f9751:internal/corazawaf/rule.go:722-729`.
                Action::Transform(Transformation::None) => chain.clear(),
                Action::Transform(transformation) => chain.push(*transformation),
                Action::MultiMatch => multi_match = true,
                Action::Capture => capture = true,
                Action::SetVar(setvar) => {
                    let key = self.tables.template(&setvar.key);
                    let operation = match &setvar.operation {
                        SetVarOperation::Set(value) => SetVarOp::Set(self.tables.template(value)),
                        SetVarOperation::Add(value) => SetVarOp::Add(self.tables.template(value)),
                        SetVarOperation::Subtract(value) => {
                            SetVarOp::Subtract(self.tables.template(value))
                        }
                        SetVarOperation::Delete => SetVarOp::Delete,
                    };
                    effects.push(Effect::SetVar { key, operation });
                }
                Action::Ctl(ctl) => effects.push(self.ctl(ctl, &site)?),
                Action::InitCol(_) => effects.push(Effect::InitCol),
                // The starter's, lowered into the op by `rule`.
                Action::Id(_)
                | Action::Phase(_)
                | Action::Msg(_)
                | Action::LogData(_)
                | Action::Severity(_)
                | Action::Tag(_)
                | Action::Ver(_)
                | Action::Status(_)
                | Action::SkipAfter(_)
                | Action::Chain
                | Action::Block
                | Action::Pass
                | Action::Deny
                | Action::Log
                | Action::NoLog
                | Action::AuditLog
                | Action::NoAuditLog => {}
            }
        }
        Ok(Link {
            site,
            targets,
            negated: operator.negated,
            matcher,
            transformations: self.tables.chain(&chain),
            multi_match,
            capture,
            effects: effects.into_boxed_slice(),
        })
    }

    fn matcher(&mut self, operator: &Operator, site: &Site) -> Result<Matcher, CompileError> {
        Ok(match operator {
            Operator::Rx(pattern) => Matcher::Rx {
                regex: self
                    .tables
                    .regexes
                    .intern(pattern, Flavor::Operator, site)?,
                // The prefilter seam of D46: no literal is extracted yet.
                required_literal: None,
            },
            Operator::Eq(operand) => self.numeric(NumericOperator::Eq, operand),
            Operator::Ge(operand) => self.numeric(NumericOperator::Ge, operand),
            Operator::Gt(operand) => self.numeric(NumericOperator::Gt, operand),
            Operator::Lt(operand) => self.numeric(NumericOperator::Lt, operand),
            Operator::Streq(operand) => self.text(TextOperator::Streq, operand),
            Operator::Within(operand) => self.text(TextOperator::Within, operand),
            Operator::BeginsWith(operand) => self.text(TextOperator::BeginsWith, operand),
            Operator::EndsWith(operand) => self.text(TextOperator::EndsWith, operand),
            Operator::Contains(operand) => self.text(TextOperator::Contains, operand),
            Operator::UnconditionalMatch => Matcher::Always,
            Operator::Pm(operand) => Matcher::Pm(Arc::new(
                PhraseSet::from_operand(operand)
                    .map_err(|error| invalid(&format!("@pm: {error}"), site))?,
            )),
            Operator::PmFromFile(name) => Matcher::Pm(self.phrases(name, site)?),
            // `coraza 4e7f9751:internal/operators/validate_byte_range.go:45-47`: no operand, no restriction.
            Operator::ValidateByteRange(operand) if operand.is_empty() => Matcher::Always,
            Operator::ValidateByteRange(operand) => Matcher::ByteRange(
                ByteRange::parse(operand)
                    .map_err(|error| invalid(&format!("@validateByteRange: {error}"), site))?,
            ),
            Operator::DetectSqli => Matcher::DetectSqli,
            Operator::DetectXss => Matcher::DetectXss,
            Operator::IpMatch(_)
            | Operator::ValidateUtf8Encoding
            | Operator::ValidateUrlEncoding => Matcher::Deferred(operator.clone()),
        })
    }

    fn numeric(
        &mut self,
        operator: NumericOperator,
        operand: &crate::seclang::Template,
    ) -> Matcher {
        Matcher::Numeric {
            operator,
            operand: self.tables.template(operand),
        }
    }

    fn text(&mut self, operator: TextOperator, operand: &crate::seclang::Template) -> Matcher {
        Matcher::Text {
            operator,
            operand: self.tables.template(operand),
        }
    }

    /// The phrases of the file `name`, relative to the file that names it, read and built once.
    fn phrases(&mut self, name: &str, site: &Site) -> Result<Arc<PhraseSet>, CompileError> {
        let unresolved = || CompileError::Unresolved {
            path: name.to_owned(),
            file: site.file.to_string(),
            line: site.line,
        };
        let resolved = self
            .resolver
            .expand(&site.file, name)
            .into_iter()
            .next()
            .ok_or_else(unresolved)?;
        if let Some(phrases) = self.files.get(&resolved) {
            return Ok(Arc::clone(phrases));
        }
        let bytes = self.resolver.resolve(&resolved).ok_or_else(unresolved)?;
        let phrases = Arc::new(
            PhraseSet::from_file(&bytes)
                .map_err(|error| invalid(&format!("@pmFromFile {name}: {error}"), site))?,
        );
        self.files.insert(resolved, Arc::clone(&phrases));
        Ok(phrases)
    }
}

/// The targets of a link: the values and counts in order, with every `!VARIABLE:key` entry attached as an exception
/// to the targets of that variable (`coraza 4e7f9751:internal/corazawaf/rule.go:656-686`; one that names a variable
/// the rule does not read changes nothing).
fn targets(
    variables: &[VariableRef],
    site: &Site,
    tables: &mut Tables,
) -> Result<Box<[Target]>, CompileError> {
    let mut targets = Vec::new();
    for reference in variables.iter().filter(|r| r.mode != Mode::Exclude) {
        let selector = reference
            .selector
            .as_ref()
            .map(|selector| selector_of(reference.variable, selector, Origin::Rule, site, tables))
            .transpose()?;
        targets.push((
            Target {
                variable: reference.variable,
                count: reference.mode == Mode::Count,
                selector,
                exceptions: Box::default(),
            },
            Vec::new(),
        ));
    }
    for reference in variables.iter().filter(|r| r.mode == Mode::Exclude) {
        let Some(selector) = &reference.selector else {
            return Err(invalid(
                "an exclusion needs a selector: !VARIABLE:key",
                site,
            ));
        };
        let exception = selector_of(reference.variable, selector, Origin::Rule, site, tables)?;
        for (target, exceptions) in &mut targets {
            if target.variable == reference.variable {
                exceptions.push(exception.clone());
            }
        }
    }
    Ok(targets
        .into_iter()
        .map(|(mut target, exceptions): (Target, Vec<TargetSelector>)| {
            target.exceptions = exceptions.into_boxed_slice();
            target
        })
        .collect())
}

/// Where a selector was written.
#[derive(Clone, Copy)]
enum Origin {
    /// A variable of a rule: `ARGS:/^id_/`, `!ARGS:id`.
    Rule,
    /// The target of `ctl:ruleRemoveTarget*`. Coraza compiles its pattern as written, with no case folding, and
    /// runs it on the lowercased key (`ctl.go:425-436`, `transaction.go:684-695`), so `ARGS:/^JSON_/` never
    /// matches there, and neither does it here (D64).
    Ctl,
}

/// A key is lowercased, except `XML` paths (D7); a pattern of a rule compiles case-insensitively where keys are
/// lowercased, and one of a `ctl` does not.
fn selector_of(
    variable: Variable,
    selector: &Selector,
    origin: Origin,
    site: &Site,
    tables: &mut Tables,
) -> Result<TargetSelector, CompileError> {
    let lowered = variable != Variable::Xml;
    Ok(match selector {
        Selector::Key(key) if lowered => TargetSelector::Key(key.to_lowercase().into()),
        Selector::Key(key) => TargetSelector::Key(key.as_str().into()),
        Selector::Regex(pattern) => TargetSelector::Regex(tables.regexes.intern(
            pattern,
            Flavor::Selector {
                case_insensitive: lowered && matches!(origin, Origin::Rule),
            },
            site,
        )?),
    })
}
