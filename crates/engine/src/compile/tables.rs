// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The interning tables: one entry per distinct transformation chain, macro template and regex (D9, D10).
//!
//! Ops hold indexes into these tables, so a value that many rules share is stored once and compared as a number.

use std::collections::HashMap;

use regex::bytes::Regex;

use super::ir::{TemplateId, TransformationChainId};
use super::regexes::Regexes;
use crate::seclang::{Macro, Segment, Template, Transformation};
use crate::transform::{self, Chain};

/// What the compiler interns while it lowers rules; it becomes the program's tables.
#[derive(Debug, Default)]
pub(crate) struct Tables {
    chains: Vec<Box<[Transformation]>>,
    chain_ids: HashMap<Box<[Transformation]>, TransformationChainId>,
    templates: Vec<Template>,
    template_ids: HashMap<Template, TemplateId>,
    /// `RegexId` indexes this.
    pub(crate) regexes: Regexes,
}

impl Tables {
    /// Returns the id of `chain`, the list of a link's transformations in order, `t:none` already applied.
    pub(crate) fn chain(&mut self, chain: &[Transformation]) -> TransformationChainId {
        if let Some(&id) = self.chain_ids.get(chain) {
            return id;
        }
        let id = TransformationChainId(u32::try_from(self.chains.len()).unwrap_or(u32::MAX));
        let owned: Box<[Transformation]> = chain.into();
        self.chains.push(owned.clone());
        self.chain_ids.insert(owned, id);
        id
    }

    /// Returns the id of `template`, its macro keys lowercased: the parser keeps their case as written, and
    /// `%{TX.Score}` and `%{tx.score}` name one variable (`coraza v3.9.0:experimental/plugins/macro/macro.go:184-193`
    /// keeps the key's case; the `TX` map folds it, `internal/collections/map.go:94-96`).
    pub(crate) fn template(&mut self, template: &Template) -> TemplateId {
        let normalised = Template {
            segments: template
                .segments
                .iter()
                .map(|segment| match segment {
                    Segment::Macro(m) => Segment::Macro(Macro {
                        variable: m.variable,
                        key: m.key.as_deref().map(str::to_lowercase),
                    }),
                    Segment::Literal(text) => Segment::Literal(text.clone()),
                })
                .collect(),
        };
        if let Some(&id) = self.template_ids.get(&normalised) {
            return id;
        }
        let id = TemplateId(self.templates.len());
        self.templates.push(normalised.clone());
        self.template_ids.insert(normalised, id);
        id
    }

    /// The template `id` names.
    pub(crate) fn template_of(&self, id: TemplateId) -> Option<&Template> {
        self.templates.get(id.0)
    }

    /// The transformations of the chain `id` names.
    pub(crate) fn chain_of(&self, id: TransformationChainId) -> Option<&[Transformation]> {
        self.chains
            .get(usize::try_from(id.0).ok()?)
            .map(|chain| &**chain)
    }

    /// Freezes the tables. A chain keeps the transformations the engine has ported; the others are identity until
    /// M1 ports them (D58).
    pub(crate) fn into_parts(self) -> TableParts {
        let chains = self
            .chains
            .iter()
            .map(|chain| {
                let steps = chain.iter().copied();
                Chain::new(
                    steps
                        .filter_map(transform::Transformation::from_parsed)
                        .collect(),
                )
            })
            .collect();
        TableParts {
            chains,
            templates: self.templates.into_boxed_slice(),
            regexes: self.regexes.into_boxed(),
        }
    }
}

/// The tables, frozen.
#[derive(Debug)]
pub(crate) struct TableParts {
    /// `TransformationChainId` indexes this: what each chain runs, in order.
    pub(crate) chains: Box<[Chain]>,
    /// `TemplateId` indexes this.
    pub(crate) templates: Box<[Template]>,
    /// `RegexId` indexes this.
    pub(crate) regexes: Box<[Regex]>,
}
