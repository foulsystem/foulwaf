//! Macro expansion of an operand: the one place an operator reads the transaction.

use crate::seclang::{Segment, Template, Variable};

/// What a macro reads: the transaction, behind the narrowest interface the operators need.
///
/// The evaluator (M0.8) implements it over the collections, as a thin wrapper of `Collections::first_value`; the tests
/// of this module implement it over a map.
///
/// Coraza's `expandToken` (`coraza 4e7f9751:experimental/plugins/macro/macro.go:68-90`) dispatches on the kind of
/// collection behind the variable (`:72-85`):
///
/// - a keyed one (`ARGS`, `REQUEST_HEADERS`, `TX`, ...) gives `Get(key)`, its first value, and the empty string when
///   there is none (`:73-76`). `%{ARGS}` has no key, so it finds only an entry stored under an empty name: it is not
///   "the first argument";
/// - a single one (`REQUEST_METHOD`, `MATCHED_VAR`, ...) gives its value and ignores the key (`:77-78`);
/// - a variable the transaction has no collection for gives the empty string (`:79-80`);
/// - any other gives the first of its matches, ignoring the key (`:81-85`).
///
/// A variable Coraza does not know at all is not expanded: the token stays as written, `%{nope.x}` and all
/// (`:69-71`). That is decided when the template is parsed, not here (a [`Segment::Macro`] always has a known
/// variable), and it is the parser's concern.
pub(crate) trait MacroSource {
    /// Appends the value of `variable`, or of its entry `key`, to `out`: nothing when it is unset, because an unset
    /// variable expands to the empty string (`:87-89`). `Collections::first_value` has the per-kind rules.
    ///
    /// `key` is lowercase, as the compiler interns it (`compile/tables.rs`).
    fn append(&self, variable: Variable, key: Option<&str>, out: &mut Vec<u8>);
}

/// Expands `template`: its literals and the values of its macros, in order.
///
/// A template without macros borrows its text and leaves `scratch` alone; otherwise the expansion is built in
/// `scratch`, which the caller keeps from one call to the next so that it stops allocating (D51).
pub(crate) fn expand<'a>(
    template: &'a Template,
    macros: &dyn MacroSource,
    scratch: &'a mut Vec<u8>,
) -> &'a [u8] {
    if let Some(text) = literal(template) {
        return text;
    }
    scratch.clear();
    for segment in &template.segments {
        match segment {
            Segment::Literal(text) => scratch.extend_from_slice(text.as_bytes()),
            Segment::Macro(m) => macros.append(m.variable, m.key.as_deref(), scratch),
        }
    }
    scratch
}

/// The text of a template without macros, which [`expand`] borrows instead of building.
pub(crate) fn literal(template: &Template) -> Option<&[u8]> {
    match template.segments.as_slice() {
        [] => Some(&[]),
        [Segment::Literal(text)] => Some(text.as_bytes()),
        _ => None,
    }
}

#[cfg(test)]
pub(super) mod stub {
    use std::collections::HashMap;

    use super::*;

    /// A [`MacroSource`] over a map of `(variable, key)` to value.
    #[derive(Default)]
    pub(in crate::operator) struct Stub(HashMap<(Variable, Option<String>), Vec<u8>>);

    impl Stub {
        pub(in crate::operator) fn tx(mut self, key: &str, value: &str) -> Self {
            self.0.insert(
                (Variable::Tx, Some(key.to_owned())),
                value.as_bytes().to_vec(),
            );
            self
        }
    }

    impl MacroSource for Stub {
        fn append(&self, variable: Variable, key: Option<&str>, out: &mut Vec<u8>) {
            if let Some(value) = self.0.get(&(variable, key.map(str::to_owned))) {
                out.extend_from_slice(value);
            }
        }
    }

    pub(in crate::operator) fn literal(text: &str) -> Segment {
        Segment::Literal(text.to_owned())
    }

    pub(in crate::operator) fn tx(key: &str) -> Segment {
        Segment::Macro(crate::seclang::Macro {
            variable: Variable::Tx,
            key: Some(key.to_owned()),
        })
    }

    pub(in crate::operator) fn template(segments: Vec<Segment>) -> Template {
        Template { segments }
    }
}

#[cfg(test)]
mod tests {
    use super::stub::{Stub, literal, template, tx};
    use super::*;

    #[test]
    fn a_literal_is_borrowed_and_scratch_is_untouched() {
        let template = template(vec![literal("GET HEAD")]);
        let mut scratch = b"old".to_vec();
        let got = expand(&template, &Stub::default(), &mut scratch);
        assert_eq!(got, b"GET HEAD");
        assert_eq!(scratch, b"old");
    }

    #[test]
    fn only_a_template_without_macros_is_literal() {
        assert_eq!(
            super::literal(&template(vec![literal("tx.score")])),
            Some(&b"tx.score"[..])
        );
        assert_eq!(super::literal(&template(vec![])), Some(&b""[..]));
        assert_eq!(super::literal(&template(vec![tx("score")])), None);
        assert_eq!(
            super::literal(&template(vec![literal("a="), tx("score")])),
            None
        );
    }

    #[test]
    fn an_empty_template_is_empty() {
        let mut scratch = Vec::new();
        assert_eq!(
            expand(&template(vec![]), &Stub::default(), &mut scratch),
            b""
        );
    }

    #[test]
    fn macros_expand_between_literals() {
        let source = Stub::default().tx("score", "5");
        let template = template(vec![literal("a="), tx("score"), literal(";")]);
        let mut scratch = Vec::new();
        assert_eq!(expand(&template, &source, &mut scratch), b"a=5;");
    }

    #[test]
    fn an_unset_macro_is_the_empty_string() {
        let template = template(vec![literal("<"), tx("nope"), literal(">")]);
        let mut scratch = Vec::new();
        assert_eq!(expand(&template, &Stub::default(), &mut scratch), b"<>");
    }

    #[test]
    fn scratch_is_reset_between_calls() {
        let source = Stub::default().tx("x", "1");
        let template = template(vec![tx("x"), tx("x")]);
        let mut scratch = Vec::new();
        assert_eq!(expand(&template, &source, &mut scratch), b"11");
        assert_eq!(expand(&template, &source, &mut scratch), b"11");
    }
}
