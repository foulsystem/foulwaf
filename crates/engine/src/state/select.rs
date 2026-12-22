//! Resolving a compiled target against the collections.
//!
//! A [`Target`] is what the compiler (D54) made of `ARGS|!ARGS:foo`, `&REQUEST_HEADERS:/^x-/`, `TX:score`: a variable,
//! maybe a selector (a key, or a regex over the keys), the exceptions, and the count flag. [`Collections::select`]
//! gives the values it names, as Coraza's `GetField` does (`coraza v3.9.0:internal/corazawaf/transaction.go:741-824`):
//!
//! 1. no selector: every value; a key: the values stored under it; a regex: the values whose key it matches;
//! 2. every value whose key an exception matches goes, but for a count over no key or a regex;
//! 3. `&`: what is left is replaced by its number, as one value.
//!
//! Keys are compared lowercased (D7: the compiler lowercased the selectors, [`Entry::folded`] is the key). A regex
//! runs on the lowercased key too, and the compiler made it case-insensitive. A variable with one value ignores the
//! selector and the exceptions, and `&` of it is 1.

use std::borrow::Cow;

use regex::bytes::Regex;

use super::entries::{Entries, Entry};
use super::{Collections, Variable};
use crate::compile::ir::{Selector, Target};
use crate::transform::{ValueId, fold_key};

/// One value a target selected.
///
/// # The borrow contract (D57)
///
/// A `Selected<'s>` borrows the collections it came from (`'s` is the lifetime of the `&self` of
/// [`Collections::select`]), and the key and the value are views, never copies. While any is alive, nothing may write
/// the collections: every writer (`set_capture`, `record_match`, `tx_*`) takes `&mut`.
///
/// So the evaluator runs the operator on each borrowed value, and **only on a match** copies what the writes need
/// (the matched value, the key, the capture groups) into owned buffers; when the loop over the selection ends, the
/// borrow ends, and it writes from the copies. That is Coraza's `GetField`, which hands back a copy
/// (`coraza v3.9.0:internal/corazawaf/transaction.go:741-824`) where this one copies only what matched, a rare
/// event (D51). The `Env` that lends the collections to the operators (`MacroSource`) is a shared borrow of the
/// same data, so it too is built per link and dropped before the writes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Selected<'s> {
    /// The key the value was stored under, as the request spelled it; empty for a variable with one value and
    /// for `&`, where it is the selector's key.
    pub(crate) key: &'s [u8],
    pub(crate) value: Cow<'s, [u8]>,
    /// The identity the transform cache keys the value on (D51); `None` for a value computed for this selection (a
    /// count, `ARGS_COMBINED_SIZE`, a variable nothing filled), which has no stored value to name.
    pub(crate) id: Option<ValueId>,
}

/// The selector and the exceptions of a target, with the regexes they refer to.
struct Filter<'t> {
    target: &'t Target,
    regexes: &'t [Regex],
}

impl Filter<'_> {
    fn matches(&self, selector: &Selector, folded: &[u8]) -> bool {
        match selector {
            Selector::Key(key) => key.as_bytes() == folded,
            // An id the table does not hold selects nothing; the compiler never makes one.
            Selector::Regex(id) => self.regexes.get(id.0).is_some_and(|re| re.is_match(folded)),
        }
    }

    /// A count over a whole collection or a regex selector ignores the key and regex exceptions: they do not lower it
    /// (`coraza v3.9.0:internal/corazawaf/transaction.go:783-799`, `6d10bfef`). An exception of the whole target
    /// is not one of these: the overlay removes the target.
    fn keeps(&self, folded: &[u8]) -> bool {
        let Target {
            selector,
            exceptions,
            count,
            ..
        } = self.target;
        let counts_many_keys = *count && !matches!(selector, Some(Selector::Key(_)));
        selector
            .as_ref()
            .is_none_or(|selector| self.matches(selector, folded))
            && (counts_many_keys
                || !exceptions
                    .iter()
                    .any(|exception| self.matches(exception, folded)))
    }
}

/// The keyed list behind a variable that is one (D7).
#[derive(Clone, Copy)]
enum Source {
    /// `ARGS_GET` then `ARGS_POST`.
    Args,
    ArgsGet,
    Headers,
    Cookies,
    MatchedVars,
    /// `XML:/*` and `XML://@*`.
    Xml,
    Files,
    FilesNames,
    PartHeaders,
    FilenameCharsets,
}

/// Where a variable's values live: the one place that places every variable, so a new one fails to compile until it
/// is (D2).
enum Home {
    /// A keyed list; `names` for a `*_NAMES` variable, whose values are the keys.
    Entries {
        source: Source,
        names: bool,
    },
    Tx,
    ArgsCombinedSize,
    /// Nothing fills it yet: no value (D4, D53; M2). A test per variable in `tests.rs` pins it.
    Absent,
    /// One value, stored or not: `""` when nothing set it.
    Scalar,
}

const fn home(variable: Variable) -> Home {
    use Variable as V;
    const fn entries(source: Source, names: bool) -> Home {
        Home::Entries { source, names }
    }
    match variable {
        V::Args => entries(Source::Args, false),
        V::ArgsNames => entries(Source::Args, true),
        V::ArgsGet => entries(Source::ArgsGet, false),
        V::ArgsGetNames => entries(Source::ArgsGet, true),
        V::RequestHeaders => entries(Source::Headers, false),
        V::RequestHeadersNames => entries(Source::Headers, true),
        V::RequestCookies => entries(Source::Cookies, false),
        V::RequestCookiesNames => entries(Source::Cookies, true),
        V::MatchedVars => entries(Source::MatchedVars, false),
        V::Xml => entries(Source::Xml, false),
        V::Files => entries(Source::Files, false),
        V::FilesNames => entries(Source::FilesNames, false),
        V::MultipartPartHeaders => entries(Source::PartHeaders, false),
        V::MultipartFilenameCharset => entries(Source::FilenameCharsets, false),
        V::Tx => Home::Tx,
        V::ArgsCombinedSize => Home::ArgsCombinedSize,
        V::ResponseArgs | V::ResponseHeaders => Home::Absent,
        V::ArgumentsLimitReached
        | V::FilesCombinedSize
        | V::InboundDataError
        | V::MatchedVar
        | V::MatchedVarName
        | V::MultipartDuplicatePartHeader
        | V::MultipartFileLimitExceeded
        | V::MultipartInvalidQuoting
        | V::MultipartStrictError
        | V::QueryString
        | V::RemoteAddr
        | V::ReqbodyError
        | V::ReqbodyErrorMsg
        | V::ReqbodyProcessor
        | V::RequestBasename
        | V::RequestBody
        | V::RequestBodyLength
        | V::RequestFilename
        | V::RequestLine
        | V::RequestMethod
        | V::RequestProtocol
        | V::RequestUri
        | V::RequestUriRaw
        | V::ResponseBody
        | V::ResponseStatus
        | V::UniqueId
        | V::UriParseError => Home::Scalar,
    }
}

impl<'a> Collections<'a> {
    /// The entries of a keyed list, in collection order, each list followed by its aliases when `aliases` is set
    /// (D124): `ARGS` is `ARGS_GET`, its aliases, `ARGS_POST`, its aliases, as Coraza concatenates the two
    /// (`coraza v3.9.0:internal/collections/concat.go:102-127`).
    fn entries(&self, source: Source, aliases: bool) -> impl Iterator<Item = &Entry<'a>> {
        let (first, second) = match source {
            Source::Args => (&self.args_get, Some(&self.args_post)),
            Source::ArgsGet => (&self.args_get, None),
            Source::Headers => (&self.headers, None),
            Source::Cookies => (&self.cookies, None),
            Source::MatchedVars => (&self.matched_vars, None),
            Source::Xml => (&self.xml, None),
            Source::Files => (&self.files, None),
            Source::FilesNames => (&self.files_names, None),
            Source::PartHeaders => (&self.part_headers, None),
            Source::FilenameCharsets => (&self.filename_charsets, None),
        };
        first.iter_with(aliases).chain(
            second
                .into_iter()
                .flat_map(move |list| list.iter_with(aliases)),
        )
    }

    /// `ARGS_COMBINED_SIZE`: the bytes of every GET and POST key and value (`internal/collections/sized.go`).
    fn args_combined_size(&self) -> usize {
        [&self.args_get, &self.args_post]
            .into_iter()
            .flat_map(Entries::iter)
            .fold(0_usize, |sum, entry| {
                sum.saturating_add(entry.name.len())
                    .saturating_add(entry.value.len())
            })
    }

    /// The first value of `variable`, or of its entry `key`: what a macro `%{variable.key}` reads.
    ///
    /// It follows `lookupToken` (`coraza v3.9.0:experimental/plugins/macro/macro.go:85-128`), which dispatches on the
    /// kind of collection:
    ///
    /// - a keyed one (`ARGS`, `REQUEST_HEADERS`, `TX`, `MATCHED_VARS`, ...) is `GetFirst(key)`, the first value under
    ///   the key, lowercased as the collections do (`internal/collections/map.go:89-102`, `concat.go:66-82`). With no
    ///   key and no entry stored under an empty name, it is the first member, in insertion order (`First`,
    ///   `map.go:104-112`): `%{ARGS}` is the first argument. Neither sees the PHP aliases (D124; `map.go:31-33`). A
    ///   `*_NAMES` variable gives the name as received, not the value (`internal/collections/named.go:167-193`). `TX`
    ///   is a sorted map here, so a keyless `%{TX}` stays the empty key: CRS never writes it;
    /// - a single one (`REQUEST_METHOD`, `MATCHED_VAR`, ...) ignores the key and gives its value, `""` when nothing set
    ///   it;
    /// - any other (`ARGS_COMBINED_SIZE`) gives its first match, ignoring the key (`macro.go:111-114`);
    /// - a variable no collection backs yet gives nothing (`macro.go:108-109`: the empty string).
    pub(crate) fn first_value(
        &self,
        variable: Variable,
        key: Option<&[u8]>,
    ) -> Option<Cow<'_, [u8]>> {
        let key = key.unwrap_or_default();
        match home(variable) {
            Home::Entries { source, names } => {
                let folded = fold_key(key);
                let entry = self
                    .entries(source, false)
                    .find(|entry| entry.folded() == &*folded)
                    .or_else(|| {
                        key.is_empty()
                            .then(|| self.entries(source, false).next())
                            .flatten()
                    })?;
                Some(Cow::Borrowed(if names {
                    &*entry.name
                } else {
                    &*entry.value
                }))
            }
            Home::Tx => self.tx.get(key).map(Cow::Borrowed),
            Home::ArgsCombinedSize => Some(Cow::Owned(
                self.args_combined_size().to_string().into_bytes(),
            )),
            Home::Absent => None,
            Home::Scalar => Some(Cow::Borrowed(
                self.scalar(variable)
                    .map_or(&b""[..], |stored| &*stored.value),
            )),
        }
    }

    /// The values `target` names, in collection order, in `out` (which it empties first). `regexes` is the compiled
    /// program's regex table.
    ///
    /// The values borrow `self`: see the contract on [`Selected`].
    pub(crate) fn select<'s>(
        &'s self,
        target: &'s Target,
        regexes: &[Regex],
        out: &mut Vec<Selected<'s>>,
    ) {
        out.clear();
        let filter = Filter { target, regexes };
        match home(target.variable) {
            Home::Entries { source, names } => {
                // The PHP aliases (D124) answer a lookup by key or by regex, and every listing of the names; a walk
                // of all the values skips them (`coraza v3.9.0:internal/collections/map.go:122-215`,
                // `named.go:109-232`).
                let aliases = names || target.selector.is_some();
                push_entries(self.entries(source, aliases), names, &filter, out);
                // The joined values of the repeated headers come after the lines, and are not counted
                // (`coraza v3.9.0:internal/corazawaf/transaction.go:750-775`).
                if matches!(source, Source::Headers) && !names && !target.count {
                    push_entries(self.headers_joined.iter(), false, &filter, out);
                }
            }
            Home::Tx => {
                for (key, value, id) in self.tx.iter().filter(|(key, ..)| filter.keeps(key)) {
                    out.push(Selected {
                        key,
                        value: Cow::Borrowed(value),
                        id: Some(id),
                    });
                }
            }
            Home::ArgsCombinedSize => out.push(Selected {
                key: b"",
                value: Cow::Owned(self.args_combined_size().to_string().into_bytes()),
                id: None,
            }),
            Home::Absent => {}
            Home::Scalar => out.push(match self.scalar(target.variable) {
                Some(stored) => Selected {
                    key: b"",
                    value: Cow::Borrowed(&*stored.value),
                    id: Some(stored.id),
                },
                None => Selected {
                    key: b"",
                    value: Cow::Borrowed(b""),
                    id: None,
                },
            }),
        }
        if target.count {
            let key = match &target.selector {
                Some(Selector::Key(key)) => key.as_bytes(),
                Some(Selector::Regex(_)) | None => b"",
            };
            let count = out.len().to_string().into_bytes();
            out.clear();
            out.push(Selected {
                key,
                value: Cow::Owned(count),
                id: None,
            });
        }
    }
}

/// The entries `filter` keeps: their values, or their keys for a `*_NAMES` variable (the key is the value).
fn push_entries<'s, 'a: 's>(
    entries: impl Iterator<Item = &'s Entry<'a>>,
    names: bool,
    filter: &Filter<'_>,
    out: &mut Vec<Selected<'s>>,
) {
    for entry in entries.filter(|entry| filter.keeps(entry.folded())) {
        let (value, id) = if names {
            (&*entry.name, entry.name_id)
        } else {
            (&*entry.value, entry.value_id)
        };
        out.push(Selected {
            key: &entry.name,
            value: Cow::Borrowed(value),
            id: Some(id),
        });
    }
}
