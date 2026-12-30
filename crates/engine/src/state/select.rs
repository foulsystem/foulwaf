// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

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
//! Keys are compared lowercased (D7: the compiler lowercased the selectors, [`Entry::folded`] is the key, D120:
//! [`Match::folded`] is made when a filter asks for it). A regex
//! runs on the lowercased key too, and the compiler made it case-insensitive. A variable with one value ignores the
//! selector and the exceptions, and `&` of it is 1.

use std::borrow::Cow;
use std::cell::LazyCell;
use std::rc::Rc;

use regex::bytes::Regex;

use super::entries::{Entries, Entry, SharedName};
use super::matched::{Key, Match};
use super::tx::Slot;
use super::{Collections, Variable};
use crate::compile::ir::{Selector, Target};
use crate::transform::{Transformation, ValueId, apply_chain, fold_key};

/// One value a target selected.
///
/// # The borrow contract (D57, D120)
///
/// A `Selected<'collections, 'request>` borrows the collections it came from (`'collections` is the lifetime of the
/// `&self` of [`Collections::select`]), and the key and the value are views, never copies. While any is alive, nothing
/// may write the collections: every writer (`set_capture`, `record_match`, `tx_*`) takes `&mut`.
///
/// So the evaluator runs the operator on each borrowed value, and **only on a match** keeps what the writes need (the
/// matched value, the key, the capture groups); when the loop over the selection ends, the borrow ends, and it writes
/// from what it kept. A value that borrows the request or the program (`'request`, [`Text::Lasting`]) outlives the
/// collections, so a match keeps the borrow; any other is copied. That is Coraza's `GetField`, which hands back a copy
/// (`coraza v3.9.0:internal/corazawaf/transaction.go:741-824`) where this one copies only what matched and the request
/// does not hold, a rare event (D51). The `Env` that lends the collections to the operators (`MacroSource`) is a shared
/// borrow of the same data, so it too is built per link and dropped before the writes.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Selected<'collections, 'request> {
    /// The key the value was stored under, as the request spelled it; empty for a variable with one value and
    /// for `&`, where it is the selector's key.
    pub(crate) key: Text<'collections, 'request>,
    pub(crate) value: Text<'collections, 'request>,
    /// The identity the transform cache keys the value on (D51); `None` for a value computed for this selection (a
    /// count, `ARGS_COMBINED_SIZE`, a variable nothing filled), which has no stored value to name.
    pub(crate) id: Option<ValueId>,
}

/// Selected bytes, by how long they live (D120).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Text<'collections, 'request> {
    /// Bytes that outlive the collections: the request's, the program's, the setup snapshot's. A match keeps them
    /// as a borrow.
    Lasting(&'request [u8]),
    /// Bytes the collections own (a decoded argument, a `TX` value a rule wrote), or bytes made for this selection or
    /// by a transformation. A match copies those it does not own.
    Transient(Cow<'collections, [u8]>),
    /// A key that many entries share (D143). A match keeps it as a pointer ([`Text::key`]), a value copies it.
    Shared(&'collections Rc<SharedName>),
}

impl<'collections, 'request> Text<'collections, 'request> {
    /// A value the collections store: lasting when it borrows, transient when they own it.
    pub(crate) fn of(value: &'collections Cow<'request, [u8]>) -> Self {
        match value {
            Cow::Borrowed(bytes) => Self::Lasting(bytes),
            Cow::Owned(bytes) => Self::Transient(Cow::Borrowed(bytes)),
        }
    }

    /// A value made for this selection: lasting when it borrows.
    fn made(value: Cow<'request, [u8]>) -> Self {
        match value {
            Cow::Borrowed(bytes) => Self::Lasting(bytes),
            Cow::Owned(bytes) => Self::Transient(Cow::Owned(bytes)),
        }
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        match self {
            Self::Lasting(bytes) => bytes,
            Self::Transient(bytes) => bytes,
            Self::Shared(shared) => shared.bytes(),
        }
    }

    /// The same bytes, borrowed from `self` when they are transient.
    pub(crate) fn reborrow(&self) -> Text<'_, 'request> {
        match self {
            Self::Lasting(bytes) => Text::Lasting(bytes),
            Self::Transient(bytes) => Text::Transient(Cow::Borrowed(bytes)),
            Self::Shared(shared) => Text::Shared(shared),
        }
    }

    /// What `chain` makes of the bytes. A result that borrows lasting bytes (the chain left them alone, or cut a
    /// prefix) lasts too.
    pub(crate) fn through(&self, chain: &[Transformation]) -> Text<'_, 'request> {
        match self {
            Self::Lasting(bytes) => Text::made(apply_chain(chain, bytes)),
            Self::Transient(bytes) => Text::Transient(apply_chain(chain, bytes)),
            Self::Shared(shared) => Text::Transient(apply_chain(chain, shared.bytes())),
        }
    }

    /// The bytes, for a write that outlives the selection: lasting ones borrowed, transient ones copied unless they
    /// are owned already.
    pub(crate) fn kept(self) -> Cow<'request, [u8]> {
        match self {
            Self::Lasting(bytes) => Cow::Borrowed(bytes),
            Self::Transient(bytes) => Cow::Owned(bytes.into_owned()),
            Self::Shared(shared) => Cow::Owned(shared.bytes().to_vec()),
        }
    }

    /// The bytes as the key of a match: lasting ones borrowed, shared ones as a pointer, the rest copied.
    pub(crate) fn key(&self) -> Key<'request> {
        match self {
            Self::Lasting(bytes) => Key::Bytes(Cow::Borrowed(bytes)),
            Self::Transient(bytes) => Key::Bytes(Cow::Owned(bytes.to_vec())),
            Self::Shared(shared) => Key::Shared(Rc::clone(shared)),
        }
    }
}

/// The selector and the exceptions of a target, with the regexes they refer to.
struct Filter<'target> {
    target: &'target Target,
    regexes: &'target [Regex],
}

impl Filter<'_> {
    fn matches(&self, selector: &Selector, folded: &[u8]) -> bool {
        match selector {
            Selector::Key(key) => key.as_bytes() == folded,
            // An id the table does not hold selects nothing; the compiler never makes one.
            Selector::Regex(id) => self.regexes.get(id.0).is_some_and(|re| re.is_match(folded)),
        }
    }

    /// Whether [`Self::keeps`] is true of any key.
    fn keeps_all(&self) -> bool {
        self.target.selector.is_none() && self.target.exceptions.is_empty()
    }

    /// Whether the selector takes the key `folded` gives and no exception drops it. `folded` runs only when a
    /// selector or an exception compares it, at most once.
    ///
    /// A count over a whole collection or a regex selector ignores the key and regex exceptions: they do not lower it
    /// (`coraza v3.9.0:internal/corazawaf/transaction.go:783-799`, `6d10bfef`). An exception of the whole target
    /// is not one of these: the overlay removes the target.
    fn keeps<K: AsRef<[u8]>>(&self, folded: impl FnOnce() -> K) -> bool {
        let Target {
            selector,
            exceptions,
            count,
            ..
        } = self.target;
        let folded = LazyCell::new(folded);
        let counts_many_keys = *count && !matches!(selector, Some(Selector::Key(_)));
        selector
            .as_ref()
            .is_none_or(|selector| self.matches(selector, (*folded).as_ref()))
            && (counts_many_keys
                || !exceptions
                    .iter()
                    .any(|exception| self.matches(exception, (*folded).as_ref())))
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
    MatchedVars,
    /// `MATCHED_VAR`, or with `name` `MATCHED_VAR_NAME`: one value, read from the last match, `""` before any.
    LastMatch {
        name: bool,
    },
    Tx,
    ArgsCombinedSize,
    /// Nothing fills it: no value (D4, D53). A test per variable in `tests.rs` pins it.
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
        V::MatchedVars => Home::MatchedVars,
        V::MatchedVar => Home::LastMatch { name: false },
        V::MatchedVarName => Home::LastMatch { name: true },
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

impl<'request> Collections<'request> {
    /// The entries of a keyed list, in collection order, each list followed by its aliases when `aliases` is set
    /// (D124): `ARGS` is `ARGS_GET`, its aliases, `ARGS_POST`, its aliases, as Coraza concatenates the two
    /// (`coraza v3.9.0:internal/collections/concat.go:102-127`).
    fn lists(&self, source: Source, aliases: bool) -> [&[Entry<'request>]; 4] {
        let (first, second) = match source {
            Source::Args => (&self.args_get, Some(&self.args_post)),
            Source::ArgsGet => (&self.args_get, None),
            Source::Headers => (&self.headers, None),
            Source::Cookies => (&self.cookies, None),
            Source::Xml => (&self.xml, None),
            Source::Files => (&self.files, None),
            Source::FilesNames => (&self.files_names, None),
            Source::PartHeaders => (&self.part_headers, None),
            Source::FilenameCharsets => (&self.filename_charsets, None),
        };
        let [first, first_aliases] = first.lists(aliases);
        let [second, second_aliases] =
            second.map_or_else(Default::default, |list| list.lists(aliases));
        [first, first_aliases, second, second_aliases]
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
                    .lists(source, false)
                    .into_iter()
                    .flatten()
                    .find(|entry| entry.folded() == &*folded)
                    .or_else(|| {
                        key.is_empty()
                            .then(|| self.lists(source, false).into_iter().flatten().next())
                            .flatten()
                    })?;
                Some(Cow::Borrowed(if names {
                    &*entry.name
                } else {
                    &*entry.value
                }))
            }
            // No match is named by an empty key, so a keyless macro gives the first match.
            Home::MatchedVars => {
                let folded = fold_key(key);
                let mut all = self.matched_vars.iter();
                let matched = if key.is_empty() {
                    all.next()
                } else {
                    all.find(|matched| matched.folded() == folded)
                }?;
                Some(Cow::Borrowed(&*matched.value))
            }
            Home::LastMatch { name } => Some(Cow::Borrowed(self.matched_vars.last().map_or(
                &b""[..],
                |last| if name { last.name() } else { &*last.value },
            ))),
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
    pub(crate) fn select<'collections>(
        &'collections self,
        target: &'collections Target,
        regexes: &[Regex],
        out: &mut Vec<Selected<'collections, 'request>>,
    ) {
        out.clear();
        let filter = Filter { target, regexes };
        match home(target.variable) {
            Home::Entries { source, names } => {
                // The PHP aliases (D124) answer a lookup by key or by regex, and every listing of the names; a walk
                // of all the values skips them (`coraza v3.9.0:internal/collections/map.go:122-215`,
                // `named.go:109-232`).
                let aliases = names || target.selector.is_some();
                push_entries(&self.lists(source, aliases), names, &filter, out);
                // The joined values of the repeated headers come after the lines, and are not counted
                // (`coraza v3.9.0:internal/corazawaf/transaction.go:750-775`).
                if matches!(source, Source::Headers) && !names && !target.count {
                    push_entries(&self.headers_joined.lists(false), false, &filter, out);
                }
            }
            Home::MatchedVars => {
                push_matched(self.matched_vars.grouped().into_iter(), &filter, out);
            }
            Home::LastMatch { name } => out.push(match self.matched_vars.last() {
                Some(last) if name => Selected {
                    key: Text::Lasting(b""),
                    value: Text::Transient(Cow::Borrowed(last.name())),
                    id: Some(last.name_id),
                },
                Some(last) => Selected {
                    key: Text::Lasting(b""),
                    value: Text::of(&last.value),
                    id: Some(last.value_id),
                },
                None => Selected {
                    key: Text::Lasting(b""),
                    value: Text::Lasting(b""),
                    id: None,
                },
            }),
            Home::Tx => {
                let push = |(key, slot): (
                    &'collections Cow<'request, [u8]>,
                    &'collections Slot<'request>,
                )| {
                    if filter.keeps(|| &**key) {
                        out.push(Selected {
                            key: Text::of(key),
                            value: Text::of(&slot.value),
                            id: Some(slot.id),
                        });
                    }
                };
                match &target.selector {
                    // `TX` holds each lowercase key once and the compiler lowercased the selector: a lookup, not a
                    // scan of every key.
                    Some(Selector::Key(key)) => {
                        self.tx.entry(key.as_bytes()).into_iter().for_each(push);
                    }
                    Some(Selector::Regex(_)) | None => self.tx.iter().for_each(push),
                }
            }
            Home::ArgsCombinedSize => out.push(Selected {
                key: Text::Lasting(b""),
                value: Text::made(Cow::Owned(
                    self.args_combined_size().to_string().into_bytes(),
                )),
                id: None,
            }),
            Home::Absent => {}
            Home::Scalar => out.push(match self.scalar(target.variable) {
                Some(stored) => Selected {
                    key: Text::Lasting(b""),
                    value: Text::of(&stored.value),
                    id: Some(stored.id),
                },
                None => Selected {
                    key: Text::Lasting(b""),
                    value: Text::Lasting(b""),
                    id: None,
                },
            }),
        }
        if target.count {
            let key = target.selector_key().unwrap_or_default();
            let count = super::tx::decimal(out.len());
            out.clear();
            out.push(Selected {
                key: Text::Transient(Cow::Borrowed(key)),
                value: Text::made(count),
                id: None,
            });
        }
    }
}

/// The entries `filter` keeps: their values, or their keys for a `*_NAMES` variable (the key is the value).
fn push_entries<'collections, 'request: 'collections>(
    lists: &[&'collections [Entry<'request>]],
    names: bool,
    filter: &Filter<'_>,
    out: &mut Vec<Selected<'collections, 'request>>,
) {
    let selected = |entry: &'collections Entry<'request>| {
        let (value, id) = if names {
            (entry.name.text(), entry.name_id)
        } else {
            (Text::of(&entry.value), entry.value_id)
        };
        Selected {
            key: entry.name.text(),
            value,
            id: Some(id),
        }
    };
    for list in lists.iter().filter(|list| !list.is_empty()) {
        // Most targets name whole lists: the length is known, and no key is compared (D268).
        if filter.keeps_all() {
            out.extend(list.iter().map(selected));
        } else {
            let kept = list.iter().filter(|entry| filter.keeps(|| entry.folded()));
            out.extend(kept.map(selected));
        }
    }
}

/// The matches `filter` keeps, their names folded only if it compares them (D120).
fn push_matched<'collections, 'request: 'collections>(
    matched: impl Iterator<Item = &'collections Match<'request>>,
    filter: &Filter<'_>,
    out: &mut Vec<Selected<'collections, 'request>>,
) {
    for matched in matched.filter(|matched| filter.keeps(|| matched.folded())) {
        out.push(Selected {
            key: matched.name_text(),
            value: Text::of(&matched.value),
            id: Some(matched.value_id),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compile::ir::RegexId;

    /// A target keeps every key, unread, when it has neither a selector nor an exception, counted or not; one of either
    /// is enough to read them.
    #[test]
    fn only_a_bare_target_keeps_every_key() {
        let key = || Selector::Key("a".into());
        let regex = || Selector::Regex(RegexId(0));
        for count in [false, true] {
            for (selector, exceptions, all) in [
                (None, vec![], true),
                (Some(key()), vec![], false),
                (Some(regex()), vec![], false),
                (None, vec![key()], false),
                (None, vec![regex()], false),
                (Some(regex()), vec![key()], false),
            ] {
                let target = Target {
                    variable: Variable::Args,
                    count,
                    selector,
                    exceptions: exceptions.into(),
                };
                let filter = Filter {
                    target: &target,
                    regexes: &[],
                };
                assert_eq!(filter.keeps_all(), all, "{target:?}");
                if all {
                    assert!(filter.keeps(|| -> &[u8] { panic!("read a key") }));
                }
            }
        }
    }
}
