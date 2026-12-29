// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Variable lists: `ARGS|!ARGS:foo|&TX:/^bar/`.
//!
//! The selector syntax follows `coraza v3.9.0:internal/seclang/rule_parser.go:55-200` (`ParseVariables`; behaviour
//! only, D24): a `|` ends a variable outside a `/regex/` (`:72-73`); a `/` at the start of a key opens a regular
//! expression (`:162-164`), a `'` a quoted key (`:165-175`); after `XML:` everything up to the next `|` is an `XPath`,
//! not a regular expression (`:158-161`, `:194-196`). Selector keys keep their case; the compiler normalises them
//! (D7). One difference no CRS rule meets (D132): v3.9.0 also ends a variable at a `,` (`:72`).

use super::Fault;

/// A variable of the CRS profile (`docs/research/crs-inventory.md`), plus the ones D5 and D35 add.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Variable {
    Args,
    ArgsCombinedSize,
    ArgsGet,
    ArgsGetNames,
    ArgsNames,
    ArgumentsLimitReached,
    Files,
    FilesCombinedSize,
    FilesNames,
    InboundDataError,
    MatchedVar,
    MatchedVarName,
    MatchedVars,
    MultipartDuplicatePartHeader,
    MultipartFileLimitExceeded,
    MultipartFilenameCharset,
    MultipartInvalidQuoting,
    MultipartPartHeaders,
    MultipartStrictError,
    QueryString,
    RemoteAddr,
    ReqbodyError,
    /// Read by a `%{reqbody_error_msg}` macro only: `third_party/coraza.conf-recommended:149`, the `logdata` of
    /// rule 200002.
    ReqbodyErrorMsg,
    ReqbodyProcessor,
    RequestBasename,
    RequestBody,
    RequestBodyLength,
    RequestCookies,
    RequestCookiesNames,
    RequestFilename,
    RequestHeaders,
    RequestHeadersNames,
    RequestLine,
    RequestMethod,
    RequestProtocol,
    RequestUri,
    RequestUriRaw,
    ResponseArgs,
    ResponseBody,
    ResponseHeaders,
    ResponseStatus,
    Tx,
    UniqueId,
    UriParseError,
    Xml,
}

/// Whether a variable holds one value or a keyed collection.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    Scalar,
    Collection,
}

use Shape::{Collection, Scalar};
use Variable as V;

/// Every variable by its SecLang name.
const VARIABLES: &[(&str, Variable, Shape)] = &[
    ("ARGS", V::Args, Collection),
    ("ARGS_COMBINED_SIZE", V::ArgsCombinedSize, Scalar),
    ("ARGS_GET", V::ArgsGet, Collection),
    ("ARGS_GET_NAMES", V::ArgsGetNames, Collection),
    ("ARGS_NAMES", V::ArgsNames, Collection),
    ("ARGUMENTS_LIMIT_REACHED", V::ArgumentsLimitReached, Scalar),
    ("FILES", V::Files, Collection),
    ("FILES_COMBINED_SIZE", V::FilesCombinedSize, Scalar),
    ("FILES_NAMES", V::FilesNames, Collection),
    ("INBOUND_DATA_ERROR", V::InboundDataError, Scalar),
    ("MATCHED_VAR", V::MatchedVar, Scalar),
    ("MATCHED_VAR_NAME", V::MatchedVarName, Scalar),
    ("MATCHED_VARS", V::MatchedVars, Collection),
    (
        "MULTIPART_DUPLICATE_PART_HEADER",
        V::MultipartDuplicatePartHeader,
        Scalar,
    ),
    (
        "MULTIPART_FILE_LIMIT_EXCEEDED",
        V::MultipartFileLimitExceeded,
        Scalar,
    ),
    (
        "MULTIPART_FILENAME_CHARSET",
        V::MultipartFilenameCharset,
        Collection,
    ),
    (
        "MULTIPART_INVALID_QUOTING",
        V::MultipartInvalidQuoting,
        Scalar,
    ),
    (
        "MULTIPART_PART_HEADERS",
        V::MultipartPartHeaders,
        Collection,
    ),
    ("MULTIPART_STRICT_ERROR", V::MultipartStrictError, Scalar),
    ("QUERY_STRING", V::QueryString, Scalar),
    ("REMOTE_ADDR", V::RemoteAddr, Scalar),
    ("REQBODY_ERROR", V::ReqbodyError, Scalar),
    ("REQBODY_ERROR_MSG", V::ReqbodyErrorMsg, Scalar),
    ("REQBODY_PROCESSOR", V::ReqbodyProcessor, Scalar),
    ("REQUEST_BASENAME", V::RequestBasename, Scalar),
    ("REQUEST_BODY", V::RequestBody, Scalar),
    ("REQUEST_BODY_LENGTH", V::RequestBodyLength, Scalar),
    ("REQUEST_COOKIES", V::RequestCookies, Collection),
    ("REQUEST_COOKIES_NAMES", V::RequestCookiesNames, Collection),
    ("REQUEST_FILENAME", V::RequestFilename, Scalar),
    ("REQUEST_HEADERS", V::RequestHeaders, Collection),
    ("REQUEST_HEADERS_NAMES", V::RequestHeadersNames, Collection),
    ("REQUEST_LINE", V::RequestLine, Scalar),
    ("REQUEST_METHOD", V::RequestMethod, Scalar),
    ("REQUEST_PROTOCOL", V::RequestProtocol, Scalar),
    ("REQUEST_URI", V::RequestUri, Scalar),
    ("REQUEST_URI_RAW", V::RequestUriRaw, Scalar),
    ("RESPONSE_ARGS", V::ResponseArgs, Collection),
    ("RESPONSE_BODY", V::ResponseBody, Scalar),
    ("RESPONSE_HEADERS", V::ResponseHeaders, Collection),
    ("RESPONSE_STATUS", V::ResponseStatus, Scalar),
    ("TX", V::Tx, Collection),
    ("UNIQUE_ID", V::UniqueId, Scalar),
    ("URI_PARSE_ERROR", V::UriParseError, Scalar),
    ("XML", V::Xml, Collection),
];

impl Variable {
    /// Finds a variable by name, ignoring case.
    pub(super) fn parse(name: &str) -> Result<Self, Fault> {
        lookup(name).map(|(variable, _)| variable)
    }

    /// The variable's SecLang name, in upper case: the form `MATCHED_VAR_NAME` shows.
    pub(crate) fn name(self) -> &'static str {
        VARIABLES
            .iter()
            .find(|(_, variable, _)| *variable == self)
            .map_or("", |(name, ..)| name)
    }

    /// Whether the variable is a collection, whose values each have a key (`coraza v3.9.0:internal/variables/
    /// variablesmap.gen.go:244-318`, `CanBeSelected`, for the variables this engine has).
    pub(crate) fn is_collection(self) -> bool {
        VARIABLES
            .iter()
            .any(|(_, variable, shape)| *variable == self && *shape == Collection)
    }
}

/// What the tests read of the table.
#[cfg(test)]
impl Variable {
    /// Every variable.
    pub(crate) fn all() -> impl Iterator<Item = Self> {
        VARIABLES.iter().map(|(_, variable, _)| *variable)
    }
}

fn lookup(name: &str) -> Result<(Variable, Shape), Fault> {
    VARIABLES
        .iter()
        .find(|(known, ..)| known.eq_ignore_ascii_case(name))
        .map(|(_, variable, shape)| (*variable, *shape))
        .ok_or_else(|| Fault::unsupported("variable", name))
}

/// How a rule reads a variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    /// `ARGS`: the values.
    Values,
    /// `&ARGS`: how many values there are.
    Count,
    /// `!ARGS:foo`: removes the selection from the others.
    Exclude,
}

/// What part of a collection a variable names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Selector {
    /// `ARGS:foo`, and for `XML` the paths `/*` and `//@*`.
    Key(String),
    /// `ARGS:/^foo/`: the pattern between the slashes, not compiled.
    Regex(String),
}

/// One entry of a variable list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VariableRef {
    pub(crate) mode: Mode,
    pub(crate) variable: Variable,
    pub(crate) selector: Option<Selector>,
}

/// Parses `ARGS|!ARGS:foo|&TX:/^bar/`.
pub(super) fn parse_list(text: &str) -> Result<Vec<VariableRef>, Fault> {
    let mut refs = Vec::new();
    let mut rest = text;
    loop {
        let end = boundary(rest, |c| c == '|');
        let (item, tail) = match end {
            Some(at) => rest.split_at_checked(at).unwrap_or((rest, "")),
            None => (rest, ""),
        };
        refs.push(parse_item(item)?);
        match tail.strip_prefix('|') {
            Some(next) => rest = next,
            None => return Ok(refs),
        }
    }
}

/// Parses one variable with no `!` or `&` prefix, as `ctl:ruleRemoveTargetById` takes it.
pub(super) fn parse_target(text: &str) -> Result<VariableRef, Fault> {
    let target = parse_item(text)?;
    if target.mode == Mode::Values {
        Ok(target)
    } else {
        Err(Fault::syntax(format!(
            "target `{text}` takes no `!` or `&`"
        )))
    }
}

/// Splits a rule's variable list from what follows: at the first whitespace outside a selector.
pub(super) fn split_list(text: &str) -> (&str, &str) {
    match boundary(text, char::is_whitespace) {
        Some(at) => text.split_at_checked(at).unwrap_or((text, "")),
        None => (text, ""),
    }
}

fn parse_item(item: &str) -> Result<VariableRef, Fault> {
    let item = item.trim();
    if item.is_empty() {
        return Err(Fault::syntax("empty entry in a variable list".to_owned()));
    }
    let (mode, body) = if let Some(body) = item.strip_prefix('!') {
        (Mode::Exclude, body)
    } else if let Some(body) = item.strip_prefix('&') {
        (Mode::Count, body)
    } else {
        (Mode::Values, item)
    };
    let (name, key) = match body.split_once(':') {
        Some((name, key)) => (name, Some(key)),
        None => (body, None),
    };
    if name.trim().is_empty() {
        return Err(Fault::syntax(format!("no variable name in `{item}`")));
    }
    let (variable, shape) = lookup(name.trim())?;
    let selector = match key {
        None => None,
        Some(_) if shape == Scalar => {
            return Err(Fault::syntax(format!("variable {name} takes no selector")));
        }
        Some("") => return Err(Fault::syntax(format!("empty selector for {name}"))),
        Some(key) if variable == Variable::Xml => Some(xml_path(key)?),
        Some(key) => Some(selector(key)?),
    };
    Ok(VariableRef {
        mode,
        variable,
        selector,
    })
}

/// D2: `XML` takes `/*` and `//@*`, never another `XPath`.
fn xml_path(key: &str) -> Result<Selector, Fault> {
    if matches!(key, "/*" | "//@*") {
        Ok(Selector::Key(key.to_owned()))
    } else {
        Err(Fault::unsupported("XML selector", key))
    }
}

fn selector(key: &str) -> Result<Selector, Fault> {
    if let Some(pattern) = key
        .strip_prefix('/')
        .and_then(|rest| rest.strip_suffix('/'))
    {
        if pattern.is_empty() {
            return Err(Fault::syntax(
                "empty regular expression selector".to_owned(),
            ));
        }
        return Ok(Selector::Regex(pattern.to_owned()));
    }
    let key = key
        .strip_prefix('\'')
        .and_then(|rest| rest.strip_suffix('\''))
        .unwrap_or(key);
    Ok(Selector::Key(key.to_owned()))
}

/// Byte offset of the first char for which `stop` holds, outside a `:/regex/` or `:'quoted'` selector.
///
/// The selector of `XML` is an `XPath` and ends at the next `|` or at `stop`, never at a closing `/`: Coraza does
/// the same (`coraza v3.9.0:internal/seclang/rule_parser.go:158-161,194-196`).
fn boundary(text: &str, stop: impl Fn(char) -> bool) -> Option<usize> {
    let mut skip_to = 0;
    let mut item = 0; // where the current `|`-separated entry starts
    let mut colon = None; // where the colon is, when the char being read follows it
    for (at, c) in text.char_indices() {
        if at < skip_to {
            continue;
        }
        if let Some(colon_at) = colon.take() {
            let xpath = text.get(item..colon_at).is_some_and(names_xml);
            let selector = text.get(at..).and_then(|rest| selector_len(rest, c));
            if let (false, Some(len)) = (xpath, selector) {
                skip_to = at.saturating_add(len);
                continue;
            }
        }
        if stop(c) {
            return Some(at);
        }
        if c == '|' {
            item = at.saturating_add(1);
        }
        colon = (c == ':').then_some(at);
    }
    None
}

/// Whether the entry `head`, the text before its colon, is `XML`, with or without a `!` or `&` prefix.
fn names_xml(head: &str) -> bool {
    head.trim_start()
        .trim_start_matches(['!', '&'])
        .trim()
        .eq_ignore_ascii_case("XML")
}

/// Length of the selector `rest` opens with `open` (`/` or `'`), closing quote included; `None` when it does not close.
///
/// A `/` closes a regular expression only before the end of the list, a `|` or whitespace, so that a `/` inside a
/// pattern does not close it. A backslash escapes the next char of a pattern. A selector holds no whitespace: Coraza cuts the variable list at the first space, so a
/// rule with a space in a selector fails there too.
fn selector_len(rest: &str, open: char) -> Option<usize> {
    if open != '/' && open != '\'' {
        return None;
    }
    let mut escaped = false;
    for (at, c) in rest.char_indices().skip(1) {
        if c.is_whitespace() {
            return None;
        } else if escaped {
            escaped = false;
        } else if c == '\\' && open == '/' {
            escaped = true;
        } else if c == open {
            let end = at.saturating_add(c.len_utf8());
            let follower = rest.get(end..).and_then(|tail| tail.chars().next());
            if open == '\'' || follower.is_none_or(|f| f == '|' || f.is_whitespace()) {
                return Some(end);
            }
        }
    }
    None
}
