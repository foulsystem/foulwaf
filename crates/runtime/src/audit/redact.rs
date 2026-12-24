//! What an audit record hides (D79, D89, D151): the values of the headers `audit_redact` names, each cookie of a
//! `Cookie` it names, and the values of the arguments whose name holds one of `audit_redact_args`, wherever the
//! record would show them: the URI, the headers, the matches, and the `msg` and `logdata` a rule built from them.
//!
//! A header or cookie value a rule matched is kept: it is why the record exists (D89). An argument value redaction
//! names is not: a password is a credential even when a rule matched it (D151).

use std::borrow::Cow;

use foulwaf_engine::{MatchedRule, MatchedValue};

/// What a hidden value is written as.
pub(crate) const REDACTED: &[u8] = b"[redacted]";

/// The variables whose key is an argument's name.
const ARGUMENTS: [&str; 3] = ["ARGS", "ARGS_GET", "ARGS_POST"];

/// The names `audit_redact` and `audit_redact_args` list, lower case.
#[derive(Debug, Default)]
pub(crate) struct Redaction {
    headers: Vec<Vec<u8>>,
    args: Vec<Vec<u8>>,
}

impl Redaction {
    /// From `audit_redact`, the headers whose value is hidden, and `audit_redact_args`, the parts of an argument's
    /// name that hide its value.
    pub(crate) fn new(headers: &[String], args: &[String]) -> Self {
        let lower = |names: &[String]| {
            names
                .iter()
                .map(|name| name.to_ascii_lowercase().into_bytes())
                .collect()
        };
        Self {
            headers: lower(headers),
            args: lower(args),
        }
    }

    fn hides_header(&self, name: &[u8]) -> bool {
        self.headers
            .iter()
            .any(|listed| listed.eq_ignore_ascii_case(name))
    }

    /// Whether an argument's value is hidden: its name holds a listed part, whatever the case.
    fn hides_arg(&self, name: &[u8]) -> bool {
        self.args.iter().any(|part| {
            !part.is_empty()
                && name
                    .windows(part.len())
                    .any(|window| window.eq_ignore_ascii_case(part))
        })
    }

    /// A header's value as the record shows it: whole when the header is not listed or a rule matched it; else each
    /// cookie's value hidden, a cookie a rule matched aside, for `Cookie`; else hidden.
    pub(crate) fn header<'a>(
        &self,
        name: &[u8],
        value: &'a [u8],
        seen: &Seen<'_>,
    ) -> Cow<'a, [u8]> {
        if !self.hides_header(name) || seen.header(name) {
            return Cow::Borrowed(value);
        }
        if !name.eq_ignore_ascii_case(b"cookie") {
            return Cow::Borrowed(REDACTED);
        }
        let mut shown = Vec::with_capacity(value.len());
        for (index, part) in value.split(|byte| *byte == b';').enumerate() {
            if index > 0 {
                shown.push(b';');
            }
            match part.iter().position(|byte| *byte == b'=') {
                Some(equals) if !seen.cookie(part[..equals].trim_ascii()) => {
                    shown.extend_from_slice(&part[..=equals]);
                    shown.extend_from_slice(REDACTED);
                }
                _ => shown.extend_from_slice(part),
            }
        }
        Cow::Owned(shown)
    }

    /// Whether a match is the value of an argument redaction hides.
    pub(crate) fn hides_match(&self, found: &MatchedValue) -> bool {
        ARGUMENTS.contains(&found.variable)
            && found.key.as_deref().is_some_and(|key| self.hides_arg(key))
    }

    /// A matched value as the record shows it: hidden when it is a hidden argument's; whole when it is a header's or
    /// a cookie's, since a rule matched it; else with the hidden arguments it holds hidden, as a URI is.
    pub(crate) fn match_value<'a>(&self, found: &'a MatchedValue) -> Cow<'a, [u8]> {
        if self.hides_match(found) {
            Cow::Borrowed(REDACTED)
        } else if matches!(found.variable, "REQUEST_HEADERS" | "REQUEST_COOKIES") {
            Cow::Borrowed(&found.value)
        } else {
            self.pairs(&found.value)
        }
    }

    /// `msg` or `logdata` as the record shows it: each of `secrets` hidden, then each hidden argument it holds as
    /// `name=value`.
    pub(crate) fn text<'a>(&self, text: &'a [u8], secrets: &[&[u8]]) -> Cow<'a, [u8]> {
        match mask(text, secrets) {
            Cow::Borrowed(text) => self.pairs(text),
            Cow::Owned(masked) => Cow::Owned(self.pairs(&masked).into_owned()),
        }
    }

    /// `text` with the value of each `name=value` pair whose name hides it hidden. A pair ends at `&`, `?`, `;` or
    /// white space, so a URI, a body and a message built from either are read alike.
    pub(crate) fn pairs<'a>(&self, text: &'a [u8]) -> Cow<'a, [u8]> {
        // A pair is hidden only when it holds a `=` (`hidden` below returns early without one), and a pair is a part
        // of `text`: no `=` in `text`, nothing to hide.
        if !text.contains(&b'=') {
            return Cow::Borrowed(text);
        }
        let is_end = |byte: &u8| matches!(byte, b'&' | b'?' | b';') || byte.is_ascii_whitespace();
        let hidden = |pair: &[u8]| {
            let body = &pair[..pair.len() - usize::from(pair.last().is_some_and(is_end))];
            let equals = body.iter().position(|byte| *byte == b'=')?;
            let value = &body[equals + 1..];
            (self.hides_arg(&body[..equals]) && !value.is_empty() && value != REDACTED)
                .then_some((equals + 1, body.len()))
        };
        if !text
            .split_inclusive(is_end)
            .any(|pair| hidden(pair).is_some())
        {
            return Cow::Borrowed(text);
        }
        let mut shown = Vec::with_capacity(text.len());
        for pair in text.split_inclusive(is_end) {
            match hidden(pair) {
                Some((start, end)) => {
                    shown.extend_from_slice(&pair[..start]);
                    shown.extend_from_slice(REDACTED);
                    shown.extend_from_slice(&pair[end..]);
                }
                None => shown.extend_from_slice(pair),
            }
        }
        Cow::Owned(shown)
    }
}

/// `text` with each occurrence of each of `secrets` hidden, the longest first where two start at the same byte.
fn mask<'a>(text: &'a [u8], secrets: &[&[u8]]) -> Cow<'a, [u8]> {
    // An empty secret is never looked for (the filter below): with only those, nothing is found.
    if secrets.iter().all(|secret| secret.is_empty()) {
        return Cow::Borrowed(text);
    }
    let mut secrets: Vec<&[u8]> = secrets
        .iter()
        .copied()
        .filter(|secret| !secret.is_empty())
        .collect();
    secrets.sort_by_key(|secret| std::cmp::Reverse(secret.len()));
    let found = |at: usize| secrets.iter().find(|secret| text[at..].starts_with(secret));
    if !(0..text.len()).any(|at| found(at).is_some()) {
        return Cow::Borrowed(text);
    }
    let mut shown = Vec::with_capacity(text.len());
    // The first byte past the secret last hidden; a loop over the bytes, so that it ends whatever the skip.
    let mut next = 0;
    for (at, byte) in text.iter().enumerate() {
        if at < next {
            continue;
        }
        if let Some(secret) = found(at) {
            shown.extend_from_slice(REDACTED);
            next = at + secret.len();
        } else {
            shown.push(*byte);
        }
    }
    Cow::Owned(shown)
}

/// The headers and cookies the rules of a transaction matched, by name.
#[derive(Debug)]
pub(crate) struct Seen<'a> {
    headers: Vec<&'a [u8]>,
    cookies: Vec<&'a [u8]>,
}

impl<'a> Seen<'a> {
    pub(crate) fn of(rules: &'a [MatchedRule]) -> Self {
        let keys = |variable: &str| {
            rules
                .iter()
                .flat_map(|rule| &rule.matches)
                .filter(|found| found.variable == variable)
                .filter_map(|found| found.key.as_deref())
                .collect()
        };
        Self {
            headers: keys("REQUEST_HEADERS"),
            cookies: keys("REQUEST_COOKIES"),
        }
    }

    /// Whether a rule matched this header, whatever the case of its name.
    fn header(&self, name: &[u8]) -> bool {
        self.headers
            .iter()
            .any(|seen| seen.eq_ignore_ascii_case(name))
    }

    /// Whether a rule matched this cookie: a cookie's name is case-sensitive (RFC 6265 § 5.3).
    fn cookie(&self, name: &[u8]) -> bool {
        self.cookies.contains(&name)
    }
}

#[cfg(test)]
mod tests;
