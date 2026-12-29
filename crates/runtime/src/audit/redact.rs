// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! What an audit record hides (D79, D89, D151): the values of the headers `audit_redact` names, each cookie of a
//! `Cookie` it names, and the values of the arguments whose name holds one of `audit_redact_args`, wherever the
//! record would show them: the URI, the headers, the matches, and the texts of a rule that matched one. A rule
//! copies what it matched into its `data` (and into a `msg` with a macro), in a form no search finds back (a
//! capture, a transformed value), so such a rule writes `[redacted]` for them, and for the values of a chain's later
//! links (D219).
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
    pub(crate) fn header<'value>(
        &self,
        name: &[u8],
        value: &'value [u8],
        seen: &Seen<'_>,
    ) -> Cow<'value, [u8]> {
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

    /// Whether a match is the value of an argument redaction hides: an argument's, or one `MATCHED_VARS` reads, which
    /// it keys as `MATCHED_VAR_NAME` does (`ARGS:name`).
    pub(crate) fn hides_match(&self, found: &MatchedValue) -> bool {
        let Some(key) = found.key.as_deref() else {
            return false;
        };
        if ARGUMENTS.contains(&found.variable) {
            return self.hides_arg(key);
        }
        let mut parts = key.splitn(2, |byte| *byte == b':');
        found.variable == "MATCHED_VARS"
            && parts
                .next()
                .zip(parts.next())
                .is_some_and(|(collection, name)| {
                    ARGUMENTS
                        .iter()
                        .any(|argument| argument.as_bytes().eq_ignore_ascii_case(collection))
                        && self.hides_arg(name)
                })
    }

    /// Whether a rule matched a hidden argument's value: a later link of its chain may have read the value through
    /// `MATCHED_VAR` or a `TX` capture, and its text may hold it (D219).
    pub(crate) fn hides_rule(&self, rule: &MatchedRule) -> bool {
        rule.matches.iter().any(|found| self.hides_match(found))
    }

    /// A matched value as the record shows it: hidden when it is a hidden argument's; whole when it is a header's or
    /// a cookie's, since a rule matched it; hidden when `hidden_rule` (`hides_rule` of its rule) and it is not an
    /// argument's; else with the hidden arguments it holds hidden, as `derived` hides them.
    pub(crate) fn match_value<'value>(
        &self,
        found: &'value MatchedValue,
        hidden_rule: bool,
    ) -> Cow<'value, [u8]> {
        if self.hides_match(found) {
            Cow::Borrowed(REDACTED)
        } else if matches!(found.variable, "REQUEST_HEADERS" | "REQUEST_COOKIES") {
            Cow::Borrowed(&found.value)
        } else if hidden_rule && !ARGUMENTS.contains(&found.variable) {
            Cow::Borrowed(REDACTED)
        } else {
            self.derived(&found.value)
        }
    }

    /// `msg` or `logdata` of a rule as the record shows it: hidden whole when `hidden_rule` (`hides_rule` of the
    /// rule), since the rule copies what it matched into them; else as `derived` shows it (D219).
    pub(crate) fn rule_text<'text>(
        &self,
        hidden_rule: bool,
        text: &'text [u8],
    ) -> Cow<'text, [u8]> {
        if !text.is_empty() && hidden_rule {
            Cow::Borrowed(REDACTED)
        } else {
            self.derived(text)
        }
    }

    /// The URI as the record shows it: the value of each hidden argument hidden, up to the next `&`, the one byte
    /// that ends an argument in a query, whatever the value holds (the engine keeps `;`, `?` and `=` in it).
    pub(crate) fn uri<'uri>(&self, uri: &'uri [u8]) -> Cow<'uri, [u8]> {
        self.hide(uri, false)
    }

    /// A text a rule built or read, as the record shows it: the value of each hidden argument hidden to the end of
    /// the text. A transformation may have decoded the value (`%20`, `%26`, `+`), so no byte of it ends the value.
    fn derived<'text>(&self, text: &'text [u8]) -> Cow<'text, [u8]> {
        self.hide(text, true)
    }

    /// Whether an argument's name hides its value as the engine reads the name: raw, or percent-decoded with `+`
    /// as a space.
    fn hides_name(&self, name: &[u8]) -> bool {
        self.hides_arg(name)
            || (name.iter().any(|byte| matches!(byte, b'%' | b'+'))
                && self.hides_arg(&decode(name)))
    }

    /// `text` with the value of each `name=value` whose name hides it hidden, in one pass over the text. A name
    /// starts after the last `&` or `=` before its `=`, as the engine's does, and so holds any `;`, `?` or white
    /// space; but not in a URI (`to_end` false), where the path ends at the first `?` and a name starts after it. The
    /// value ends at the next `&` or, with `to_end`, at the end of the text. No guarantee in a text a transformation
    /// decoded: a `%26` of a name is a `&` there and starts a name (D219).
    fn hide<'text>(&self, text: &'text [u8], to_end: bool) -> Cow<'text, [u8]> {
        let mut shown: Option<Vec<u8>> = None;
        // The first byte of `text` not yet copied to `shown`, and the first of the name being read.
        let (mut copied, mut start) = (0, 0);
        let mut in_path = !to_end;
        let mut bytes = text.iter().enumerate();
        while let Some((index, byte)) = bytes.next() {
            match byte {
                b'&' => start = index + 1,
                b'?' if in_path => {
                    in_path = false;
                    start = index + 1;
                }
                b'=' => {
                    let at = index + 1;
                    let name = &text[start..index];
                    start = at;
                    if !self.hides_name(name) {
                        continue;
                    }
                    let end = if to_end {
                        text.len()
                    } else {
                        text[at..]
                            .iter()
                            .position(|byte| *byte == b'&')
                            .map_or(text.len(), |ampersand| at + ampersand)
                    };
                    if at < end && text[at..end] != *REDACTED {
                        let shown = shown.get_or_insert_with(|| Vec::with_capacity(text.len()));
                        shown.extend_from_slice(&text[copied..at]);
                        shown.extend_from_slice(REDACTED);
                        copied = end;
                    }
                    // The value is read: the next byte is the one that ends it.
                    for _ in bytes.by_ref().take(end - at) {}
                }
                _ => {}
            }
        }
        match shown {
            None => Cow::Borrowed(text),
            Some(mut shown) => {
                shown.extend_from_slice(&text[copied..]);
                Cow::Owned(shown)
            }
        }
    }
}

/// `name` percent-decoded, `+` as a space; a `%` not followed by two hexadecimal digits stays as it is.
fn decode(name: &[u8]) -> Vec<u8> {
    let hex = |byte: &u8| {
        char::from(*byte)
            .to_digit(16)
            .and_then(|digit| u8::try_from(digit).ok())
    };
    let mut decoded = Vec::with_capacity(name.len());
    let mut rest = name;
    while let Some((&byte, tail)) = rest.split_first() {
        let escaped = match (byte, tail) {
            (b'%', [high, low, after @ ..]) => hex(high)
                .zip(hex(low))
                .map(|(high, low)| (16 * high + low, after)),
            _ => None,
        };
        if let Some((unescaped, after)) = escaped {
            decoded.push(unescaped);
            rest = after;
        } else {
            decoded.push(if byte == b'+' { b' ' } else { byte });
            rest = tail;
        }
    }
    decoded
}

/// The headers and cookies the rules of a transaction matched, by name.
#[derive(Debug)]
pub(crate) struct Seen<'rules> {
    headers: Vec<&'rules [u8]>,
    cookies: Vec<&'rules [u8]>,
}

impl<'rules> Seen<'rules> {
    pub(crate) fn of(rules: &'rules [MatchedRule]) -> Self {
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
