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

    /// Whether a match is the value of an argument redaction hides: an argument's, or one `MATCHED_VARS` reads, which
    /// it keys as `MATCHED_VAR_NAME` does (`ARGS:name`).
    pub(crate) fn hides_match(&self, found: &MatchedValue) -> bool {
        let Some(key) = found.key.as_deref() else {
            return false;
        };
        if ARGUMENTS.contains(&found.variable) {
            return self.hides_arg(key);
        }
        found.variable == "MATCHED_VARS"
            && key
                .iter()
                .position(|byte| *byte == b':')
                .is_some_and(|colon| {
                    let (collection, name) = (&key[..colon], &key[colon + 1..]);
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
    pub(crate) fn match_value<'a>(
        &self,
        found: &'a MatchedValue,
        hidden_rule: bool,
    ) -> Cow<'a, [u8]> {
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
    pub(crate) fn rule_text<'a>(&self, hidden_rule: bool, text: &'a [u8]) -> Cow<'a, [u8]> {
        if !text.is_empty() && hidden_rule {
            Cow::Borrowed(REDACTED)
        } else {
            self.derived(text)
        }
    }

    /// The URI as the record shows it: the value of each hidden argument hidden, up to the next `&`, the one byte
    /// that ends an argument in a query, whatever the value holds (the engine keeps `;`, `?` and `=` in it).
    pub(crate) fn uri<'a>(&self, uri: &'a [u8]) -> Cow<'a, [u8]> {
        self.hide(uri, false)
    }

    /// A text a rule built or read, as the record shows it: the value of each hidden argument hidden to the end of
    /// the text. A transformation may have decoded the value (`%20`, `%26`, `+`), so no byte of it ends the value.
    fn derived<'a>(&self, text: &'a [u8]) -> Cow<'a, [u8]> {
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
    /// space; but not in a URI (`to_end` false), where the path ends at the first `?` and the name starts after it. The
    /// value ends at the next `&` or, with `to_end`, at the end of the text.
    fn hide<'a>(&self, text: &'a [u8], to_end: bool) -> Cow<'a, [u8]> {
        let path_end = if to_end {
            None
        } else {
            text.iter().position(|byte| *byte == b'?')
        };
        let mut shown: Option<Vec<u8>> = None;
        // The first byte of `text` not yet copied to `shown`, and the first not yet read.
        let (mut copied, mut at) = (0, 0);
        while let Some(offset) = text[at..].iter().position(|byte| *byte == b'=') {
            let equals = at + offset;
            let start = text[..equals]
                .iter()
                .rposition(|byte| matches!(byte, b'&' | b'='))
                .map_or(0, |delimiter| delimiter + 1)
                .max(
                    path_end
                        .filter(|end| *end < equals)
                        .map_or(0, |end| end + 1),
                );
            at = equals + 1;
            if !self.hides_name(&text[start..equals]) {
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
            at = end;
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
    let hex = |at: usize| {
        name.get(at)
            .and_then(|byte| char::from(*byte).to_digit(16))
            .and_then(|digit| u8::try_from(digit).ok())
    };
    let mut decoded = Vec::with_capacity(name.len());
    let mut at = 0;
    while let Some(byte) = name.get(at) {
        match (*byte, hex(at + 1), hex(at + 2)) {
            (b'%', Some(high), Some(low)) => {
                decoded.push((high << 4) | low);
                at += 3;
            }
            (b'+', ..) => {
                decoded.push(b' ');
                at += 1;
            }
            _ => {
                decoded.push(*byte);
                at += 1;
            }
        }
    }
    decoded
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
