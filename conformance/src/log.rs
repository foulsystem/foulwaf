// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The error-log line Coraza writes for a matched rule, which the tests' `log` regexes are run on (D217).
//!
//! The engine writes no log (D13), so the runner renders the line from the [`MatchedRule`]: the text of
//! `coraza v3.9.0:internal/corazarules/rule_match.go` `ErrorLog` (:294-340) and `writeDetails` (:210-230), in
//! `DetectionOnly`, the mode of CRS's rig (D52): `Disruptive_` is set only when the engine is `On`
//! (`internal/corazawaf/transaction.go:704`), so every line reads `Coraza: Warning.`, none `Access denied`. Which rules
//! get a line is what `Verdict::matched_rules` holds: the rules Coraza logs, a chain once, no `nolog` rule.
//!
//! Left out, because the engine has no such value and no regex of the corpus reads it (`.*` between two fields
//! reads over a field that is not there): `[file]`, `[line]`, `[rev]`, `[ver]`, `[maturity]`, `[accuracy]`,
//! `[hostname]`, `[uri]` and `[unique_id]`; and the `[msg_match_N] [data_match_N]` pairs of the second and later
//! values a rule matched, because a [`MatchedRule`] keeps the `msg` and `logdata` of the first only. The test of
//! `tests/log.rs` strips those fields from Coraza's own lines before it compares them with this rendering.
//!
//! What a pass here means:
//! - go-ftw runs each regex on every line of the stage, so a `match_regex` that holds says the engine wrote a line the
//!   regex reads, which can be the line of a sibling rule (920540-4 is read on 920273's line too), not that the rule
//!   under test matched.
//! - Only the lines of phases 1, 2 and 5 exist (D4): a `no_match_regex` cannot see a line the rig writes in phase 3 or 4.
//! - A logged rule without a `msg` would have its data written by Coraza and not here (`pick_message` leaves
//!   `log_data` empty); no logged rule of CRS v4.32.0 or `coraza.conf-recommended` lacks one.
//!
//! Regex dialect: go-ftw's patterns are Go `regexp`, the runner's the `regex` crate. Both are RE2-like, leftmost-first
//! and linear, and read the syntax of the corpus's 106 patterns alike (`tests/log.rs` compiles them all). They differ
//! in `\d`, `\w`, `\s` and `\b`, ASCII in Go and Unicode in the crate; the patterns use only `\d`, on digits the engine
//! writes. A pattern the crate rejects fails its test (`Failure::Regex`).

use std::fmt::Write as _;
use std::net::IpAddr;

use foulwaf_engine::{MatchedRule, Severity};

/// Coraza cuts the `msg` and the `logdata` it prints to this many bytes (`maxSizeLogMessage`, `rule_match.go:192`).
const MAX_TEXT: usize = 280;

/// The line Coraza writes for `rule`, for a request from `client`.
#[must_use]
pub fn render(client: IpAddr, rule: &MatchedRule) -> String {
    let msg = cut(&rule.msg);
    let data = cut(&rule.log_data);
    let mut line = format!(
        "[client {}] Coraza: Warning. {} ",
        quote(client.to_string().as_bytes()),
        unquoted(msg)
    );
    // `write!` to a `String` cannot fail.
    let _ = write!(
        line,
        "[id \"{}\"] [msg {}] [data {}] [severity {}]",
        rule.id,
        quote(msg),
        quote(data),
        quote(severity(rule.severity).as_bytes())
    );
    for tag in &*rule.tags {
        let _ = write!(line, " [tag {}]", quote(tag.as_bytes()));
    }
    line
}

fn cut(text: &[u8]) -> &[u8] {
    text.get(..MAX_TEXT).unwrap_or(text)
}

/// `Severity().String()`, `unknown` for a rule that has none (`coraza v3.9.0:types/severity.go:52-72`).
const fn severity(severity: Option<Severity>) -> &'static str {
    match severity {
        Some(Severity::Emergency) => "emergency",
        Some(Severity::Alert) => "alert",
        Some(Severity::Critical) => "critical",
        Some(Severity::Error) => "error",
        Some(Severity::Warning) => "warning",
        Some(Severity::Notice) => "notice",
        Some(Severity::Info) => "info",
        Some(Severity::Debug) => "debug",
        None => "unknown",
    }
}

/// Go's `%q` of a string, `strconv.Quote`: escapes, `\xNN` for a byte that is not UTF-8. Go keeps a non-ASCII
/// character when `unicode.IsPrint`; here it is kept unless Rust calls it a control character or a space. The gap:
/// the characters `IsPrint` rejects that are neither (format characters such as U+00AD and U+200B, private use,
/// unassigned) stay raw here and Go escapes them. No regex of the corpus reads a non-ASCII character, so none can
/// tell the difference.
fn quote(text: &[u8]) -> String {
    format!("\"{}\"", unquoted(text))
}

/// [`quote`] without the quotes, as `ErrorLog` prints the first message (`rule_match.go:318-320`).
fn unquoted(text: &[u8]) -> String {
    let mut out = String::with_capacity(text.len());
    for chunk in text.utf8_chunks() {
        for c in chunk.valid().chars() {
            match c {
                '\u{7}' => out.push_str("\\a"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{b}' => out.push_str("\\v"),
                '\\' | '"' => {
                    out.push('\\');
                    out.push(c);
                }
                ' ' => out.push(' '),
                c if c.is_control() || c.is_whitespace() => escape(&mut out, c),
                c => out.push(c),
            }
        }
        for byte in chunk.invalid() {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    out
}

/// `\xNN` for an ASCII control character, else `\uNNNN` below U+10000 and `\UNNNNNNNN` above, as `strconv.Quote` writes
/// a character it escapes.
fn escape(out: &mut String, c: char) {
    let _ = match u32::from(c) {
        n @ (..=0x1f | 0x7f) => write!(out, "\\x{n:02x}"),
        n @ ..=0xffff => write!(out, "\\u{n:04x}"),
        n => write!(out, "\\U{n:08x}"),
    };
}
