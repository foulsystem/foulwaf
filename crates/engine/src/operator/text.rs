// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The string operators, byte-wise.
//!
//! Each follows its Go twin at `coraza v3.9.0:internal/operators/` (behaviour only, D24); `data` is the expanded
//! operand and `value` the transformed value the rule inspects.

use crate::compile::ir::TextOperator;

/// Whether `value` matches `operand` under `operator`.
///
/// | operator | holds when | Coraza |
/// |---|---|---|
/// | `@streq` | `value == operand` | `streq.go:45-48` |
/// | `@within` | the operand contains the value: the value is the needle | `within.go:46-49` |
/// | `@contains` | the value contains the operand | `contains.go:47-50` |
/// | `@beginsWith` | the value starts with the operand | `begins_with.go:49-52` |
/// | `@endsWith` | the value ends with the operand | `ends_with.go:49-52` |
///
/// An empty needle is found everywhere, so `@contains ""` and `@within` of an empty value always match.
pub(crate) fn compare(operator: TextOperator, value: &[u8], operand: &[u8]) -> bool {
    match operator {
        TextOperator::Streq => value == operand,
        TextOperator::Within => contains(operand, value),
        TextOperator::Contains => contains(value, operand),
        TextOperator::BeginsWith => value.starts_with(operand),
        TextOperator::EndsWith => value.ends_with(operand),
    }
}

/// Whether `needle` occurs in `haystack`, as `strings.Contains` does.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(operator: TextOperator, value: &str, operand: &str) -> bool {
        compare(operator, value.as_bytes(), operand.as_bytes())
    }

    /// The `SpiderLabs` rows of
    /// `coraza v3.9.0:internal/operators/testdata/{streq,within,contains,beginsWith,endsWith}.json`: (value, operand,
    /// expected).
    #[test]
    fn coraza_testdata() {
        type Rows<'table> = &'table [(&'table str, &'table str, bool)];
        let tables: [(TextOperator, Rows<'_>); 5] = [
            (
                TextOperator::Streq,
                &[
                    ("", "", true),
                    ("", "TestCase", false),
                    ("TestCase", "", false),
                    ("abcdefghi", "abc", false),
                    ("abcdefghi", "def", false),
                    ("abcdefghi", "ghi", false),
                    ("abcdefghi", "abcdefghi", true),
                ],
            ),
            (
                TextOperator::Within,
                &[
                    ("", "", true),
                    ("", "TestCase", true),
                    ("TestCase", "", false),
                    ("abc", "abcdefghi", true),
                    ("def", "abcdefghi", true),
                    ("ghi", "abcdefghi", true),
                    ("ghij", "abcdefghi", false),
                ],
            ),
            (
                TextOperator::Contains,
                &[
                    ("", "", true),
                    ("", "TestCase", false),
                    ("TestCase", "", true),
                    ("abcdefghi", "abc", true),
                    ("abcdefghi", "def", true),
                    ("abcdefghi", "ghi", true),
                    ("abcdefghi", "ghij", false),
                    ("x", "x", true),
                    ("xyz", "y", true),
                    ("hidinX<-not quite, but is later on->hiding", "hiding", true),
                ],
            ),
            (
                TextOperator::BeginsWith,
                &[
                    ("", "", true),
                    ("", "TestCase", false),
                    ("TestCase", "", true),
                    ("abcdef", "abcdef", true),
                    ("abcdefghi", "abcdef", true),
                    ("abc", "abcdef", false),
                ],
            ),
            (
                TextOperator::EndsWith,
                &[
                    ("", "", true),
                    ("", "TestCase", false),
                    ("TestCase", "", true),
                    ("abcdefghi", "abc", false),
                    ("abcdefghi", "def", false),
                    ("abcdefghi", "ghi", true),
                    ("abcdef\\0ghi", "ghi", true),
                ],
            ),
        ];
        for (operator, rows) in tables {
            for &(value, operand, want) in rows {
                assert_eq!(
                    run(operator, value, operand),
                    want,
                    "{operator:?} {value:?} {operand:?}"
                );
            }
        }
    }

    #[test]
    fn streq_is_exact_and_case_sensitive() {
        assert!(run(TextOperator::Streq, "GET", "GET"));
        assert!(!run(TextOperator::Streq, "get", "GET"));
        assert!(!run(TextOperator::Streq, "GET ", "GET"));
        assert!(run(TextOperator::Streq, "", ""));
    }

    /// `within.go:46-49`: `containsLinear(data, value)`. `ModSecurity`'s orientation: the operand is the list.
    #[test]
    fn within_searches_the_value_in_the_operand() {
        assert!(run(TextOperator::Within, "GET", "GET HEAD POST"));
        assert!(run(TextOperator::Within, "HEAD", "GET HEAD POST"));
        assert!(!run(
            TextOperator::Within,
            "GET HEAD POST PUT",
            "GET HEAD POST"
        ));
        assert!(!run(TextOperator::Within, "PUT", "GET HEAD POST"));
    }

    /// A substring of the list matches too: `@within` is not a token match.
    #[test]
    fn within_matches_substrings() {
        assert!(run(TextOperator::Within, "ET H", "GET HEAD"));
    }

    #[test]
    fn within_an_empty_value_matches() {
        assert!(run(TextOperator::Within, "", "GET"));
        assert!(run(TextOperator::Within, "", ""));
    }

    #[test]
    fn contains_searches_the_operand_in_the_value() {
        assert!(run(TextOperator::Contains, "hello world", "o w"));
        assert!(!run(TextOperator::Contains, "o w", "hello world"));
        assert!(!run(TextOperator::Contains, "hello", "HELLO"));
        assert!(run(TextOperator::Contains, "hello", ""));
        assert!(run(TextOperator::Contains, "", ""));
    }

    #[test]
    fn begins_with_and_ends_with() {
        assert!(run(TextOperator::BeginsWith, "/admin/x", "/admin"));
        assert!(!run(TextOperator::BeginsWith, "x/admin", "/admin"));
        assert!(!run(TextOperator::BeginsWith, "/adm", "/admin"));
        assert!(run(TextOperator::EndsWith, "file.php", ".php"));
        assert!(!run(TextOperator::EndsWith, ".php.txt", ".php"));
        assert!(!run(TextOperator::EndsWith, "hp", ".php"));
        assert!(run(TextOperator::BeginsWith, "x", ""));
        assert!(run(TextOperator::EndsWith, "x", ""));
    }

    #[test]
    fn bytes_are_not_text() {
        let value = [0xff, 0x00, 0xfe];
        assert!(compare(TextOperator::Contains, &value, &[0x00]));
        assert!(compare(TextOperator::BeginsWith, &value, &[0xff]));
        assert!(compare(TextOperator::EndsWith, &value, &[0xfe]));
        assert!(compare(TextOperator::Within, &[0x00], &value));
    }
}
