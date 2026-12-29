// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The numeric operators, and Go's `strconv.Atoi` that `setvar` arithmetic reads with.
//!
//! `@eq`, `@ge`, `@gt` and `@lt` read the integer each side starts with, as C's `atoi` does, and order two sides
//! beyond the `i64` range by their digits (`coraza v3.9.0:internal/operators/eq.go:48-51`, `ge.go:48-51`,
//! `gt.go:48-51`, `lt.go:48-51`). `setvar`'s `=+` and `=-` read with `Atoi` and throw its error away
//! (`coraza v3.9.0:internal/actions/setvar.go:225-279`): text that is not a number reads as 0, and a number out of
//! the `i64` range as the nearest bound. [`atoi`] reproduces both, checked against go1.26.1.

use std::cmp::Ordering;

use crate::compile::ir::NumericOperator;

/// Why [`atoi`] rejected its input, with the value Go returns alongside the error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AtoiError {
    /// Empty text, a sign alone, or a byte that is not an ASCII digit. Go returns 0.
    Syntax,
    /// The digits do not fit an `i64`. Go returns the bound on the side of the sign.
    Range(i64),
}

impl AtoiError {
    /// The value Go's `Atoi` returns with this error.
    pub(crate) const fn value(self) -> i64 {
        match self {
            Self::Syntax => 0,
            Self::Range(bound) => bound,
        }
    }
}

/// Go's `strconv.Atoi` on 64-bit: an optional `+` or `-`, then ASCII digits and nothing else.
///
/// A digit string too long for a `u64` is a range error as soon as the overflow happens, so `99999999999999999999x`
/// is a range error and `9223372036854775808x` a syntax error; Go does the same.
pub(crate) fn atoi(text: &[u8]) -> Result<i64, AtoiError> {
    let (negative, digits) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, text),
    };
    if digits.is_empty() {
        return Err(AtoiError::Syntax);
    }
    let bound = if negative { i64::MIN } else { i64::MAX };
    let mut n: u64 = 0;
    for &byte in digits {
        let digit = match byte.checked_sub(b'0') {
            Some(d) if d <= 9 => u64::from(d),
            _ => return Err(AtoiError::Syntax),
        };
        n = n
            .checked_mul(10)
            .and_then(|n| n.checked_add(digit))
            .ok_or(AtoiError::Range(bound))?;
    }
    let value = if negative {
        0_i64.checked_sub_unsigned(n)
    } else {
        i64::try_from(n).ok()
    };
    value.ok_or(AtoiError::Range(bound))
}

/// `Atoi` with its error thrown away, as `setvar` reads its operand.
pub(crate) fn atoi_lenient(text: &[u8]) -> i64 {
    atoi(text).unwrap_or_else(AtoiError::value)
}

/// The new value of `setvar:tx.key=+operand` or `=-operand` once `operand` is expanded (`coraza
/// v3.9.0:internal/actions/setvar.go:225-279`), or `None` when Coraza leaves the variable alone: an operand that
/// starts with `tx.`, the name an unset macro once left. Other text adds 0 and an operand out of range is its bound, as
/// [`atoi_lenient`] reads it; a current value `Atoi` refuses, out of range included, counts as 0; `-` of `i64::MIN` is
/// `i64::MAX`; the sum saturates.
pub(crate) fn relative_change(current: &[u8], operand: &[u8], subtracts: bool) -> Option<i64> {
    if operand.starts_with(b"tx.") {
        return None;
    }
    let operand = atoi_lenient(operand);
    let operand = if subtracts {
        operand.checked_neg().unwrap_or(i64::MAX)
    } else {
        operand
    };
    Some(atoi(current).unwrap_or(0).saturating_add(operand))
}

/// Whether `value op operand` holds. The value is the left side: `@gt 5` matches values above 5.
pub(crate) fn compare(operator: NumericOperator, value: &[u8], operand: &[u8]) -> bool {
    let order = order(value, operand);
    match operator {
        NumericOperator::Eq => order.is_eq(),
        NumericOperator::Ge => order.is_ge(),
        NumericOperator::Gt => order.is_gt(),
        NumericOperator::Lt => order.is_lt(),
    }
}

/// How the integer `left` starts with compares to the one `right` starts with (`compareIntegers`, `coraza
/// v3.9.0:internal/operators/compare_integers.go:17-38`). Two sides saturated at the same bound are ordered by their
/// digits; any other two with the same value have the same digits.
fn order(left: &[u8], right: &[u8]) -> Ordering {
    let (left, left_digits) = leading_integer(left);
    let (right, right_digits) = leading_integer(right);
    left.cmp(&right).then_with(|| {
        let by_digits = left_digits
            .len()
            .cmp(&right_digits.len())
            .then_with(|| left_digits.cmp(right_digits));
        if left.is_negative() {
            by_digits.reverse()
        } else {
            by_digits
        }
    })
}

/// The integer C's `atoi` reads at the start of `text`, saturated at the `i64` bound on the side of its sign, and its
/// digits without leading zeros (`atoi` and `integerDigits`, `coraza v3.9.0:internal/operators/atoi.go:11-36`,
/// `compare_integers.go:42-57`): blanks (space, `\t` to `\r`) skipped, one sign, then digits up to the first other
/// byte; no digit reads 0.
fn leading_integer(text: &[u8]) -> (i64, &[u8]) {
    let start = text
        .iter()
        .position(|&byte| byte != b' ' && !(b'\t'..=b'\r').contains(&byte))
        .unwrap_or(text.len());
    let text = text.get(start..).unwrap_or_default();
    let (negative, text) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, text),
    };
    let zeros = text.iter().take_while(|&&byte| byte == b'0').count();
    let text = text.get(zeros..).unwrap_or_default();
    let length = text.iter().take_while(|byte| byte.is_ascii_digit()).count();
    let digits = text.get(..length).unwrap_or_default();
    let value = digits.iter().try_fold(0_i64, |n, &digit| {
        let digit = i64::from(char::from(digit).to_digit(10)?);
        if negative {
            n.checked_mul(10)?.checked_sub(digit)
        } else {
            n.checked_mul(10)?.checked_add(digit)
        }
    });
    let bound = if negative { i64::MIN } else { i64::MAX };
    (value.unwrap_or(bound), digits)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every row was produced by Go 1.26.1: `v, err := strconv.Atoi(s)`.
    #[test]
    fn atoi_matches_go() {
        let rows: [(&str, Result<i64, AtoiError>); 22] = [
            ("1", Ok(1)),
            ("01", Ok(1)),
            ("+5", Ok(5)),
            ("-5", Ok(-5)),
            ("00000000000000000000000001", Ok(1)),
            ("9223372036854775807", Ok(i64::MAX)),
            ("-9223372036854775808", Ok(i64::MIN)),
            ("", Err(AtoiError::Syntax)),
            ("a", Err(AtoiError::Syntax)),
            ("+", Err(AtoiError::Syntax)),
            ("-", Err(AtoiError::Syntax)),
            (" 1", Err(AtoiError::Syntax)),
            ("1 ", Err(AtoiError::Syntax)),
            ("1.0", Err(AtoiError::Syntax)),
            ("1_0", Err(AtoiError::Syntax)),
            ("0x10", Err(AtoiError::Syntax)),
            ("12abc", Err(AtoiError::Syntax)),
            ("1e3", Err(AtoiError::Syntax)),
            ("--1", Err(AtoiError::Syntax)),
            ("+-1", Err(AtoiError::Syntax)),
            ("٣", Err(AtoiError::Syntax)),
            ("9223372036854775807x", Err(AtoiError::Syntax)),
        ];
        for (text, want) in rows {
            assert_eq!(atoi(text.as_bytes()), want, "{text:?}");
        }
    }

    #[test]
    fn atoi_range_errors_carry_the_bound() {
        let rows = [
            ("9223372036854775808", i64::MAX),
            ("99999999999999999999", i64::MAX),
            ("+99999999999999999999", i64::MAX),
            ("-9223372036854775809", i64::MIN),
            ("-99999999999999999999", i64::MIN),
        ];
        for (text, bound) in rows {
            assert_eq!(
                atoi(text.as_bytes()),
                Err(AtoiError::Range(bound)),
                "{text:?}"
            );
        }
    }

    /// Go reads the digits before it looks at the rest: the `u64` overflow comes first, or it does not.
    #[test]
    fn atoi_overflow_beats_a_later_bad_byte_as_in_go() {
        assert_eq!(
            atoi(b"99999999999999999999x"),
            Err(AtoiError::Range(i64::MAX))
        );
        assert_eq!(atoi(b"9223372036854775808x"), Err(AtoiError::Syntax));
        assert_eq!(atoi(b"x99999999999999999999"), Err(AtoiError::Syntax));
    }

    #[test]
    fn lenient_reads_garbage_as_zero_and_overflow_as_the_bound() {
        assert_eq!(atoi_lenient(b"a"), 0);
        assert_eq!(atoi_lenient(b""), 0);
        assert_eq!(atoi_lenient(b"1.0"), 0);
        assert_eq!(atoi_lenient(b"99999999999999999999"), i64::MAX);
        assert_eq!(atoi_lenient(b"-99999999999999999999"), i64::MIN);
    }

    /// The `SpiderLabs` rows of `coraza v3.9.0:internal/operators/testdata/{eq,ge,gt,lt}.json`: (value, operand).
    /// `@le` is outside the CRS profile and not run.
    #[test]
    fn coraza_testdata() {
        type Rows = [(&'static str, &'static str, bool); 12];
        let eq: Rows = [
            ("", "0", true),
            ("", "5", false),
            ("0", "xxx", true),
            ("5", "xxx", false),
            ("-1", "xxx", false),
            ("xxx", "0", true),
            ("xxx", "5", false),
            ("-5", "0", false),
            ("0", "0", true),
            ("5", "0", false),
            ("0", "5", false),
            ("5", "5", true),
        ];
        let ge: Rows = [
            ("", "0", true),
            ("", "5", false),
            ("5", "xxx", true),
            ("-1", "xxx", false),
            ("xxx", "0", true),
            ("xxx", "5", false),
            ("-5", "0", false),
            ("0", "0", true),
            ("5", "0", true),
            ("0", "5", false),
            ("5", "5", true),
            ("10", "5", true),
        ];
        let gt: Rows = [
            ("", "0", false),
            ("", "5", false),
            ("5", "xxx", true),
            ("-1", "xxx", false),
            ("xxx", "-1", true),
            ("xxx", "5", false),
            ("-5", "0", false),
            ("0", "0", false),
            ("5", "0", true),
            ("0", "5", false),
            ("5", "5", false),
            ("10", "5", true),
        ];
        let lt: Rows = [
            ("", "0", false),
            ("", "5", true),
            ("5", "xxx", false),
            ("-1", "xxx", true),
            ("xxx", "-1", false),
            ("xxx", "5", true),
            ("-5", "0", true),
            ("0", "0", false),
            ("5", "0", false),
            ("0", "5", true),
            ("5", "5", false),
            ("10", "5", false),
        ];
        for (operator, rows) in [
            (NumericOperator::Eq, eq),
            (NumericOperator::Ge, ge),
            (NumericOperator::Gt, gt),
            (NumericOperator::Lt, lt),
        ] {
            for (value, operand, want) in rows {
                assert_eq!(
                    compare(operator, value.as_bytes(), operand.as_bytes()),
                    want,
                    "{operator:?} {value:?} {operand:?}"
                );
            }
        }
    }

    /// `coraza v3.9.0:internal/operators/eq_test.go:12-53`: operand `a` equals 0, so `a`, `b` and `0` match it.
    #[test]
    fn eq_coraza_cases() {
        let eq = |operand: &str, value: &str| {
            compare(NumericOperator::Eq, value.as_bytes(), operand.as_bytes())
        };
        assert!(eq("a", "a"));
        assert!(eq("a", "b"));
        assert!(eq("a", "0"));
        assert!(!eq("a", "1"));
        assert!(eq("1", "1"));
        assert!(eq("1", "01"));
        assert!(eq("1", "1.0"));
    }

    /// `coraza v3.9.0:internal/operators/numeric_prefix_test.go:12-55`, its `@le` rows left out: (operator, operand,
    /// value, expected).
    #[test]
    fn the_leading_number_counts() {
        let rows = [
            (NumericOperator::Gt, "100", "5000", true),
            (NumericOperator::Gt, "100", "5000abc", true),
            (NumericOperator::Gt, "100", " 5000", true),
            (NumericOperator::Gt, "100", "\t5000", true),
            (NumericOperator::Gt, "100", "5000 ", true),
            (NumericOperator::Gt, "100", "5000.0", true),
            (NumericOperator::Gt, "100", "5000\0", true),
            (NumericOperator::Gt, "100", "+5000", true),
            (NumericOperator::Gt, "100", "-5000", false),
            (NumericOperator::Gt, "100", "abc5000", false),
            (NumericOperator::Gt, "100", "", false),
            (NumericOperator::Gt, "100", "99999999999999999999999", true),
            (NumericOperator::Ge, "100", "100x", true),
            (NumericOperator::Ge, "100", "99x", false),
            (NumericOperator::Lt, "100", "5000abc", false),
            (NumericOperator::Lt, "100", "50abc", true),
            (NumericOperator::Eq, "5000", "5000abc", true),
            (NumericOperator::Eq, "5000", " 5000", true),
            (NumericOperator::Eq, "5000", "5000.0", true),
            (NumericOperator::Eq, "5000", "5001abc", false),
            (NumericOperator::Eq, "0", "abc", true),
            (NumericOperator::Eq, "1", "1.0", true),
            // `\v` is a blank to C's `isspace`, as `\t` to `\r` are; Rust's `trim_ascii_start` leaves it.
            (NumericOperator::Eq, "7", "\x0b\r\n 7", true),
            (NumericOperator::Eq, "7", "\x0e7", false),
            (NumericOperator::Eq, "7", "\x087", false),
        ];
        for (operator, operand, value, want) in rows {
            assert_eq!(
                compare(operator, value.as_bytes(), operand.as_bytes()),
                want,
                "{operator:?} {operand:?} {value:?}"
            );
        }
    }

    /// `coraza v3.9.0:internal/operators/compare_integers_test.go:8-42`: two sides beyond the `i64` range are
    /// ordered by their digits. (left, right, order).
    #[test]
    fn order_matches_coraza_compare_integers() {
        let rows = [
            ("1", "2", Ordering::Less),
            ("2", "1", Ordering::Greater),
            ("5", "5", Ordering::Equal),
            ("abc", "0", Ordering::Equal),
            ("-3", "2", Ordering::Less),
            (
                "9223372036854775807",
                "9223372036854775807",
                Ordering::Equal,
            ),
            (
                "9223372036854775808",
                "9223372036854775807",
                Ordering::Greater,
            ),
            ("9223372036854775807", "9223372036854775808", Ordering::Less),
            (
                "20000000000000000000",
                "10000000000000000000",
                Ordering::Greater,
            ),
            (
                "10000000000000000000",
                "20000000000000000000",
                Ordering::Less,
            ),
            (
                "10000000000000000000",
                "10000000000000000000",
                Ordering::Equal,
            ),
            (
                "010000000000000000000",
                "10000000000000000000",
                Ordering::Equal,
            ),
            (
                "+20000000000000000000",
                "10000000000000000000",
                Ordering::Greater,
            ),
            (
                "1000000000000000000000000",
                "99999999999999999999",
                Ordering::Greater,
            ),
            (
                "-9223372036854775808",
                "-9223372036854775808",
                Ordering::Equal,
            ),
            (
                "-9223372036854775809",
                "-9223372036854775808",
                Ordering::Less,
            ),
            (
                "-20000000000000000000",
                "-10000000000000000000",
                Ordering::Less,
            ),
            (
                "-10000000000000000000",
                "-20000000000000000000",
                Ordering::Greater,
            ),
            ("-20000000000000000000", "5", Ordering::Less),
            (
                "99999999999999999999x",
                "9223372036854775807",
                Ordering::Greater,
            ),
        ];
        for (left, right, want) in rows {
            assert_eq!(
                order(left.as_bytes(), right.as_bytes()),
                want,
                "{left:?} {right:?}"
            );
        }
    }

    /// The value is the left side (`coraza v3.9.0:internal/operators/ge.go:48-51`, `gt.go:48-51`, `lt.go:48-51`).
    #[test]
    fn ordering_puts_the_value_on_the_left() {
        let run = |operator, value: &str, operand: &str| {
            compare(operator, value.as_bytes(), operand.as_bytes())
        };
        assert!(run(NumericOperator::Gt, "6", "5"));
        assert!(!run(NumericOperator::Gt, "5", "5"));
        assert!(run(NumericOperator::Ge, "5", "5"));
        assert!(!run(NumericOperator::Ge, "4", "5"));
        assert!(run(NumericOperator::Lt, "4", "5"));
        assert!(!run(NumericOperator::Lt, "5", "5"));
        assert!(run(NumericOperator::Lt, "-1", "0"));
    }

    /// Text that is not a number is 0 on either side: `@lt 5` matches `abc`, `@gt 0` does not.
    #[test]
    fn non_numeric_sides_are_zero() {
        let run = |operator, value: &str, operand: &str| {
            compare(operator, value.as_bytes(), operand.as_bytes())
        };
        assert!(run(NumericOperator::Lt, "abc", "5"));
        assert!(!run(NumericOperator::Gt, "abc", "0"));
        assert!(run(NumericOperator::Ge, "", "0"));
        assert!(run(NumericOperator::Gt, "1", "abc"));
        assert!(!run(
            NumericOperator::Eq,
            "99999999999999999999",
            "9223372036854775807"
        ));
    }

    /// `coraza v3.9.0:internal/actions/setvar_nonint_current_test.go`, `testing/engine/setvar_relative.go` and the
    /// branches of `setvar.go:225-279`.
    #[test]
    fn relative_change_follows_coraza() {
        let max = i64::MAX.to_string();
        let rows: [(&str, &str, bool, Option<i64>); 15] = [
            ("0.1", "5", false, Some(5)),
            ("0.1", "5", true, Some(-5)),
            ("abc", "2", false, Some(2)),
            ("3", "5", false, Some(8)),
            ("3", "5", true, Some(-2)),
            ("", "", false, Some(0)),
            ("5", "x", false, Some(5)),
            ("5", "tx.a", false, None),
            ("5", &max, false, Some(i64::MAX)),
            ("5", "99999999999999999999", false, Some(i64::MAX)),
            ("5", "-99999999999999999999", true, Some(i64::MAX)),
            ("-1", "-9223372036854775808", true, Some(i64::MAX - 1)),
            ("99999999999999999999", "1", false, Some(1)),
            ("-5", "-3", true, Some(-2)),
            ("+7", "1", false, Some(8)),
        ];
        for (current, operand, subtracts, want) in rows {
            assert_eq!(
                relative_change(current.as_bytes(), operand.as_bytes(), subtracts),
                want,
                "{current:?} {operand:?} {subtracts}"
            );
        }
    }
}
