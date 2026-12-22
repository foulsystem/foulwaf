//! Go's `strconv.Atoi`, and the numeric operators built on it.
//!
//! `@eq`, `@ge`, `@gt` and `@lt` read both sides with `Atoi` and throw its error away
//! (`coraza 4e7f9751:internal/operators/eq.go:49-53`, `ge.go:49-53`, `gt.go:49-53`, `lt.go:49-53`). What the value
//! is after an error is therefore part of the behaviour: text that is not a number reads as 0, and a number out of
//! the `i64` range reads as the nearest bound. [`atoi`] reproduces both, checked against go1.26.1.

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

/// `Atoi` with its error thrown away, as the numeric operators read their operands.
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
    let (value, operand) = (atoi_lenient(value), atoi_lenient(operand));
    match operator {
        NumericOperator::Eq => value == operand,
        NumericOperator::Ge => value >= operand,
        NumericOperator::Gt => value > operand,
        NumericOperator::Lt => value < operand,
    }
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

    /// `coraza 4e7f9751:internal/operators/eq_test.go:12-53`: operand `a` equals 0, so `a`, `b` and `0` match it.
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
        assert!(!eq("1", "1.0"));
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
        assert!(run(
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
