// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Go's durations, as the LAPI writes the time a decision has left.
//!
//! Ported from Go 1.27.1 `src/time/format.go:1556-1731` (`ParseDuration`, `leadingInt`, `leadingFraction`), BSD-3-Clause.

#[cfg(test)]
mod tests;

/// The nanoseconds Go's `time.ParseDuration` reads in `text`, `None` where it fails.
///
/// It differs from Go in two places the LAPI never reaches, as it writes whole seconds. A fraction is computed with
/// integers, cut at the nanosecond, where Go uses a `float64`: the two can be 1 ns apart. A sum that wraps around 2⁶⁴ is
/// an error, where Go misses it: `9223372036854775808ns` written twice in a row is 0 for Go.
#[must_use]
pub fn go_duration(text: &str) -> Option<i64> {
    let (negative, mut rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    if rest == "0" {
        return Some(0);
    }
    if rest.is_empty() {
        return None;
    }
    let mut total: u64 = 0;
    while !rest.is_empty() {
        let (whole, after) = digits(rest);
        let (fraction, after) = after.strip_prefix('.').map_or(("", after), digits);
        if whole.is_empty() && fraction.is_empty() {
            return None;
        }
        let end = after.find(|character: char| character == '.' || character.is_ascii_digit());
        let (unit, after) = after.split_at(end.unwrap_or(after.len()));
        let unit = nanoseconds(unit)?;
        let whole = if whole.is_empty() {
            0
        } else {
            whole.parse::<u64>().ok()?
        };
        total = total
            .checked_add(whole.checked_mul(unit)?)?
            .checked_add(part_of(fraction, unit)?)?;
        rest = after;
    }
    if negative {
        0_i64.checked_sub_unsigned(total)
    } else {
        i64::try_from(total).ok()
    }
}

/// The ASCII digits `text` starts with, and the rest.
fn digits(text: &str) -> (&str, &str) {
    let end = text.find(|character: char| !character.is_ascii_digit());
    text.split_at(end.unwrap_or(text.len()))
}

fn nanoseconds(unit: &str) -> Option<u64> {
    Some(match unit {
        "ns" => 1,
        // U+00B5, the micro sign, and U+03BC, the Greek letter.
        "us" | "\u{b5}s" | "\u{3bc}s" => 1_000,
        "ms" => 1_000_000,
        "s" => 1_000_000_000,
        "m" => 60_000_000_000,
        "h" => 3_600_000_000_000,
        _ => return None,
    })
}

/// `unit` times the decimal `fraction`, its digits after the point. The first 18 decide the nanosecond of an hour.
fn part_of(fraction: &str, unit: u64) -> Option<u64> {
    let (value, scale) =
        fraction
            .bytes()
            .take(18)
            .fold((0_u128, 1_u128), |(value, scale), digit| {
                let digit = u128::from(digit.saturating_sub(b'0'));
                let value = value.saturating_mul(10).saturating_add(digit);
                (value, scale.saturating_mul(10))
            });
    let part = value.checked_mul(u128::from(unit))?.checked_div(scale)?;
    u64::try_from(part).ok()
}
