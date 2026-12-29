// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Go's own table, and what the LAPI writes (D28).

use super::*;

const SECOND: i64 = 1_000_000_000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;

/// `parseDurationTests` of Go 1.27.1 `src/time/time_test.go`, BSD-3-Clause.
#[test]
fn a_duration_is_read_as_go_reads_it() {
    for (text, nanoseconds) in [
        // simple
        ("0", 0),
        ("5s", 5 * SECOND),
        ("30s", 30 * SECOND),
        ("1478s", 1478 * SECOND),
        // sign
        ("-5s", -5 * SECOND),
        ("+5s", 5 * SECOND),
        ("-0", 0),
        ("+0", 0),
        // decimal
        ("5.0s", 5 * SECOND),
        ("5.6s", 5_600_000_000),
        ("5.s", 5 * SECOND),
        (".5s", SECOND / 2),
        ("1.0s", SECOND),
        ("1.00s", SECOND),
        ("1.004s", 1_004_000_000),
        ("1.0040s", 1_004_000_000),
        ("100.00100s", 100_001_000_000),
        // different units
        ("10ns", 10),
        ("11us", 11_000),
        ("12µs", 12_000),
        ("12μs", 12_000),
        ("13ms", 13_000_000),
        ("14s", 14 * SECOND),
        ("15m", 15 * MINUTE),
        ("16h", 16 * HOUR),
        // composite durations
        ("3h30m", 3 * HOUR + 30 * MINUTE),
        ("10.5s4m", 4 * MINUTE + 10 * SECOND + SECOND / 2),
        ("-2m3.4s", -(2 * MINUTE + 3_400_000_000)),
        (
            "1h2m3s4ms5us6ns",
            HOUR + 2 * MINUTE + 3 * SECOND + 4_005_006,
        ),
        ("39h9m14.425s", 39 * HOUR + 9 * MINUTE + 14_425_000_000),
        // large value
        ("52763797000ns", 52_763_797_000),
        // more than 9 digits after decimal point, see https://golang.org/issue/6617
        ("0.3333333333333333333h", 20 * MINUTE - 1),
        // 9007199254740993 = 1<<53+1 cannot be stored precisely in a float64
        ("9007199254740993ns", (1 << 53) + 1),
        // largest duration that can be represented by int64 in nanoseconds
        ("9223372036854775807ns", i64::MAX),
        ("9223372036854775.807us", i64::MAX),
        ("9223372036s854ms775us807ns", i64::MAX),
        ("-9223372036854775808ns", i64::MIN),
        ("-9223372036854775.808us", i64::MIN),
        ("-9223372036s854ms775us808ns", i64::MIN),
        // huge string; issue 15011.
        ("0.100000000000000000000h", 6 * MINUTE),
        // This value tests the first overflow check in leadingFraction.
        (
            "0.830103483285477580700h",
            49 * MINUTE + 48 * SECOND + 372_539_827,
        ),
    ] {
        assert_eq!(go_duration(text), Some(nanoseconds), "{text}");
    }
}

/// `parseDurationErrorTests` of the same file, and the borders.
#[test]
fn what_go_refuses_is_no_duration() {
    for text in [
        "",
        "3",
        "-",
        "s",
        ".",
        "-.",
        ".s",
        "+.s",
        "1d",
        "\u{85}\u{85}",
        "hello \u{fffd} world",
        "9223372036854775810ns",
        "9223372036854775808ns",
        "-9223372036854775809ns",
        "9223372036854776us",
        "3000000h",
        "9223372036854775.808us",
        "9223372036854ms775us808ns",
        // Not of Go's table.
        "00",
        "--5s",
        "5 s",
        " 5s",
        "5s ",
        "5S",
        "1.2.3s",
        "٣s",
        "1h-3s",
        "99999999999999999999999s",
        "18446744073709551615h",
        // The one Go reads, as 0.
        "9223372036854775808ns9223372036854775808ns",
    ] {
        assert_eq!(go_duration(text), None, "{text}");
    }
}

#[test]
fn a_time_left_is_read_as_the_lapi_writes_it() {
    for (text, nanoseconds) in [
        ("0s", 0),
        ("-3s", -3 * SECOND),
        ("59m59s", 59 * MINUTE + 59 * SECOND),
        ("4h0m0s", 4 * HOUR),
        ("-1h2m3s", -(HOUR + 2 * MINUTE + 3 * SECOND)),
        ("8759h59m58s", 8759 * HOUR + 59 * MINUTE + 58 * SECOND),
    ] {
        assert_eq!(go_duration(text), Some(nanoseconds), "{text}");
    }
}
