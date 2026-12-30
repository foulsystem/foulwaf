// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The schedule and the thread, on a scripted LAPI and a clock of the test (D28).

use std::cell::{Cell, RefCell};
use std::net::IpAddr;
use std::rc::Rc;

use foulwaf_address::{Cidr, MinPrefix};

use super::*;
use crate::Error;
use crate::client::tests::{Then, serve, sized};
use crate::store::tests::BEFORE_PANIC;
use crate::stream::tests::read;

/// Long enough for a loaded machine: only a test that fails waits for it.
const WAIT: Duration = Duration::from_secs(60);

const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;

/// The answer whose bans are `(id, n, milliseconds left)`, of 192.0.2.n, and whose deletions are `deleted`.
fn answer(new: &[(u64, u8, u64)], deleted: &[u64]) -> Answer {
    let new: Vec<_> = new
        .iter()
        .map(|(id, n, left)| {
            format!(
                r#"{{"id":{id},"type":"ban","scope":"Ip","value":"192.0.2.{n}","duration":"{left}ms"}}"#
            )
        })
        .collect();
    let deleted: Vec<_> = deleted
        .iter()
        .map(|id| format!(r#"{{"id":{id}}}"#))
        .collect();
    read(&format!(
        r#"{{"new": [{}], "deleted": [{}]}}"#,
        new.join(","),
        deleted.join(",")
    ))
}

/// The `n` of the addresses 192.0.2.n, n from 0 to 9, that `bans` holds.
fn banned(bans: &Store) -> String {
    let set = bans.addresses();
    (0..10)
        .filter(|n| set.contains(IpAddr::from([192, 0, 2, *n])))
        .map(|n| n.to_string())
        .collect()
}

/// `event` as a line.
fn line(event: &Event<'_>) -> String {
    match event {
        Event::Pulling => "pulling".to_owned(),
        Event::Changed { changes, bans } => format!(
            "+{} -{} x{} [{}]",
            changes.new,
            changes.deleted,
            changes.expired,
            banned(bans)
        ),
        Event::Pulled { failures, .. } => format!("ok after {failures}"),
        Event::Failed {
            failure,
            failures,
            retry_in,
            ..
        } => format!("{} {failures}, {}s", failure.label(), retry_in.as_secs()),
    }
}

/// A pull every `interval`, in milliseconds, and a startup one every hour.
fn hourly(interval: u64) -> Pace {
    Pace {
        interval: Duration::from_millis(interval),
        full_interval: Duration::from_hours(1),
    }
}

/// What a thread that pulls every `interval` does until `end`, each line after its time; all times in milliseconds.
/// `lapi` answers a pull, at the time of the clock it is given, which it may move; it panics for [`Failure::Panic`]. Each
/// pull is told before it begins, and then as it was.
fn play(
    interval: u64,
    end: u64,
    lapi: impl FnMut(Kind, &Cell<u64>) -> Result<Answer, Failure>,
) -> Vec<String> {
    let pace = hourly(interval);
    follow(Store::default(), Instant::now(), 0, pace, end, lapi).0
}

/// As [`play`], for a thread that has the bans of `store` when it begins with this LAPI, `from` after `start`. Gives its
/// bans too.
fn follow(
    store: Store,
    start: Instant,
    from: u64,
    pace: Pace,
    end: u64,
    mut lapi: impl FnMut(Kind, &Cell<u64>) -> Result<Answer, Failure>,
) -> (Vec<String>, Store) {
    let time = Rc::new(Cell::new(from));
    let lines = Rc::new(RefCell::new(Vec::new()));
    let write = |text: String| lines.borrow_mut().push(format!("{}: {text}", time.get()));
    let begun = Cell::new(0);
    let (made, told) = (RefCell::new(Vec::new()), RefCell::new(Vec::new()));
    let pull = |kind| {
        write(format!("{kind:?}"));
        let started = time.get();
        let answer = lapi(kind, &time);
        let panics = matches!(answer, Err(Failure::Panic));
        let bytes = if panics { 0 } else { begun.get() };
        made.borrow_mut().push(Pull {
            kind,
            bytes,
            took: Duration::from_millis(time.get() - started),
        });
        assert!(!panics, "a panic of the test");
        Pulled { bytes, answer }
    };
    let tell = |event: Event<'_>| {
        match &event {
            Event::Pulling => return begun.set(begun.get() + 1),
            Event::Pulled { pull, .. } => told.borrow_mut().push(*pull),
            Event::Failed { pull, .. } => told.borrow_mut().extend(*pull),
            Event::Changed { .. } => {}
        }
        write(line(&event));
    };
    let clock = || start + Duration::from_millis(time.get());
    let (_alive, orders) = mpsc::channel();
    let mut state = State::new(store, pull, Schedule::new(pace, RETRY, clock()), tell);
    for _ in 0..10_000 {
        let next = state.next(clock()).duration_since(start).as_millis();
        let next = u64::try_from(next).unwrap();
        if next > end {
            let store = state.store;
            return (lines.take(), store);
        }
        time.set(time.get().max(next));
        assert!(matches!(
            state.step(&clock, &orders),
            Err(TryRecvError::Empty)
        ));
        assert_eq!(told, made);
        assert_eq!(begun.get(), made.borrow().len() as u64);
    }
    panic!("the thread never waits");
}

/// The times and the kinds of the pulls among `lines`.
fn pulls(lines: &[String]) -> Vec<(u64, Kind)> {
    lines
        .iter()
        .filter_map(|line| {
            let (time, text) = line.split_once(": ").unwrap();
            let kind = match text {
                "Startup" => Kind::Startup,
                "Delta" => Kind::Delta,
                _ => return None,
            };
            Some((time.parse().unwrap(), kind))
        })
        .collect()
}

/// The times of the startup pulls among `lines`.
fn startups(lines: &[String]) -> Vec<u64> {
    let of_startup = |(time, kind)| (kind == Kind::Startup).then_some(time);
    pulls(lines).into_iter().filter_map(of_startup).collect()
}

#[test]
fn a_startup_pull_is_followed_by_deltas_and_a_change_alone_is_handed_over() {
    let lines = play(10_000, 40_000, |kind, time| {
        Ok(match (kind, time.get()) {
            (Kind::Startup, _) => answer(&[(1, 1, HOUR), (2, 2, HOUR)], &[]),
            (Kind::Delta, 20_000) => answer(&[(3, 3, HOUR)], &[1]),
            // The time left alone is new, and an id that is not held.
            (Kind::Delta, 30_000) => answer(&[(2, 2, 2 * HOUR)], &[7]),
            (Kind::Delta, _) => answer(&[], &[]),
        })
    });
    assert_eq!(
        lines,
        [
            "0: Startup",
            "0: +2 -0 x0 [12]",
            "0: ok after 0",
            "10000: Delta",
            "10000: ok after 0",
            "20000: Delta",
            "20000: +1 -1 x0 [23]",
            "20000: ok after 0",
            "30000: Delta",
            "30000: ok after 0",
            "40000: Delta",
            "40000: ok after 0",
        ]
    );
}

#[test]
fn the_first_answer_is_handed_over_even_when_it_is_empty() {
    let lines = play(10_000, 20_000, |_, time| match time.get() {
        0 => Err(Failure::Status(500)),
        _ => Ok(answer(&[], &[])),
    });
    assert_eq!(
        lines,
        [
            "0: Startup",
            "0: status 1, 10s",
            "10000: Startup",
            "10000: +0 -0 x0 []",
            "10000: ok after 1",
            "20000: Delta",
            "20000: ok after 0",
        ]
    );
}

#[test]
fn a_startup_pull_comes_an_hour_after_the_end_of_the_last() {
    // One that lasts 5 s, and an interval that does not divide the hour.
    let lines = play(7000, 2 * HOUR + 20_000, |kind, time| {
        if kind == Kind::Startup {
            time.set(time.get() + 5000);
        }
        Ok(answer(&[], &[]))
    });
    assert_eq!(startups(&lines), [0, HOUR + 5000, 2 * HOUR + 10_000]);
    let around: Vec<_> = pulls(&lines)
        .into_iter()
        .filter(|(time, _)| (HOUR..HOUR + 20_000).contains(time))
        .collect();
    assert_eq!(
        around,
        [
            (HOUR + 3000, Kind::Delta),
            (HOUR + 5000, Kind::Startup),
            (HOUR + 17_000, Kind::Delta)
        ]
    );
    // An interval over the hour does not delay it, nor one that no clock reaches the end of.
    for interval in [5 * HOUR, u64::MAX] {
        let lines = play(interval, 2 * HOUR, |_, _| Ok(answer(&[], &[])));
        assert_eq!(
            pulls(&lines),
            [0, HOUR, 2 * HOUR].map(|time| (time, Kind::Startup))
        );
    }
}

#[test]
fn the_time_between_two_startup_pulls_is_the_caller_s() {
    let startups_of = |interval, full| {
        let pace = Pace {
            interval: Duration::from_millis(interval),
            full_interval: Duration::from_millis(full),
        };
        let none = |_, _: &Cell<u64>| Ok(answer(&[], &[]));
        let store = Store::default();
        let (lines, _) = follow(store, Instant::now(), 0, pace, 3 * full, none);
        (startups(&lines), pulls(&lines).len())
    };
    let minute = [0, MINUTE, 2 * MINUTE, 3 * MINUTE].to_vec();
    assert_eq!(startups_of(10_000, MINUTE), (minute.clone(), 19));
    // As long as the interval: no delta.
    assert_eq!(startups_of(MINUTE, MINUTE), (minute, 4));
    let day = [0, 24 * HOUR, 48 * HOUR, 72 * HOUR].to_vec();
    assert_eq!(startups_of(HOUR, 24 * HOUR), (day, 73));
}

#[test]
fn an_hourly_pull_that_fails_is_tried_again_and_the_hour_starts_at_the_one_that_succeeds() {
    let lines = play(10_000, 3 * HOUR, |_, time| {
        if (HOUR..HOUR + 2 * MINUTE).contains(&time.get()) {
            return Err(Failure::Status(500));
        }
        Ok(answer(&[], &[]))
    });
    assert_eq!(
        startups(&lines),
        [
            0,
            HOUR,
            HOUR + 10_000,
            HOUR + 70_000,
            HOUR + 130_000,
            2 * HOUR + 130_000
        ]
    );
}

#[test]
fn a_lapi_that_never_answers_is_tried_every_10_s_for_a_minute_then_as_after_a_success() {
    let lines = play(10_000, 3 * MINUTE, |_, _| Err(Failure::Status(403)));
    assert_eq!(
        lines,
        [
            "0: Startup",
            "0: status 1, 10s",
            "10000: Startup",
            "10000: status 2, 10s",
            "20000: Startup",
            "20000: status 3, 10s",
            "30000: Startup",
            "30000: status 4, 10s",
            "40000: Startup",
            "40000: status 5, 10s",
            "50000: Startup",
            "50000: status 6, 10s",
            "60000: Startup",
            "60000: status 7, 10s",
            "70000: Startup",
            "70000: status 8, 60s",
            "130000: Startup",
            "130000: status 9, 60s",
        ]
    );
    // The minute is of time, and not of six pulls: the delays count from the end of a pull.
    let slow = play(10_000, 3 * MINUTE, |_, time| {
        time.set(time.get() + 25_000);
        Err(Failure::Transport("too slow"))
    });
    assert_eq!(startups(&slow), [0, 35_000, 70_000, 155_000]);
}

#[test]
fn a_pull_that_fails_after_a_success_is_tried_after_the_interval_then_every_minute() {
    let once = |_, time: &Cell<u64>| match time.get() {
        0 => Ok(answer(&[], &[])),
        _ => Err(Failure::Io(io::ErrorKind::ConnectionRefused)),
    };
    let lines = play(10_000, 3 * MINUTE, once);
    let failed: Vec<_> = lines
        .iter()
        .filter(|line| line.contains("transport"))
        .collect();
    assert_eq!(
        failed,
        [
            "10000: transport 1, 10s",
            "20000: transport 2, 60s",
            "80000: transport 3, 60s",
            "140000: transport 4, 60s",
        ]
    );
    // A long interval does not make the first delay longer than the second.
    assert_eq!(
        startups(&play(HOUR, HOUR + 2 * MINUTE, once)),
        [0, 60, 61, 62].map(|minutes| minutes * MINUTE)
    );
    assert_eq!(pulls(&lines)[1], (10_000, Kind::Delta));
    assert!(
        pulls(&lines)[2..]
            .iter()
            .all(|pull| pull.1 == Kind::Startup)
    );
}

#[test]
fn threads_retry_at_different_times_within_the_minute() {
    let drawn: Vec<_> = (0..100).map(|_| retry()).collect();
    let bounds = Duration::from_secs(45)..=RETRY;
    assert!(drawn.iter().all(|delay| bounds.contains(delay)));
    assert!(drawn.iter().any(|delay| *delay != drawn[0]));
}

#[test]
fn deltas_resume_after_a_success_and_the_delays_start_again() {
    let lines = play(10_000, 12 * MINUTE, |_, time| match time.get() {
        10_000 | 320_000 => Err(Failure::Status(500)),
        _ => Ok(answer(&[], &[])),
    });
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.contains("status"))
            .collect::<Vec<_>>(),
        ["10000: status 1, 10s", "320000: status 1, 10s"]
    );
    assert_eq!(startups(&lines), [0, 20_000, 330_000]);
    assert_eq!(
        lines
            .iter()
            .filter(|line| line.ends_with("ok after 1"))
            .count(),
        2
    );
}

#[test]
fn a_failure_keeps_the_bans() {
    let full = || {
        let range = Cidr::parse("192.0.2.9").unwrap();
        let bans = (10..=crate::MAX_DECISIONS as u64 + 10)
            .map(|id| crate::stream::Ban {
                id,
                range,
                left: Duration::from_hours(1),
                origin: "".into(),
            })
            .collect();
        Answer {
            bans,
            ..Answer::default()
        }
    };
    for (label, fail) in [
        (
            "parse",
            &(|| Err(Failure::Answer(Error::Cut))) as &dyn Fn() -> _,
        ),
        ("too_large", &|| Ok(full())),
        ("panic", &|| Err(Failure::Panic)),
    ] {
        let lines = play(10_000, 20_000, |_, time| match time.get() {
            10_000 => fail(),
            0 => Ok(answer(&[(1, 1, HOUR)], &[])),
            // What the failed pull missed.
            _ => Ok(answer(&[(1, 1, HOUR), (2, 2, HOUR)], &[])),
        });
        assert_eq!(
            lines,
            [
                "0: Startup",
                "0: +1 -0 x0 [1]",
                "0: ok after 0",
                "10000: Delta",
                &format!("10000: {label} 1, 10s"),
                "20000: Startup",
                "20000: +1 -0 x0 [12]",
                "20000: ok after 1",
            ]
        );
    }
}

#[test]
fn bans_end_by_themselves_while_the_lapi_is_away_and_at_most_once_a_second() {
    let lines = play(10_000, 100_000, |_, time| match time.get() {
        0 => Ok(answer(
            &[
                (1, 1, 5000),
                (2, 2, 60_000),
                (3, 3, 60_400),
                (4, 4, 60_900),
                (5, 5, 90_000),
                (6, 6, HOUR),
            ],
            &[],
        )),
        _ => Err(Failure::Status(500)),
    });
    assert_eq!(
        lines[3..],
        [
            // Between two pulls.
            "5000: +0 -0 x1 [23456]",
            "10000: Delta",
            "10000: status 1, 10s",
            "20000: Startup",
            "20000: status 2, 60s",
            "60000: +0 -0 x1 [3456]",
            "61000: +0 -0 x2 [56]",
            "80000: Startup",
            "80000: status 3, 60s",
            "90000: +0 -0 x1 [6]",
        ]
    );
}

/// A reload that names another LAPI, or another key.
#[test]
fn the_bans_of_a_client_stay_until_the_first_answer_of_the_next_and_end_at_their_time() {
    let start = Instant::now();
    for (first, told) in [
        (answer(&[(1, 5, HOUR)], &[]), "+1 -1 x0 [5]"),
        (answer(&[], &[]), "+0 -1 x0 []"),
        // The same bans: it was told of them when one ended.
        (answer(&[(2, 2, HOUR)], &[]), ""),
    ] {
        let bans = [(1, 1, 30_000), (2, 2, HOUR)];
        let (_, store) = follow(
            Store::default(),
            start,
            0,
            hourly(10_000),
            15_000,
            |kind, _| {
                Ok(match kind {
                    Kind::Startup => answer(&bans, &[]),
                    Kind::Delta => answer(&[], &[]),
                })
            },
        );
        let mut first = Some(first);
        let (lines, _) = follow(store, start, 17_000, hourly(5000), 42_000, |_, time| {
            if time.get() < 37_000 {
                return Err(Failure::Status(403));
            }
            Ok(first.take().unwrap_or_default())
        });
        let mut expected = vec![
            // At once, and as at a start.
            "17000: Startup".to_owned(),
            "17000: status 1, 10s".to_owned(),
            "27000: Startup".to_owned(),
            "27000: status 2, 10s".to_owned(),
            "30000: +0 -0 x1 [2]".to_owned(),
            "37000: Startup".to_owned(),
        ];
        if !told.is_empty() {
            expected.push(format!("37000: {told}"));
        }
        expected
            .extend(["37000: ok after 2", "42000: Delta", "42000: ok after 0"].map(str::to_owned));
        assert_eq!(lines, expected);
    }
}

/// A pull that a reload overtakes can outlast a ban, and the first of the next client comes right after it.
#[test]
fn the_bans_that_ended_before_a_pull_was_due_end_before_it_and_do_not_put_it_off() {
    let start = Instant::now();
    // One ends each second, and the clock moves by one each time it is read.
    let bans: Vec<_> = (1..=100).map(|id| (id, 1, id * 1000)).collect();
    let mut store = Store::default();
    store.replace(answer(&bans, &[]), start);
    let seconds = Cell::new(20);
    let clock = || {
        seconds.set(seconds.get() + 1);
        start + Duration::from_secs(seconds.get())
    };
    let told = RefCell::new(Vec::new());
    let mut state = State::new(
        store,
        |_| Pulled {
            bytes: 0,
            answer: Err(Failure::Status(500)),
        },
        Schedule::new(hourly(10_000), RETRY, start + Duration::from_secs(20)),
        |event: Event<'_>| told.borrow_mut().push(line(&event)),
    );
    let (_alive, orders) = mpsc::channel();
    for _ in 0..2 {
        let _ = state.step(&clock, &orders);
    }
    drop(state);
    assert_eq!(
        told.into_inner(),
        ["+0 -0 x22 [1]", "pulling", "status 1, 10s"]
    );
}

/// Each renewal of a blocklist gives its addresses new ids and names none of the old ones as deleted
/// (`docs/research/crowdsec.md` § The cursor).
#[test]
fn the_hourly_pull_ends_the_bans_that_the_lapi_removed_without_a_word() {
    const DAY: u64 = 24 * HOUR;
    let lines = play(30 * MINUTE, HOUR, |kind, time| {
        Ok(match (kind, time.get()) {
            (Kind::Startup, 0) => answer(&[(1, 1, DAY), (2, 2, DAY)], &[]),
            // The list is renewed without 192.0.2.2.
            _ => answer(&[(3, 1, DAY)], &[]),
        })
    });
    assert_eq!(
        lines,
        [
            "0: Startup",
            "0: +2 -0 x0 [12]",
            "0: ok after 0",
            "1800000: Delta",
            "1800000: +1 -0 x0 [12]",
            "1800000: ok after 0",
            "3600000: Startup",
            "3600000: +0 -2 x0 [1]",
            "3600000: ok after 0",
        ]
    );
}

#[test]
fn a_ban_lasts_from_the_end_of_its_pull() {
    let lines = play(10_000, 20_000, |kind, time| {
        time.set(time.get() + 3000);
        Ok(match kind {
            Kind::Startup => answer(&[(1, 1, 5000)], &[]),
            Kind::Delta => answer(&[(2, 2, 5000)], &[]),
        })
    });
    assert_eq!(
        lines,
        [
            "0: Startup",
            "3000: +1 -0 x0 [1]",
            "3000: ok after 0",
            "8000: +0 -0 x1 []",
            "13000: Delta",
            "16000: +1 -0 x0 [2]",
            "16000: ok after 0",
        ]
    );
}

/// What a thread does whose store panics half-way through a pull at 10 s, or through the end of a ban at 5 s.
#[test]
fn a_store_that_panics_is_replaced_and_the_caller_keeps_its_bans_until_the_next_startup_pull() {
    let bans = [(1, 1, 5000), (2, 2, 15_000), (3, 3, HOUR)];
    // Of the delta, a ban is taken, and one of two is not.
    let in_a_pull = play(10_000, 20_000, |_, time| {
        Ok(match time.get() {
            0 => answer(&bans[1..], &[]),
            10_000 => {
                BEFORE_PANIC.set(Some(1));
                answer(&[(4, 4, HOUR), (5, 5, HOUR)], &[2])
            }
            _ => answer(&[(3, 3, HOUR), (4, 4, HOUR), (5, 5, HOUR)], &[]),
        })
    });
    assert_eq!(
        in_a_pull,
        [
            "0: Startup",
            "0: +2 -0 x0 [23]",
            "0: ok after 0",
            "10000: Delta",
            "10000: panic 1, 10s",
            // Nothing is told at 15 s, when a ban is over.
            "20000: Startup",
            "20000: +3 -0 x0 [345]",
            "20000: ok after 1",
        ]
    );
    let between_two = play(10_000, 15_000, |_, time| {
        Ok(match time.get() {
            0 => {
                BEFORE_PANIC.set(Some(bans.len()));
                answer(&bans, &[])
            }
            // Empty as the store is, and told all the same.
            _ => answer(&[], &[]),
        })
    });
    assert_eq!(
        between_two,
        [
            "0: Startup",
            "0: +3 -0 x0 [123]",
            "0: ok after 0",
            "5000: panic 1, 10s",
            "15000: Startup",
            "15000: +0 -0 x0 []",
            "15000: ok after 1",
        ]
    );
}

#[test]
fn bans_the_caller_was_not_told_for_its_panic_are_told_again() {
    let start = Instant::now();
    let told = RefCell::new(Vec::new());
    let (_alive, orders) = mpsc::channel();
    let mut state = State::new(
        Store::default(),
        |kind| Pulled {
            bytes: 0,
            answer: Ok(match kind {
                Kind::Startup => answer(&[(1, 1, HOUR)], &[]),
                Kind::Delta => answer(&[], &[]),
            }),
        },
        Schedule::new(hourly(10_000), RETRY, start),
        |event: Event<'_>| {
            told.borrow_mut().push(line(&event));
            assert!(told.borrow().len() > 2, "a panic of the test");
        },
    );
    for seconds in [0, 10, 20] {
        let _ = state.step(&|| start + Duration::from_secs(seconds), &orders);
    }
    drop(state);
    assert_eq!(
        told.into_inner(),
        [
            "pulling",
            "+1 -0 x0 [1]",
            "ok after 0",
            "pulling",
            "+0 -0 x0 [1]",
            "ok after 0",
            "pulling",
            "ok after 0"
        ]
    );
}

/// The pulls of `pull`, one after the other.
fn order(
    pull: impl FnMut(Kind) -> Pulled + Send + 'static,
    tell: impl FnMut(Event<'_>) + Send + 'static,
) -> Order {
    Order {
        pull: Box::new(pull),
        pace: hourly(0),
        tell: Box::new(tell),
    }
}

/// The events of a thread as lines, and no more once it has ended.
fn listen() -> (impl FnMut(Event<'_>) + Send + 'static, Receiver<String>) {
    let (tell, told) = mpsc::channel();
    let send = move |event: Event<'_>| tell.send(line(&event)).unwrap();
    (send, told)
}

#[test]
fn the_thread_hands_over_the_bans_of_a_lapi_and_ends_when_it_is_dropped_while_it_waits() {
    let body = r#"{"new": [
        {"id":1,"type":"ban","scope":"Ip","value":"192.0.2.1","duration":"4h"},
        {"id":2,"type":"captcha","scope":"Ip","value":"192.0.2.2","duration":"4h"}
    ], "deleted": null}"#;
    let (url, _) = serve(&sized(body), Then::Close);
    let client = Client::new(&url, "key", MinPrefix::default()).unwrap();
    let (tell, told) = mpsc::channel();
    let puller = start().unwrap();
    puller.follow(client, hourly(HOUR), move |event| {
        tell.send(match event {
            Event::Pulled {
                pull,
                ignored,
                bans,
                ..
            } => {
                assert!(pull.took > Duration::ZERO);
                let bans = banned(bans);
                format!("{:?} {} {ignored:?} [{bans}]", pull.kind, pull.bytes)
            }
            other => line(&other),
        })
        .unwrap();
    });
    assert_eq!(told.recv_timeout(WAIT).unwrap(), "pulling");
    assert_eq!(told.recv_timeout(WAIT).unwrap(), "+1 -0 x0 [1]");
    assert_eq!(
        told.recv_timeout(WAIT).unwrap(),
        format!(r#"Startup {} {{("captcha", "Ip"): 1}} [1]"#, body.len())
    );
    drop(puller);
    // The end of the thread drops what it told with; the next pull is an hour away.
    assert_eq!(told.recv_timeout(WAIT), Err(RecvTimeoutError::Disconnected));
}

#[test]
fn a_thread_dropped_during_a_pull_ends_with_it_and_says_nothing_of_it() {
    let (pulling, pulls) = mpsc::channel();
    let (open, gate) = mpsc::channel();
    let (tell, told) = listen();
    let pull = move |_| {
        pulling.send(()).unwrap();
        gate.recv().unwrap();
        Pulled {
            bytes: 0,
            answer: Ok(answer(&[(1, 1, HOUR)], &[])),
        }
    };
    let puller = start().unwrap();
    puller.order(order(pull, tell));
    pulls.recv_timeout(WAIT).unwrap();
    // It does not wait for the pull, which only ends after it.
    drop(puller);
    open.send(()).unwrap();
    assert_eq!(told.recv_timeout(WAIT).unwrap(), "pulling");
    assert_eq!(told.recv_timeout(WAIT), Err(RecvTimeoutError::Disconnected));
    assert_eq!(pulls.try_recv(), Err(TryRecvError::Disconnected));
}

#[test]
fn a_thread_that_follows_nothing_ends_when_it_is_dropped() {
    let (orders, given) = mpsc::channel();
    drop(orders);
    run(&given);
}

/// The old answer would end the bans that the caller holds, and the caller is not told of it.
#[test]
fn an_answer_that_comes_once_another_client_is_followed_changes_nothing() {
    let (pulling, pulls) = mpsc::channel();
    let (open, gate) = mpsc::channel();
    let old = move |_| {
        pulling.send(()).unwrap();
        gate.recv().unwrap()
    };
    let gives = |answer| Pulled {
        bytes: 0,
        answer: Ok(answer),
    };
    let (tell, told) = listen();
    let puller = start().unwrap();
    puller.order(order(old, tell));
    open.send(gives(answer(&[(1, 1, HOUR)], &[]))).unwrap();
    for said in ["pulling", "+1 -0 x0 [1]", "ok after 0", "pulling"] {
        assert_eq!(told.recv_timeout(WAIT).unwrap(), said);
    }
    pulls.recv_timeout(WAIT).unwrap();
    pulls.recv_timeout(WAIT).unwrap();

    let (tell, told_since) = listen();
    puller.order(order(move |_| gives(answer(&[(1, 1, HOUR)], &[])), tell));
    open.send(gives(answer(&[(3, 3, HOUR)], &[1]))).unwrap();
    // The old listener is dropped, and told nothing more.
    assert_eq!(told.recv_timeout(WAIT), Err(RecvTimeoutError::Disconnected));
    // The store held what the caller does.
    for said in ["pulling", "+0 -0 x0 [1]", "ok after 0"] {
        assert_eq!(told_since.recv_timeout(WAIT).unwrap(), said);
    }
}

mod properties {
    use std::collections::{BTreeMap, BTreeSet};

    use proptest::prelude::*;

    use super::*;

    /// The bans and the deletions of an answer, as [`answer`] takes them.
    type Lists = (Vec<(u64, u8, u64)>, Vec<u64>);

    /// What happens in a step of the thread.
    #[derive(Clone, Debug)]
    struct Step {
        /// What answers its pull, if it makes one.
        reply: Result<Lists, Fail>,
        /// The milliseconds of its pull.
        took: u64,
        /// The bans before the store panics.
        store_panics: Option<usize>,
        tell_panics: bool,
    }

    #[derive(Clone, Copy, Debug)]
    enum Fail {
        Status,
        Panic,
    }

    fn step() -> impl Strategy<Value = Step> {
        let left = prop_oneof![1..20_000_u64, 1..2 * HOUR];
        let new = prop::collection::vec((0..6_u64, 0..10_u8, left), 0..6);
        let deleted = prop::collection::vec(0..6_u64, 0..3);
        let reply = prop_oneof![
            6 => (new, deleted).prop_map(Ok),
            1 => Just(Err(Fail::Status)),
            1 => Just(Err(Fail::Panic)),
        ];
        let store_panics = prop::option::weighted(0.2, 0..6_usize);
        (reply, 0..5000_u64, store_panics, prop::bool::weighted(0.1)).prop_map(
            |(reply, took, store_panics, tell_panics)| Step {
                reply,
                took,
                store_panics,
                tell_panics,
            },
        )
    }

    proptest! {
        /// But for the delays of D254: a ban ends up to a second late, or with the pull it ended in, or, when the store
        /// panicked, with the next startup pull that succeeds.
        #[test]
        fn the_caller_was_last_told_the_bans_that_hold(
            steps in prop::collection::vec(step(), 1..40),
            interval in prop::sample::select(vec![1000, 10_000, 40 * MINUTE]),
        ) {
            let start = Instant::now();
            let time = Cell::new(0);
            let clock = || start + Duration::from_millis(time.get());
            let current = RefCell::new(None::<Step>);
            let (pulled, failed) = (Cell::new(None), Cell::new(false));
            // The addresses the caller was last told, and the number of their bans.
            let known = RefCell::new(None);
            let pull = |kind| {
                pulled.set(Some(kind));
                let Step { reply, took, .. } = current.borrow().clone().unwrap();
                time.set(time.get() + took);
                let answer = match reply {
                    Ok((new, deleted)) => Ok(answer(&new, &deleted)),
                    Err(Fail::Status) => Err(Failure::Status(500)),
                    Err(Fail::Panic) => panic!("a panic of the test"),
                };
                Pulled { bytes: 0, answer }
            };
            let tell = |event: Event<'_>| {
                failed.set(matches!(event, Event::Failed { .. }));
                let panics = current.borrow().as_ref().unwrap().tell_panics;
                assert!(!panics, "a panic of the test");
                if let Event::Changed { bans, .. } = event {
                    let count = bans.origins().map(|(_, count)| count).sum::<usize>();
                    known.replace(Some((banned(bans), count)));
                }
            };
            let (_alive, orders) = mpsc::channel();
            let soonest = interval.min(10_000);
            let schedule = Schedule::new(hourly(interval), RETRY, start);
            let mut state = State::new(Store::default(), pull, schedule, tell);

            // The address and the end of each ban, by the answers that were applied.
            let mut bans = BTreeMap::<u64, (u8, u64)>::new();
            // The last pull failed; the store panicked, and no startup pull has succeeded since.
            let (mut retries, mut lost) = (false, false);
            for step in steps {
                let now = time.get();
                let next = state.next(clock()).duration_since(start).as_millis();
                let next = u64::try_from(next).unwrap();
                if lost {
                    prop_assert!(next >= now + soonest);
                } else if let Some(end) = bans.values().map(|ban| ban.1).min() {
                    prop_assert!(next <= end.max(now + 1000));
                }
                time.set(next.max(now));
                let before = known.borrow().clone();
                BEFORE_PANIC.set(step.store_panics);
                current.replace(Some(step.clone()));
                let _ = state.step(&clock, &orders);
                let store_panicked = BEFORE_PANIC.take().is_none() && step.store_panics.is_some();

                let kind = pulled.take();
                prop_assert!(!retries || kind != Some(Kind::Delta));
                prop_assert!(!lost || kind.is_some());
                let fails = store_panicked || kind.is_some() && step.reply.is_err();
                prop_assert_eq!(failed.take(), fails);
                if fails {
                    prop_assert_eq!(&*known.borrow(), &before);
                    retries = true;
                    lost |= store_panicked;
                    continue;
                }
                if let (Some(kind), Ok((new, deleted))) = (kind, step.reply) {
                    (retries, lost) = (false, false);
                    if kind == Kind::Startup {
                        bans.clear();
                    }
                    bans.extend(new.iter().map(|&(id, n, left)| (id, (n, time.get() + left))));
                    bans.retain(|id, _| !deleted.contains(id));
                }
                bans.retain(|_, ban| ban.1 > time.get());
                if !step.tell_panics {
                    let addresses: BTreeSet<_> = bans.values().map(|ban| ban.0).collect();
                    let addresses = addresses.iter().map(u8::to_string).collect::<String>();
                    prop_assert_eq!(&*known.borrow(), &Some((addresses, bans.len())));
                }
            }
        }
    }
}
