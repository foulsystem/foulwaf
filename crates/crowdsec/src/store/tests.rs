// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The bans of recorded pulls, the order inside an answer, the end of a ban, and the store against a naive one (D28).

use std::cell::Cell;
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

use foulwaf_address::MinPrefix;

use super::*;
use crate::stream::tests::read;

thread_local! {
    /// How many more bans the stores of this thread take or end before one panics, half-way through its work.
    pub(crate) static BEFORE_PANIC: Cell<Option<usize>> = const { Cell::new(None) };
}

pub(super) fn may_panic() {
    if let Some(left) = BEFORE_PANIC.take() {
        BEFORE_PANIC.set(Some(left.checked_sub(1).expect("a panic of the test")));
    }
}

/// The answer whose bans are `(id, value, seconds left)`, and whose deletions are `deleted`.
fn answer(new: &[(u64, &str, u32)], deleted: &[u64]) -> Answer {
    let new: Vec<_> = new
        .iter()
        .map(|(id, value, left)| {
            format!(r#"{{"id":{id},"type":"ban","scope":"Ip","value":"{value}","duration":"{left}s","origin":"o{left}"}}"#)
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

fn seconds(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

fn holds(store: &Store, address: &str) -> bool {
    let address: IpAddr = address.parse().expect("a test address");
    store.addresses().contains(address)
}

fn changes(new: usize, deleted: usize, expired: usize) -> Changes {
    Changes {
        new,
        deleted,
        expired,
    }
}

fn origins(store: &Store) -> Vec<(&str, usize)> {
    let mut origins: Vec<_> = store.origins().collect();
    origins.sort_unstable();
    origins
}

#[test]
fn the_recorded_pulls_leave_the_bans_that_still_hold() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    for version in ["v1.7.0", "v1.7.8", "v1.8.0", "v1.8.1", "v1.8.2", "v1.8.3"] {
        let pull = |step: &str| {
            let body = fs::File::open(fixtures.join(version).join(step)).expect("a recorded body");
            Answer::read(body, MinPrefix::default()).expect("an answer")
        };
        let now = Instant::now();
        let mut store = Store::default();
        assert_eq!(
            store.replace(pull("01-startup-empty-nodedup.json"), now),
            Changes::default()
        );
        let mut apply = |answer| store.apply(answer, now).expect("room");
        assert_eq!(
            apply(pull("09-delta-two-origins-nodedup.json")),
            changes(6, 0, 0),
            "{version}"
        );
        assert_eq!(
            apply(pull("10-delta-short-long-nodedup.json")),
            changes(2, 0, 0),
            "{version}"
        );
        assert_eq!(
            apply(pull("11-delta-delete-longest-nodedup.json")),
            changes(0, 1, 0),
            "{version}"
        );
        // The range holds every address of IPv4 the recording bans.
        assert_eq!(apply(answer(&[], &[5])), changes(0, 1, 0), "{version}");
        assert_eq!(
            origins(&store),
            [("cscli", 5), ("cscli-import", 1)],
            "{version}"
        );
        for banned in [
            "192.0.2.3",
            "192.0.2.10",
            "192.0.2.20",
            "2001:db8::1",
            "2001:db8:1::9",
        ] {
            assert!(holds(&store, banned), "{version} {banned}");
        }
        for free in ["192.0.2.1", "192.0.2.2", "192.0.2.30"] {
            assert!(!holds(&store, free), "{version} {free}");
        }

        let startup = store.replace(pull("15-startup-decisions.json"), now);
        // 5 comes back, 9 is not in this pull, which asked for one decision a value.
        assert_eq!(startup, changes(1, 1, 0), "{version}");
        assert_eq!(
            origins(&store),
            [("cscli", 5), ("cscli-import", 1)],
            "{version}"
        );
    }
}

#[test]
fn an_address_is_banned_while_one_of_its_decisions_is() {
    let now = Instant::now();
    let mut store = Store::default();
    let two = answer(&[(1, "192.0.2.1", 60), (2, "192.0.2.1", 90)], &[]);
    assert_eq!(store.apply(two, now).expect("room"), changes(2, 0, 0));
    assert_eq!(
        store.apply(answer(&[], &[2]), now).expect("room"),
        changes(0, 1, 0)
    );
    assert!(holds(&store, "192.0.2.1"));
    assert_eq!(
        store.apply(answer(&[], &[1]), now).expect("room"),
        changes(0, 1, 0)
    );
    assert!(!holds(&store, "192.0.2.1"));
    assert_eq!(origins(&store), []);
}

#[test]
fn an_id_of_both_lists_is_over() {
    let now = Instant::now();
    let mut store = Store::default();
    let both = answer(&[(1, "192.0.2.1", 60)], &[1]);
    assert_eq!(store.apply(both, now).expect("room"), changes(1, 1, 0));
    let both = answer(&[(1, "192.0.2.1", 60)], &[1]);
    store.replace(both, now);
    assert!(!holds(&store, "192.0.2.1"));
}

#[test]
fn the_deletion_of_an_unknown_id_changes_nothing() {
    let now = Instant::now();
    let mut store = Store::default();
    store.replace(answer(&[(1, "192.0.2.1", 60)], &[]), now);
    let unknown = answer(&[], &[2, 0, u64::MAX]);
    assert_eq!(store.apply(unknown, now).expect("room"), Changes::default());
    assert!(holds(&store, "192.0.2.1"));
}

#[test]
fn an_id_that_comes_again_replaces_its_ban() {
    let now = Instant::now();
    let mut store = Store::default();
    let mut apply = |answer| store.apply(answer, now).expect("room");
    apply(answer(&[(1, "192.0.2.1", 60)], &[]));
    // Another time: the addresses stay.
    assert_eq!(
        apply(answer(&[(1, "192.0.2.1", 90)], &[])),
        Changes::default()
    );
    // Another value.
    assert_eq!(
        apply(answer(&[(1, "192.0.2.2", 90)], &[])),
        changes(1, 1, 0)
    );
    assert_eq!(origins(&store), [("o90", 1)]);
    assert!(!holds(&store, "192.0.2.1") && holds(&store, "192.0.2.2"));
    assert_eq!(store.expire(now + seconds(89)), Changes::default());
    // Another type: no ban any more.
    let captcha = read(r#"{"new":[{"id":1,"type":"captcha","scope":"Ip","value":"192.0.2.2"}]}"#);
    assert_eq!(store.apply(captcha, now).expect("room"), changes(0, 1, 0));
    assert!(!holds(&store, "192.0.2.2"));
}

#[test]
fn a_ban_ends_when_its_time_is_over() {
    let now = Instant::now();
    let mut store = Store::default();
    assert_eq!(store.next_expiry(), None);
    store.replace(
        answer(&[(2, "192.0.2.2", 90), (1, "192.0.2.1", 60)], &[]),
        now,
    );
    assert_eq!(store.next_expiry(), Some(now + seconds(60)));
    let before = now + Duration::from_nanos(59_999_999_999);
    assert_eq!(store.expire(before), Changes::default());
    assert!(holds(&store, "192.0.2.1"));

    assert_eq!(store.expire(now + seconds(60)), changes(0, 0, 1));
    assert!(!holds(&store, "192.0.2.1") && holds(&store, "192.0.2.2"));
    assert_eq!(origins(&store), [("o90", 1)]);
    assert_eq!(store.next_expiry(), Some(now + seconds(90)));

    // An answer ends what is over too, and the time it brings counts from its own.
    let later = now + seconds(100);
    let next = store
        .apply(answer(&[(3, "192.0.2.3", 10)], &[]), later)
        .expect("room");
    assert_eq!(next, changes(1, 0, 1));
    assert_eq!(store.next_expiry(), Some(now + seconds(110)));
    assert_eq!(store.expire(now + seconds(110)), changes(0, 0, 1));
    assert_eq!(store.next_expiry(), None);
}

#[test]
fn a_clock_that_goes_back_ends_nothing_and_revives_nothing() {
    let earlier = Instant::now();
    let now = earlier + seconds(500);
    let mut store = Store::default();
    store.replace(
        answer(&[(1, "192.0.2.1", 60), (2, "192.0.2.2", 90)], &[]),
        now,
    );
    store.expire(now + seconds(60));
    assert_eq!(store.expire(earlier), Changes::default());
    assert!(!holds(&store, "192.0.2.1") && holds(&store, "192.0.2.2"));
}

#[test]
fn a_startup_answer_replaces_every_ban() {
    let now = Instant::now();
    let mut store = Store::default();
    store.replace(
        answer(&[(1, "192.0.2.1", 60), (2, "192.0.2.2", 60)], &[]),
        now,
    );
    let startup = answer(&[(2, "192.0.2.2", 90), (3, "192.0.2.3", 90)], &[]);
    assert_eq!(store.replace(startup, now), changes(1, 1, 0));
    assert!(!holds(&store, "192.0.2.1"));
    assert!(holds(&store, "192.0.2.2") && holds(&store, "192.0.2.3"));
    assert_eq!(origins(&store), [("o90", 2)]);
    assert_eq!(store.replace(answer(&[], &[]), now), changes(0, 2, 0));
    assert_eq!(store.addresses(), Store::default().addresses());
}

#[test]
fn a_store_that_would_be_too_full_is_left_as_it_was() {
    let now = Instant::now();
    let mut store = Store::default();
    let two = answer(&[(1, "192.0.2.1", 60), (2, "192.0.2.2", 60)], &[]);
    assert_eq!(
        store.apply_within(two, now, 2).expect("room"),
        changes(2, 0, 0)
    );
    let over = answer(&[(1, "192.0.2.9", 60), (3, "192.0.2.3", 60)], &[2]);
    let full = store.apply_within(over, now, 2).expect_err("three bans");
    assert_eq!(
        full.to_string(),
        "the answer would make the store hold more than 2 decisions"
    );
    assert!(holds(&store, "192.0.2.1") && holds(&store, "192.0.2.2"));
    assert!(!holds(&store, "192.0.2.3") && !holds(&store, "192.0.2.9"));
    // One that is held takes no room.
    let again = answer(&[(1, "192.0.2.9", 60)], &[]);
    assert_eq!(
        store.apply_within(again, now, 2).expect("room"),
        changes(1, 1, 0)
    );
}

mod properties {
    use proptest::prelude::*;

    use super::*;

    const RANGES: [&str; 6] = [
        "192.0.2.1",
        "::ffff:192.0.2.1",
        "192.0.2.0/30",
        "192.0.2.4",
        "2001:db8::/64",
        "2001:db8::1",
    ];
    const PROBES: [&str; 7] = [
        "192.0.2.0",
        "192.0.2.1",
        "192.0.2.4",
        "192.0.2.5",
        "2001:db8::1",
        "2001:db8::2",
        "2001:db9::",
    ];

    #[derive(Clone, Debug)]
    enum Step {
        Apply(Vec<(u64, usize, u32)>, Vec<u64>),
        Replace(Vec<(u64, usize, u32)>, Vec<u64>),
        Expire,
    }

    fn step() -> impl Strategy<Value = Step> {
        let new = prop::collection::vec((0_u64..8, 0..RANGES.len(), 0_u32..20), 0..6);
        let deleted = prop::collection::vec(0_u64..8, 0..4);
        prop_oneof![
            3 => (new.clone(), deleted.clone()).prop_map(|(new, deleted)| Step::Apply(new, deleted)),
            1 => (new, deleted).prop_map(|(new, deleted)| Step::Replace(new, deleted)),
            1 => Just(Step::Expire),
        ]
    }

    /// The bans as a list that is searched whole: the id, the range, the end and the time that was left.
    #[derive(Default)]
    struct Naive(Vec<(u64, Cidr, Instant, u32)>);

    impl Naive {
        fn take(&mut self, new: &[(u64, &str, u32)], deleted: &[u64], now: Instant) {
            for &(id, value, left) in new {
                self.0.retain(|ban| ban.0 != id);
                let range = Cidr::parse(value).expect("a test range");
                self.0.push((id, range, now + seconds(left.into()), left));
            }
            // A decision with no time left ends its id, as a deletion does, in whatever place it comes.
            let over = new
                .iter()
                .filter(|(_, _, left)| *left == 0)
                .map(|new| new.0);
            let over: Vec<u64> = over.chain(deleted.iter().copied()).collect();
            self.0.retain(|ban| !over.contains(&ban.0));
        }
    }

    proptest! {
        #[test]
        fn any_sequence_leaves_what_a_naive_store_holds(
            steps in prop::collection::vec((step(), 0_u64..60), 1..24),
        ) {
            let start = Instant::now();
            let mut store = Store::default();
            let mut naive = Naive::default();
            // The times are in any order: the clock is the caller's.
            for (step, at) in steps {
                let now = start + seconds(at);
                let (held, before) = (store.held.len(), store.addresses());
                let named = |new: Vec<(u64, usize, u32)>| -> Vec<_> {
                    new.into_iter().map(|(id, range, left)| (id, RANGES[range], left)).collect()
                };
                let changes = match step {
                    Step::Apply(new, deleted) => {
                        let new = named(new);
                        naive.take(&new, &deleted, now);
                        store.apply(answer(&new, &deleted), now).expect("room")
                    }
                    Step::Replace(new, deleted) => {
                        let new = named(new);
                        naive.0.clear();
                        naive.take(&new, &deleted, now);
                        store.replace(answer(&new, &deleted), now)
                    }
                    Step::Expire => store.expire(now),
                };
                naive.0.retain(|ban| ban.2 > now);

                let ids: Vec<u64> = store.held.keys().copied().collect();
                let mut expected: Vec<u64> = naive.0.iter().map(|ban| ban.0).collect();
                expected.sort_unstable();
                prop_assert_eq!(ids, expected);
                let addresses = store.addresses();
                for probe in PROBES {
                    let address: IpAddr = probe.parse().expect("a test address");
                    let scanned = naive.0.iter().any(|ban| ban.1.contains(address));
                    prop_assert_eq!(addresses.contains(address), scanned, "{}", probe);
                }
                for (origin, count) in store.origins() {
                    let of = naive.0.iter().filter(|ban| format!("o{}", ban.3) == origin).count();
                    prop_assert_eq!(count, of, "{}", origin);
                }
                prop_assert_eq!(store.origins().map(|(_, count)| count).sum::<usize>(), naive.0.len());

                prop_assert_eq!(held + changes.new, store.held.len() + changes.deleted + changes.expired);
                if changes == Changes::default() {
                    prop_assert_eq!(addresses, before);
                }
                let earliest = naive.0.iter().map(|ban| ban.2).min();
                prop_assert!(earliest.is_none_or(|end| store.next_expiry().is_some_and(|next| next <= end)));
                prop_assert!(store.next_expiry().is_none_or(|next| next > now));
            }
        }
    }
}
