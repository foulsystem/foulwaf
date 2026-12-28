//! The CrowdSec source of a list (D41, D81): the active bans of a CrowdSec local API, the LAPI, as the set of addresses
//! they hold (D253).
//!
//! [`start`] gives a thread that pulls the LAPI's stream with a [`Client`], keeps the bans in a [`Store`] and tells its
//! caller of each [`Event`] (D254). [`Answer::read`] and [`Store`] do no I/O of their own and read no clock: they are given
//! the body and the time. The `crowdsec` source of the runtime's lists is not built.

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::as_conversions,
        clippy::indexing_slicing
    )
)]

mod client;
mod duration;
mod puller;
mod store;
mod stream;

pub use client::{Client, Failure, Kind, Unusable};
pub use duration::go_duration;
pub use puller::{Event, Pull, Puller, start};
pub use store::{Changes, Full, Store};
pub use stream::{Answer, Error, Ignored};

/// The most decisions an answer may have, `new` and `deleted` together, and the most bans the store holds: twice the
/// million this is measured with (D253).
const MAX_DECISIONS: usize = 2_000_000;
