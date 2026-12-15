//! The CrowdSec ban list: pulls the decisions of the CrowdSec local API stream and answers whether a source address
//! is banned (D41).
//!
//! The runtime enables it with its `crowdsec` feature and denies a banned source address before the CRS runs.
