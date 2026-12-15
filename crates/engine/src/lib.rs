//! The engine: a library that loads the CRS-profile slice of SecLang (D2), compiles it to a flat program per
//! phase, and evaluates a request against that program.
//!
//! The engine knows no proxy and does no I/O (D10): no threads, no `unsafe`, no panics, no global mutable state.
//! Callers hand it bytes and get verdicts back.

#![forbid(unsafe_code)]
