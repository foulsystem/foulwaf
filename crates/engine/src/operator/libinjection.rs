//! `@detectSQLi` and `@detectXSS`, on `barbacane-libinjection` behind a two-function seam (D11).
//!
//! Both operators hand the value to libinjection as it is, with no operand. Coraza's twins:
//!
//! - `@detectSQLi` (`coraza 4e7f9751:internal/operators/detect_sqli.go:40-47`): `libinjection.IsSQLi(value)`; on a
//!   match it also does `tx.CaptureField(0, fingerprint)`, which writes `TX:0` when the rule has `capture`
//!   (`coraza v3.9.0:internal/corazawaf/transaction.go:538-548`). [`detect_sqli`] returns the fingerprint for that.
//! - `@detectXSS` (`detect_xss.go:40-42`): `libinjection.IsXSS(value)`, a verdict only, with no capture.
//!
//! Coraza calls `corazawaf/libinjection-go` v0.3.7, a Go port of libinjection; the Rust crate ports the C library
//! v4.0.3. Both ports are checked against that C library (`crates/engine/tests/libinjection.rs`, D22).
//!
//! The crate does not allocate for the verdict of `@detectXSS`; `@detectSQLi` allocates inside the crate for its
//! token state, which D11 records as the cost of using it (D51).

use libinjectionrs::{detect_sqli as crate_sqli, detect_xss as crate_xss};

/// The `SQLi` fingerprint of a match: at most 8 bytes of ASCII token codes, the string libinjection NUL-terminates
/// (`libinjection_sqli.h`, `char fingerprint[8]`) and Coraza writes to `TX:0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fingerprint([u8; 8]);

impl Fingerprint {
    /// The fingerprint without the NULs that pad it to 8 bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        let end = self
            .0
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(self.0.len());
        self.0.get(..end).unwrap_or_default()
    }
}

/// The fingerprint of `input` when libinjection takes it for SQL injection, `None` when it does not.
#[must_use]
pub fn detect_sqli(input: &[u8]) -> Option<Fingerprint> {
    let result = crate_sqli(input);
    if !result.is_injection() {
        return None;
    }
    let fingerprint = result.fingerprint?;
    <[u8; 8]>::try_from(fingerprint.as_bytes())
        .ok()
        .map(Fingerprint)
}

/// Whether libinjection takes `input` for cross-site scripting.
#[must_use]
pub fn detect_xss(input: &[u8]) -> bool {
    crate_xss(input).is_injection()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two inputs whose fingerprints the differential against C v4.0.3 confirms (`tests/libinjection.rs`).
    #[test]
    fn sqli_returns_the_fingerprint() {
        for (input, fingerprint) in [
            (&b"1' or 1=1--"[..], &b"s&1c"[..]),
            (b"1 UNION SELECT 1,2,3--", b"1UE1c"),
        ] {
            let found = detect_sqli(input).expect("injection");
            assert_eq!(found.as_bytes(), fingerprint, "{input:?}");
        }
    }

    #[test]
    fn plain_text_is_neither() {
        for input in [&b""[..], b"hello world", b"a=1&b=2", b"O'Brien"] {
            assert_eq!(detect_sqli(input), None, "{input:?}");
            assert!(!detect_xss(input), "{input:?}");
        }
    }

    #[test]
    fn xss_is_a_verdict() {
        assert!(detect_xss(b"<script>alert(1)</script>"));
        assert!(detect_xss(b"\" onmouseover=\"alert(1)"));
        assert!(!detect_xss(b"1 < 2 and 3 > 2"));
    }
}
