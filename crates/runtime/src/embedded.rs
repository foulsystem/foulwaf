// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The pinned CRS, compiled into the binary (D30, D70). `build.rs` writes the table.

include!(concat!(env!("OUT_DIR"), "/embedded.rs"));

/// The bytes of the embedded file `name` (`@owasp_crs/REQUEST-901-INITIALIZATION.conf`).
pub(crate) fn get(name: &str) -> Option<&'static [u8]> {
    FILES
        .binary_search_by(|(known, _)| (*known).cmp(name))
        .ok()
        .and_then(|index| FILES.get(index))
        .map(|(_, bytes)| *bytes)
}

/// The embedded names that start with `prefix`, in byte order.
pub(crate) fn names_with_prefix(prefix: &str) -> impl Iterator<Item = &'static str> {
    FILES
        .iter()
        .map(|(name, _)| *name)
        .filter(move |name| name.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_for_the_binary_search() {
        assert!(FILES.windows(2).all(|pair| pair[0].0 < pair[1].0));
    }

    #[test]
    fn holds_the_files_d30_names() {
        assert!(get("@coraza.conf-recommended").is_some());
        assert!(get("@crs-setup.conf.example").is_some());
        assert!(get("@owasp_crs/REQUEST-901-INITIALIZATION.conf").is_some());
        assert!(get("@owasp_crs/unix-shell.data").is_some());
        assert_eq!(get("@owasp_crs/nope.conf"), None);
        assert!(names_with_prefix("@owasp_crs/").count() > 40);
    }
}
