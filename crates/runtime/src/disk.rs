// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! The one way the load and the poll read a file from disk (D111).

use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::Path;

/// Reads the regular file `path`. A FIFO or a device would block the load or the poll, or never end, so it fails as
/// a missing file does.
pub(crate) fn read_regular(path: &Path) -> io::Result<Vec<u8>> {
    read_with_metadata(path).map(|(bytes, _)| bytes)
}

/// As [`read_regular`], with the metadata of the file that was read, taken before the read: a change during it, or
/// another file put at `path` since, has other metadata.
pub(crate) fn read_with_metadata(path: &Path) -> io::Result<(Vec<u8>, Metadata)> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut file = File::open(path)?;
    let metadata = file.metadata()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok((bytes, metadata))
}
