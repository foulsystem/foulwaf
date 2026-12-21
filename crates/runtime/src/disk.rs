//! The one way the load and the poll read a file from disk (D111).

use std::io;
use std::path::Path;

/// Reads the regular file `path`. A FIFO or a device would block the load or the poll, or never end, so it fails as
/// a missing file does.
pub(crate) fn read_regular(path: &Path) -> io::Result<Vec<u8>> {
    if !std::fs::metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    std::fs::read(path)
}
