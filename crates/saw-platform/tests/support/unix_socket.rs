//! Makes a socket at a path.

use std::os::unix::net::UnixListener;
use std::path::Path;

/// Open a socket at a path, there until the test ends.
pub fn socket_at(path: &Path) -> UnixListener {
    UnixListener::bind(path).expect("a socket can be made")
}
