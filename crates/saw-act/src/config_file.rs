//! Reads an operator's configuration file byte for byte, and keeps its mode on a rewrite.

use std::path::Path;

use saw_platform::files::{permission_bits, read_regular, Follow};
use saw_platform::sandbox::write::Mode;

/// Read a configuration file's UTF-8 text byte for byte.
pub fn read_exactly(path: &Path) -> Option<String> {
    String::from_utf8(read_regular(path, u64::MAX, Follow::Links, None).ok()?).ok()
}

/// Give the mode a rewritten configuration file keeps: the one it has.
pub fn mode_kept(path: &Path) -> Mode {
    Mode::Set(permission_bits(path).unwrap_or(0o600))
}
