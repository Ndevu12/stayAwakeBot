//! Reads an installed package's JSON manifest as main does: only a regular file, decoded with each
//! byte that is not UTF-8 replaced.

use std::path::Path;

use saw_platform::files::{Follow, read_regular};
use saw_utils::data_value::Value;
use saw_utils::json::reading::loads;
use saw_utils::read_error::ReadErrorKind;

use super::InstalledError;

/// Read a manifest as an object. Takes its path. Returns the object, None for a file that is not
/// regular, cannot be read, is not JSON or is not an object, or the error main's reader raises and
/// main lets through.
pub(super) fn read_manifest(path: &Path) -> Result<Option<Value>, InstalledError> {
    let Ok(bytes) = read_regular(path, u64::MAX, Follow::Links, None) else { return Ok(None) };
    match loads(&String::from_utf8_lossy(&bytes)) {
        Ok(value @ Value::Map(_)) => Ok(Some(value)),
        Ok(_) => Ok(None),
        Err(error) if matches!(error.exception(), ReadErrorKind::RecursionError | ReadErrorKind::BeyondSawLimit) => {
            Err(InstalledError::Manifest { path: path.to_path_buf(), error })
        }
        Err(_) => Ok(None),
    }
}
