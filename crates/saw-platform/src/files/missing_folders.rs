//! Reads a path that goes in and out of a folder that is not there yet.

use std::borrow::Cow;
use std::io::ErrorKind;
use std::path::Path;

use crate::sandbox::paths::real_path;

/// Give the place a path leads to with every folder on its way there. The path itself when it can be opened, or leads to nothing then either.
pub fn with_every_folder_there(path: &Path) -> Cow<'_, Path> {
    let is_missing = path.metadata().is_err_and(|error| error.kind() == ErrorKind::NotFound);
    match is_missing.then(|| real_path(path)).filter(|place| place != path && place.exists()) {
        Some(place) => Cow::Owned(place),
        None => Cow::Borrowed(path),
    }
}
