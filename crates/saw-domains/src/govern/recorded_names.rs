//! Writes file names and folders into govern's records byte for byte, each byte that is not UTF-8
//! kept in a lone surrogate, and reads them back to the exact bytes or not at all.

use std::path::{Path, PathBuf};

use saw_platform::os_text::{os_string_of_text, os_text};
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_escape::{decoded, encoded};

/// Write a name git listed as text, each byte that is not UTF-8 kept in a lone surrogate.
pub fn name_value(bytes: &[u8]) -> Value {
    Value::text(decoded(bytes))
}

/// Turn a recorded name back into the bytes it was read from, None for text no name decodes to.
pub fn name_bytes(recorded: &Value) -> Option<Vec<u8>> {
    let text = recorded.to_surrogate_text()?;
    let bytes = encoded(&text)?;
    decoded(&bytes).view().points().eq(text.view().points()).then_some(bytes)
}

/// Write a folder as text, byte for byte.
pub fn folder_value(folder: &Path) -> Value {
    Value::text(os_text(folder.as_os_str()))
}

/// Turn a recorded folder back into the path it was written from, None for text no path writes as.
pub fn folder_path(recorded: &Value) -> Option<PathBuf> {
    let text = recorded.to_surrogate_text()?;
    let folder = os_string_of_text(&text)?;
    os_text(&folder).view().points().eq(text.view().points()).then(|| PathBuf::from(folder))
}
