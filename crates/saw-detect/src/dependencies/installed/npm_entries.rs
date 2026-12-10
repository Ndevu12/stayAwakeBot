//! Names the files an npm package runs when it is loaded or run: its `main` and its `bin` entries.

use std::path::Path;

use saw_platform::files::path_text;
use saw_utils::data_value::Value;
use saw_utils::encodings::surrogate_text::SurrogateText;
use saw_utils::posix_paths::{absolute, code_points, common_path, has_extension, join, normalised};

use super::{InstalledError, ScanPlace};

const MAX_ENTRIES: usize = 16;

/// Read the working folder as Python's `os.getcwd` does. Returns its text, or why it could not.
pub(super) fn working_folder() -> Result<Vec<u32>, InstalledError> {
    std::env::current_dir().map(|folder| path_text(&folder).code_points()).map_err(InstalledError::WorkingFolder)
}

/// Make a path absolute, reading the working folder only when the path is relative. Takes the path.
/// Returns it, or why the working folder could not be read.
pub(super) fn made_absolute(path: &[u32]) -> Result<Vec<u32>, InstalledError> {
    let folder = if saw_utils::posix_paths::is_absolute(path) { Vec::new() } else { working_folder()? };
    Ok(absolute(path, &folder))
}

fn candidates(manifest: &Value) -> Vec<Vec<u32>> {
    let text_of = |value: Option<Value>| value.and_then(|value| value.to_surrogate_text()).map(|text| text.code_points());
    let mut found = vec![text_of(manifest.get("main")).unwrap_or_else(|| code_points("index.js"))];
    match manifest.get("bin") {
        Some(Value::Map(entries)) => found.extend(entries.iter().filter_map(|(_, path)| text_of(Some(path)))),
        single => found.extend(text_of(single)),
    }
    found
}

/// List a package's entry files: `main`, `index.js` when it names none, and each `bin`. Takes the
/// manifest, the package's folder and the scanned folder. Returns their paths relative to the
/// scanned folder, `.js` added to a name without an extension, each kept once in order, the first
/// sixteen only, an entry outside the package left out; or why the working folder could not be
/// read.
pub(super) fn entry_files(manifest: &Value, package_dir: &Path, place: &ScanPlace) -> Result<Vec<SurrogateText>, InstalledError> {
    let package_text = path_text(package_dir).code_points();
    let package_absolute = made_absolute(&package_text)?;
    let mut found: Vec<SurrogateText> = Vec::new();
    for candidate in candidates(manifest).into_iter().take(MAX_ENTRIES) {
        let mut entry = normalised(&join(&package_text, &candidate));
        if !has_extension(&entry) {
            entry.extend(code_points(".js"));
        }
        if common_path(&made_absolute(&entry)?, &package_absolute).as_ref() != Some(&package_absolute) {
            continue;
        }
        let Some(relative) = place.relative_text_of(&entry) else { continue };
        if !found.contains(&relative) {
            found.push(relative);
        }
    }
    Ok(found)
}
