//! Reads the lockfile shape more than one ecosystem shares: a TOML `[[package]]` array of
//! `{name, version}` tables, used by `Cargo.lock`, `poetry.lock` and `uv.lock`.

use saw_utils::data_value::Value;
use saw_utils::toml::loads;

use super::reading::{LockfileError, Pinned, listed_items, text_of};

/// Read the name and version of each `[[package]]` table of a TOML lockfile. Takes its text. Returns
/// them, none for text tomllib refuses with a ValueError, or the error main raises: another
/// exception of tomllib's, or the TypeError of iterating a `package` value that cannot be iterated.
pub(super) fn toml_packages(text: &str) -> Result<Vec<Pinned>, LockfileError> {
    let data = match loads(text) {
        Ok(data) => data,
        Err(error) if error.is_value_error() => return Ok(Vec::new()),
        Err(error) => return Err(LockfileError::Toml(error)),
    };
    let mut pinned = Vec::new();
    for package in listed_items(data.get("package"))? {
        if let (Value::Map(_), Some(name), Some(version)) = (&package, text_of(package.get("name").as_ref()), text_of(package.get("version").as_ref())) {
            pinned.push((name, version));
        }
    }
    Ok(pinned)
}
