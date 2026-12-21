//! Writes the GitHub App's file, which holds the App's private key, readable by its owner alone from
//! the moment it exists.

use std::io::Write;
use std::path::{Path, PathBuf};

use saw_utils::data_value::Value;
use saw_utils::json::writing::{to_string, Style};

use crate::env::Environment;
use crate::sandbox::stores::Stores;
use crate::sandbox::write::{make_folder, write_with, AtALink, Mode, WriteError};

const OWNER_ONLY_FOLDER: u32 = 0o700;
const OWNER_ONLY_FILE: u32 = 0o600;

/// What the App's file holds: the App's id and key, its installation, slug and name.
pub struct AppRecord<'a> {
    pub app_id: &'a str,
    pub private_key_pem: &'a str,
    pub installation_id: Option<&'a str>,
    pub slug: &'a Value,
    pub name: &'a Value,
}

/// Write the App's file and remove the one at its earlier place, giving the file's path.
pub fn save_config(env: &Environment, record: &AppRecord<'_>) -> Result<PathBuf, String> {
    let stores = Stores::new(env);
    let path = stores.github_app();
    let text = Value::plain_text;
    let fields = Value::map(vec![
        (text("app_id"), text(record.app_id)),
        (text("private_key_pem"), text(record.private_key_pem)),
        (text("installation_id"), record.installation_id.map_or(Value::Null, text)),
        (text("slug"), record.slug.clone()),
        (text("name"), record.name.clone()),
    ]);
    let written = to_string(&fields, Style::INDENTED).map_err(|error| error.to_string())? + "\n";
    write_owner_only(&path, written.as_bytes()).map_err(|error| error.to_string())?;
    let earlier = stores.github_app_earlier();
    if earlier.is_file() && earlier.canonicalize().ok() != path.canonicalize().ok() {
        let _ = std::fs::remove_file(&earlier);
    }
    Ok(path)
}

/// Write bytes to a file only its owner may read, in a folder only its owner may open.
pub(crate) fn write_owner_only(path: &Path, bytes: &[u8]) -> Result<(), WriteError> {
    if let Some(folder) = path.parent() {
        make_folder(folder, Some(OWNER_ONLY_FOLDER))?;
    }
    write_with(path, Mode::Set(OWNER_ONLY_FILE), AtALink::Replace, |file| file.write_all(bytes))
}
