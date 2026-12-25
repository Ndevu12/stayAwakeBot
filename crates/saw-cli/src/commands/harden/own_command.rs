//! Names the running saw in the words a person types in any shell, sudo's included.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use saw_platform::files::path_text;
use saw_utils::shell_words::quote;

const SAW_NAMES: [&str; 2] = ["saw", "stayawake"];
const ON_EVERY_SUDO_PATH: [&str; 2] = ["/usr/bin", "/bin"];

/// Return the command that runs a saw started as `started_as`: its bare name in a folder every sudo
/// searches, its quoted absolute path anywhere else, and `saw` when neither can be told.
pub fn saw_command(started_as: Option<OsString>) -> String {
    let Some(started_as) = started_as.filter(|started| !started.is_empty()) else { return "saw".into() };
    let Ok(path) = std::path::absolute(PathBuf::from(started_as)) else { return "saw".into() };
    if !path.is_file() {
        return "saw".into();
    }
    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    if !SAW_NAMES.contains(&name.as_str()) {
        return "saw".into();
    }
    if path.parent().is_some_and(|folder| ON_EVERY_SUDO_PATH.iter().any(|every| folder == Path::new(every))) {
        return name;
    }
    quote(&path_text(&path)).with_surrogates_replaced()
}

/// Return the command that runs this saw with the administrator's rights, through sudo, with no arguments.
pub fn saw_through_sudo() -> String {
    format!("sudo {}", saw_command(std::env::args_os().next()))
}
