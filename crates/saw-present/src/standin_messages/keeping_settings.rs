//! What `saw govern trust` says while it shows a folder's git settings and asks whether to keep them.

/// Say the folder named lies in no git repository.
pub fn not_in_a_repository(folder: &str) -> String {
    format!("saw: {folder} is not in a git repository. Nothing changed.")
}

/// Say why the folder's git settings cannot be read.
pub fn settings_unreadable(why: &str) -> String {
    format!("saw: {why}. Nothing changed.")
}

/// Say saw stopped keeping the folder's settings, or was not keeping them.
pub fn forgotten(folder: &str, were_kept: bool) -> String {
    let what = if were_kept { "stopped keeping" } else { "saw was not keeping" };
    format!("saw: {what} the git settings of {folder}. git runs there without the programs they start.")
}

/// Say the folder's settings start no program.
pub fn nothing_to_keep(folder: &str) -> String {
    format!("saw: the git settings of {folder} start no program. There is nothing to keep.")
}

/// Say the folder's settings are kept already.
pub fn kept_already(folder: &str) -> String {
    format!("saw: the git settings of {folder} are kept already.")
}

/// Say keeping settings needs a person at a terminal.
pub fn needs_a_terminal() -> &'static str {
    "saw: saw govern trust needs a person at a terminal. Nothing was kept."
}

/// Name every program the folder's settings start.
pub fn settings_run(names: &[String]) -> String {
    format!("This folder's git settings run: {}.", names.join(", "))
}

/// Name the folder the hooks are in.
pub fn hooks_are_in(folder: &str) -> String {
    format!("Its hooks are in {folder}.")
}

/// Ask whether to keep the settings, the answer typed on the same line.
pub fn keep_them() -> &'static str {
    "Keep them for this folder? [y/N] "
}

/// Say the settings were not kept and saw does not ask again until they change.
pub fn not_kept() -> &'static str {
    "saw: not kept. git runs here without them, and saw does not ask again until they change."
}

/// Say the settings could not be recorded.
pub fn not_recorded() -> &'static str {
    "saw: they could not be recorded. git runs here without them."
}

/// Say the settings are kept until they change.
pub fn kept() -> &'static str {
    "saw: kept. git runs here with them until they change."
}
