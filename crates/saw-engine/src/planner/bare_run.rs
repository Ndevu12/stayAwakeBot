//! Names what a run with no target named acts on, and says when no repository was found where a
//! command looked.

use std::path::Path;

use saw_platform::sandbox::paths::{expand_user, tidy};

/// Name what a run with no target named acts on. Takes the configured local targets and the home
/// folder. Returns the configured targets, else the home folder, whose repositories the run then
/// finds.
pub fn bare_run_targets(configured: &[String], home: &Path) -> Vec<String> {
    if !configured.is_empty() {
        return configured.to_vec();
    }
    vec![tidy(expand_user("~", home)).to_string_lossy().into_owned()]
}

/// Say that no git repository was found where a command looked. Takes the folders or patterns it
/// looked in, the home folder, what did not happen for want of one and the command that names a
/// repository. Returns the line.
pub fn no_repository_in(places: &[String], home: &Path, so_nothing_was: &str, name_one: &str) -> String {
    let home = expand_user("~", home).to_string_lossy().into_owned();
    let shown = places.iter().map(|place| place.replace(&home, "~")).collect::<Vec<_>>().join(", ");
    let shown = if shown.is_empty() { "the current folder".to_string() } else { shown };
    format!("No git repository in {shown}, so nothing was {so_nothing_was}. Run it inside a repository, or name one: `{name_one} <folder>`.")
}
