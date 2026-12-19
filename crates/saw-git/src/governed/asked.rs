//! Asks git what decides whether a command is checked before it runs: a settings file's settings,
//! whether a folder's commands update submodules, and whether a folder signs its commits.

use std::path::Path;

use super::{output_of, text_of};
use crate::calls::{CONFIG_COMMIT_SIGNING, CONFIG_FILE_LIST_WITH_INCLUDES, CONFIG_SUBMODULE_RECURSE, LS_FILES_STAGE};
use crate::{Git, Request};

/// List the settings a configuration file gives, its includes followed, empty when git cannot.
pub fn settings_in_file(git: &Git, file: &Path) -> Vec<(String, Option<String>)> {
    let mut request = Request::new(None, CONFIG_FILE_LIST_WITH_INCLUDES.call());
    request.settings_file = Some(file);
    let listed = output_of(git, &request).unwrap_or_default();
    listed.split(|byte| *byte == 0).filter_map(|entry| {
        let text = String::from_utf8_lossy(entry);
        let (key, value) = text.split_once('\n').unwrap_or((&text, ""));
        (!key.is_empty()).then(|| (key.to_string(), Some(value.to_string())))
    }).collect()
}

/// Tell whether a folder's own settings have its commands also update submodules.
pub fn recurses_into_submodules(git: &Git, folder: &Path) -> bool {
    text_of(git, &Request::new(Some(folder), CONFIG_SUBMODULE_RECURSE.call())) == "true"
}

/// Tell whether a working tree's index records a submodule link.
pub fn records_a_submodule(git: &Git, top: &Path) -> bool {
    text_of(git, &Request::new(Some(top), LS_FILES_STAGE.call())).split('\0').any(|entry| entry.starts_with("160000 "))
}

/// Tell whether a folder signs the commits made in it.
pub fn signs_its_commits(git: &Git, folder: &Path) -> bool {
    text_of(git, &Request::new(Some(folder), CONFIG_COMMIT_SIGNING.call())) == "true"
}
