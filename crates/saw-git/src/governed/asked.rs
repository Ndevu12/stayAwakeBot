//! Asks git what decides whether a command is checked before it runs: a settings file's settings,
//! whether a folder's commands update submodules, and what a command that brings no files reaches.

use std::path::Path;

use super::{output_of, text_of};
use crate::calls::{CONFIG_FILE_LIST_WITH_INCLUDES, CONFIG_MAINTENANCE_PREFETCH, CONFIG_SUBMODULE_RECURSE, CONFIG_TEMPLATE_DIR, LS_FILES_STAGE, REV_PARSE_IS_BARE};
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

/// Tell whether a folder is a bare repository.
pub fn is_a_bare_repository(git: &Git, folder: &Path) -> bool {
    text_of(git, &Request::new(Some(folder), REV_PARSE_IS_BARE.call())) == "true"
}

/// Read the template folder a folder's settings have `git init` copy from, empty for none.
pub fn template_folder_setting(git: &Git, folder: &Path) -> String {
    text_of(git, &Request::new(Some(folder), CONFIG_TEMPLATE_DIR.call()))
}

/// Tell whether a folder's settings have maintenance run prefetch.
pub fn maintenance_prefetches(git: &Git, folder: &Path) -> bool {
    text_of(git, &Request::new(Some(folder), CONFIG_MAINTENANCE_PREFETCH.call())) == "true"
}
